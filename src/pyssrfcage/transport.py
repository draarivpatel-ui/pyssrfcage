"""HTTP requests sent to the exact address checked by the resolver.

The transport never uses environment proxy settings and never reuses a
connection across origins. The original DNS name stays in the Host header,
TLS SNI, and certificate verification.
"""

from __future__ import annotations

import http.client
import io
import math
import re
import socket
import ssl
import time
import zlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Optional, Tuple, Union
from urllib.parse import quote

from .errors import SsrfCageError
from .policy import DEFAULT_POLICY, GuardPolicy
from .redirect import check_redirect, strip_sensitive_headers
from .resolver import Resolver, ResolvedUrl, resolve_and_validate

__all__ = ["PinnedResponse", "pinned_request"]

_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_PATH_SAFE = "/%:@!$&'()*+,;=-._~"
_QUERY_SAFE = "/?%:@!$&'()*+,;=-._~"
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CONTROLLED_HEADERS = frozenset(
    {"accept-encoding", "connection", "content-length", "host", "transfer-encoding", "upgrade"}
)
_ENTITY_HEADERS = frozenset({"content-encoding", "content-md5", "content-type"})
_BODY_METHODS = frozenset({"PATCH", "POST", "PUT"})


@dataclass(frozen=True)
class PinnedResponse:
    """Final response. ``history`` holds followed redirect sources in order."""

    status: int
    reason: str
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    url: str
    pinned_ip: str
    history: Tuple[str, ...] = ()


def _remaining(deadline: float, url: Optional[str]) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise SsrfCageError("request_timeout", "request exceeded its total time limit", url)
    return left


class _DeadlineSocket:
    """Socket facade whose operations receive only the time still left."""

    def __init__(self, sock: socket.socket, deadline: float, url: str) -> None:
        self._sock = sock
        self._deadline = deadline
        self._url = url
        self._handles = 1
        self._closed = False

    def sendall(self, data: bytes) -> None:
        self._sock.settimeout(_remaining(self._deadline, self._url))
        self._sock.sendall(data)

    def recv(self, size: int) -> bytes:
        self._sock.settimeout(_remaining(self._deadline, self._url))
        return self._sock.recv(size)

    def makefile(self, mode: str, buffering: Optional[int] = None) -> io.BufferedReader:
        if mode != "rb":
            raise ValueError("only binary read mode is supported")
        self._handles += 1
        return io.BufferedReader(_DeadlineRaw(self), buffer_size=buffering or 8192)

    def release(self) -> None:
        self._handles -= 1
        if self._handles <= 0 and not self._closed:
            self._closed = True
            self._sock.close()

    def close(self) -> None:
        self.release()


class _DeadlineRaw(io.RawIOBase):
    """Raw socket reader used by ``io.BufferedReader``."""

    def __init__(self, sock: _DeadlineSocket) -> None:
        self._sock = sock
        self._released = False

    def readable(self) -> bool:
        return True

    def readinto(self, view) -> int:
        data = self._sock.recv(len(view))
        view[: len(data)] = data
        return len(data)

    def close(self) -> None:
        if not self._released:
            self._released = True
            self._sock.release()
        super().close()


class _FinalResponse(http.client.HTTPResponse):
    """Response that skips every interim answer, such as 103 Early Hints."""

    def _read_status(self):
        while True:
            version, status, reason = super()._read_status()
            # The base class skips 100 itself, and 101 is final.
            if status < 102 or status > 199:
                return version, status, reason
            http.client.parse_headers(self.fp)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    response_class = _FinalResponse

    def __init__(
        self,
        resolved: ResolvedUrl,
        deadline: float,
        tls_context: Optional[ssl.SSLContext],
    ) -> None:
        self._pinned_ip = resolved.pinned_ip
        self._deadline = deadline
        self._tls_context = tls_context
        self._checked_url = resolved.url
        super().__init__(resolved.host, resolved.port, timeout=_remaining(deadline, resolved.url))

    def connect(self) -> None:
        raw = socket.create_connection(
            (self._pinned_ip, self.port),
            timeout=_remaining(self._deadline, self._checked_url),
        )
        try:
            if self._tls_context is not None:
                raw.settimeout(_remaining(self._deadline, self._checked_url))
                raw = self._tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        self.sock = _DeadlineSocket(raw, self._deadline, self._checked_url)


def _validate_method(method: str) -> str:
    if not isinstance(method, str) or _TOKEN_RE.match(method) is None:
        raise SsrfCageError("method_invalid", "HTTP method is not a valid token")
    return method.upper()


def _validate_headers(headers: Optional[Mapping[str, str]]) -> "dict[str, str]":
    checked = {}
    if headers is None:
        return checked
    if not isinstance(headers, Mapping):
        raise SsrfCageError("header_invalid", "headers must be a mapping of strings")
    for name, value in headers.items():
        if not isinstance(name, str) or _TOKEN_RE.match(name) is None or not isinstance(value, str):
            raise SsrfCageError("header_invalid", "HTTP header name or value is invalid")
        try:
            value.encode("latin-1")
        except UnicodeEncodeError:
            raise SsrfCageError("header_invalid", "HTTP header value is not latin-1") from None
        if any((ord(char) < 0x20 and char != "\t") or ord(char) == 0x7F for char in value):
            raise SsrfCageError("header_invalid", "HTTP header value has a control character")
        if name.lower() in _CONTROLLED_HEADERS:
            raise SsrfCageError(
                "header_invalid", "header %r is controlled by the pinned transport" % (name,)
            )
        checked[name] = value
    return checked


def _validate_extra_sensitive(names: Iterable[str]) -> frozenset:
    if isinstance(names, (str, bytes)):
        raise SsrfCageError("header_invalid", "sensitive headers must be an iterable of names")
    items = list(names)
    if any(not isinstance(name, str) or _TOKEN_RE.match(name) is None for name in items):
        raise SsrfCageError("header_invalid", "sensitive header name is not a valid token")
    return frozenset(name.lower() for name in items)


def _request_target(resolved: ResolvedUrl) -> str:
    validated = resolved.validated
    target = quote(validated.path or "/", safe=_PATH_SAFE)
    if validated.query:
        target = "%s?%s" % (target, quote(validated.query, safe=_QUERY_SAFE))
    return target


def _body_bytes(body: Optional[Union[bytes, str]]) -> Optional[bytes]:
    if body is None or isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8")
    raise TypeError("body must be bytes, str, or None")


def _read_body(response: http.client.HTTPResponse, max_bytes: int, url: str) -> bytes:
    encoding = response.getheader("Content-Encoding")
    normalized = encoding.strip().lower() if encoding is not None else ""
    if normalized not in ("", "identity", "gzip"):
        raise SsrfCageError(
            "response_invalid", "response uses unsupported content encoding %r" % (encoding,), url
        )
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if normalized == "gzip" else None
    body = bytearray()
    received = False
    while True:
        chunk = response.read(32768)
        if not chunk:
            break
        received = True
        if decoder is None:
            piece = chunk
        else:
            if decoder.eof:
                raise SsrfCageError("response_invalid", "data follows the gzip stream", url)
            room = max_bytes - len(body) + 1
            try:
                piece = decoder.decompress(chunk, room)
            except zlib.error:
                raise SsrfCageError("response_invalid", "response body is not valid gzip", url) from None
            if len(piece) >= room or decoder.unconsumed_tail:
                raise SsrfCageError("response_too_large", "response body exceeds the size limit", url)
        if len(body) + len(piece) > max_bytes:
            raise SsrfCageError("response_too_large", "response body exceeds the size limit", url)
        body.extend(piece)
    if response.length:
        raise SsrfCageError("response_invalid", "connection closed before the end of the body", url)
    if decoder is not None:
        if decoder.unused_data:
            raise SsrfCageError("response_invalid", "data follows the gzip stream", url)
        # A HEAD, 204 or 304 response, and many redirects, name the encoding but send no body.
        if received and not decoder.eof:
            raise SsrfCageError("response_invalid", "gzip response ended before the stream end", url)
    return bytes(body)


def _single_request(
    resolved: ResolvedUrl,
    method: str,
    headers: Mapping[str, str],
    body: Optional[bytes],
    deadline: float,
    max_bytes: int,
    tls_context: Optional[ssl.SSLContext],
) -> PinnedResponse:
    connection = _PinnedHTTPConnection(resolved, deadline, tls_context)
    try:
        connection.putrequest(method, _request_target(resolved), skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", resolved.validated.netloc)
        connection.putheader("Accept-Encoding", "gzip, identity")
        connection.putheader("Connection", "close")
        for name, value in headers.items():
            connection.putheader(name, value)
        outgoing = body if body is not None else b""
        if body is not None or method in _BODY_METHODS:
            connection.putheader("Content-Length", str(len(outgoing)))
        connection.endheaders(outgoing if outgoing else None)
        response = connection.getresponse()
        try:
            response_body = _read_body(response, max_bytes, resolved.url)
        finally:
            response.close()
        return PinnedResponse(
            response.status,
            response.reason,
            tuple(response.getheaders()),
            response_body,
            resolved.url,
            resolved.pinned_ip,
        )
    except SsrfCageError:
        raise
    except (socket.timeout, TimeoutError) as exc:
        raise SsrfCageError("request_timeout", "request exceeded its total time limit", resolved.url) from exc
    except ssl.SSLError as exc:
        raise SsrfCageError("tls_failed", "TLS setup failed: %s" % (exc,), resolved.url) from exc
    except http.client.HTTPException as exc:
        raise SsrfCageError(
            "response_invalid", "HTTP response could not be parsed: %s" % (exc,), resolved.url
        ) from exc
    except OSError as exc:
        raise SsrfCageError("request_failed", "pinned request failed: %s" % (exc,), resolved.url) from exc
    finally:
        try:
            connection.close()
        except OSError:
            pass


def pinned_request(
    url: str,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    body: Optional[Union[bytes, str]] = None,
    *,
    policy: Optional[GuardPolicy] = None,
    resolver: Optional[Resolver] = None,
    timeout: float = 10.0,
    max_bytes: int = 1024 * 1024,
    extra_sensitive_headers: Iterable[str] = (),
    cafile: Optional[str] = None,
) -> PinnedResponse:
    """Fetch ``url`` through the address selected and checked by the guard.

    ``timeout`` is a total deadline for the whole redirect chain. ``max_bytes``
    limits the decoded response body. Redirects are checked again and never
    reuse a connection. Environment proxy variables are deliberately ignored.
    """
    policy = policy or DEFAULT_POLICY
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number of seconds")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")

    current_method = _validate_method(method)
    current_headers = _validate_headers(headers)
    current_body = _body_bytes(body)
    extra_sensitive = _validate_extra_sensitive(extra_sensitive_headers)
    deadline = time.monotonic() + timeout
    tls_context = ssl.create_default_context(cafile=cafile)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    current_url = url
    seen = set()
    history = []

    while True:
        resolved = resolve_and_validate(current_url, policy, resolver)
        if resolved.url in seen:
            raise SsrfCageError(
                "redirect_loop", "redirect chain returns to a URL already visited", resolved.url
            )
        seen.add(resolved.url)
        response = _single_request(
            resolved,
            current_method,
            current_headers,
            current_body,
            deadline,
            max_bytes,
            tls_context if resolved.scheme == "https" else None,
        )
        locations = [value for name, value in response.headers if name.lower() == "location"]
        if response.status not in _REDIRECT_STATUSES or not locations:
            return replace(response, history=tuple(history))
        if len(locations) != 1:
            raise SsrfCageError(
                "response_invalid", "redirect response has multiple Location headers", resolved.url
            )
        if len(history) >= policy.max_redirects:
            raise SsrfCageError(
                "redirect_limit",
                "redirect chain exceeds the hop limit of %d" % (policy.max_redirects,),
                resolved.url,
            )
        decision = check_redirect(resolved.validated, locations[0], policy)
        if decision.url in seen:
            raise SsrfCageError(
                "redirect_loop", "redirect chain returns to a URL already visited", decision.url
            )
        history.append(resolved.url)
        current_headers = strip_sensitive_headers(current_headers, decision.origin_changed)
        if decision.origin_changed:
            current_headers = {
                name: value
                for name, value in current_headers.items()
                if name.lower() not in extra_sensitive
            }
        if response.status == 303 or (response.status in (301, 302) and current_method == "POST"):
            if current_method != "HEAD":
                current_method = "GET"
            current_body = None
            current_headers = {
                name: value
                for name, value in current_headers.items()
                if name.lower() not in _ENTITY_HEADERS
            }
        current_url = decision.url
