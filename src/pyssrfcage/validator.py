"""Single URL validation.

``validate_url`` is a pure function: it performs no network access, so it is
safe to call in tight loops, in async code, and in unit tests.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional, Tuple
from urllib.parse import urlsplit

from .errors import SsrfCageError, redact_input
from .ipguard import IPAddress, classify_hostname, classify_ip
from .normalize import normalize_host, normalize_path
from .policy import DEFAULT_POLICY, GuardPolicy

__all__ = [
    "ValidatedUrl",
    "validate_url",
    "audit_url",
    "assert_safe_url",
    "check_ip",
    "audit_ip",
    "is_same_origin",
]

_HOST_PORT_RE = re.compile(r"^(?:\[[^\[\]]*\]|[^\[\]:]*)(?::[0-9]*)?$")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_CONTROL_MAX = 0x20
_DEL = 0x7F


@dataclass(frozen=True)
class ValidatedUrl:
    """The canonical form of a URL that passed every static check."""

    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    explicit_port: bool
    host_is_ip: bool
    ip: Optional[IPAddress] = None

    @property
    def origin(self) -> Tuple[str, str, int]:
        """The ``(scheme, host, port)`` triple used for same origin checks."""
        return (self.scheme, self.host, self.port)

    @property
    def netloc(self) -> str:
        host = "[%s]" % self.host if isinstance(self.ip, ipaddress.IPv6Address) else self.host
        if self.explicit_port:
            return "%s:%d" % (host, self.port)
        return host


def _reject(code: str, reason: str, url: Optional[str]) -> "SsrfCageError":
    return SsrfCageError(code, reason, url)


def _scan_characters(url: str) -> None:
    if "\x00" in url:
        raise _reject("null_byte", "URL contains a null byte", url)
    for char in url:
        code = ord(char)
        if code < _CONTROL_MAX or code == _DEL:
            raise _reject(
                "control_char", "URL contains control character U+%04X" % (code,), url
            )
    if " " in url:
        raise _reject("whitespace", "URL contains a raw space", url)
    if "\\" in url:
        raise _reject("backslash", "URL contains a backslash", url)


def _parse_scheme(url: str, policy: GuardPolicy) -> str:
    match = _SCHEME_RE.match(url)
    if match is None:
        raise _reject("scheme_missing", "URL does not start with a scheme", url)
    scheme = match.group(1).lower()
    if "." in scheme:
        raise _reject(
            "scheme_missing",
            "URL %r looks like a host:port pair without a scheme" % ((redact_input(url) or "")[:64],),
            url,
        )
    if scheme not in policy.schemes:
        raise _reject(
            "scheme_not_allowed",
            "scheme %r is not allowed" % (scheme,),
            url,
        )
    return scheme


def _parse_port(parts, scheme: str, policy: GuardPolicy, url: str) -> Tuple[int, bool]:
    try:
        port = parts.port
    except ValueError:
        raise _reject("port_invalid", "URL port is not a valid TCP port", url)
    if port is None:
        default = policy.default_port(scheme)
        if default is None:
            raise _reject("port_not_allowed", "scheme %r has no default port" % (scheme,), url)
        if not policy.is_port_allowed(scheme, default):
            raise _reject(
                "port_not_allowed",
                "default port %d is not allowed for scheme %r" % (default, scheme),
                url,
            )
        return (default, False)
    if not policy.is_port_allowed(scheme, port):
        raise _reject(
            "port_not_allowed",
            "port %d is not allowed for scheme %r" % (port, scheme),
            url,
        )
    return (port, True)


def check_ip(
    value: str,
    policy: Optional[GuardPolicy] = None,
    url: Optional[str] = None,
) -> IPAddress:
    """Validate an address string taken from a resolver or a redirect.

    This is the re-check entry point for defeating DNS rebinding: call it on
    the exact address you are about to connect to.
    """
    policy = policy or DEFAULT_POLICY
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if "%" in text:
        text = text.partition("%")[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise _reject("dns_invalid", "address %r is not an IP literal" % (value,), url)
    verdict = classify_ip(address, policy.allow_private_networks)
    if verdict is not None:
        category, detail = verdict
        if not (category == "metadata" and policy.allow_metadata_endpoints):
            code = "metadata_blocked" if category == "metadata" else "ip_blocked"
            raise _reject(code, detail, url)
    cidr = policy.matched_blocked_cidr(address)
    if cidr is not None:
        raise _reject(
            "cidr_blocked",
            "address %s matches blocked CIDR %s" % (address, cidr),
            url,
        )
    return address


def validate_url(url: str, policy: Optional[GuardPolicy] = None) -> ValidatedUrl:
    """Validate ``url`` against ``policy`` and return its canonical form.

    Raises:
        SsrfCageError: when the URL violates any policy rule.
    """
    policy = policy or DEFAULT_POLICY

    if not isinstance(url, str):
        raise _reject("empty_url", "URL must be a string", None)
    if not url.strip():
        raise _reject("empty_url", "URL is empty", url)
    if len(url) > policy.max_url_length:
        raise _reject(
            "url_too_long",
            "URL is %d characters, limit is %d" % (len(url), policy.max_url_length),
            url[:128],
        )

    _scan_characters(url)
    scheme = _parse_scheme(url, policy)

    try:
        parts = urlsplit(url)
        hostname = parts.hostname
    except ValueError as exc:
        msg = str(exc)
        if "IPv4 or IPv6" in msg or "Invalid IPv6" in msg:
            raise _reject("malformed_host", msg, url)
        # The message may hold the whole authority with its password.
        raise _reject("malformed_url", "URL cannot be parsed", url) from None

    if not parts.netloc:
        raise _reject("host_missing", "URL has no authority component", url)
    if "@" in parts.netloc:
        if not policy.allow_userinfo:
            raise _reject(
                "userinfo_not_allowed",
                "URL carries userinfo credentials",
                url,
            )
    if not hostname:
        raise _reject("host_missing", "URL has no host", url)
    # Older Python versions skip text around the brackets and read "4_43" as a port.
    if _HOST_PORT_RE.match(parts.netloc.rpartition("@")[2]) is None:
        if "[" in parts.netloc:
            raise _reject("malformed_host", "text around a bracketed host", url)
        raise _reject("port_invalid", "URL port is not a valid TCP port", url)
    if parts.netloc.startswith("[") and ":" not in hostname:
        raise _reject(
            "malformed_host",
            "bracketed host %r is not an IPv6 literal" % (hostname,),
            url,
        )

    port, explicit_port = _parse_port(parts, scheme, policy, url)
    try:
        normalized = normalize_host(hostname)
    except SsrfCageError as exc:
        raise SsrfCageError(exc.code, exc.reason, url)

    if normalized.has_zone_id:
        raise _reject(
            "zone_id",
            "IPv6 zone identifiers are not allowed",
            url,
        )

    # The blocklist applies to IP literals as well as names. Checking it only
    # on the name path let a blocked_hosts entry such as "8.8.8.8" be
    # silently ignored when the URL used the literal directly.
    host_key = str(normalized.ip) if normalized.is_ip else normalized.host
    if policy.is_host_explicitly_blocked(host_key):
        raise _reject(
            "host_blocked",
            "host %r is on the policy blocklist" % (host_key,),
            url,
        )

    if normalized.is_ip:
        address = normalized.ip
        assert address is not None
        verdict = classify_ip(address, policy.allow_private_networks)
        if verdict is not None:
            category, detail = verdict
            if not (category == "metadata" and policy.allow_metadata_endpoints):
                code = "metadata_blocked" if category == "metadata" else "ip_blocked"
                raise _reject(code, detail, url)
        cidr = policy.matched_blocked_cidr(address)
        if cidr is not None:
            raise _reject(
                "cidr_blocked",
                "address %s matches blocked CIDR %s" % (address, cidr),
                url,
            )
    else:
        verdict_name = classify_hostname(normalized.host)
        if verdict_name is not None:
            category, detail = verdict_name
            if not (category == "metadata" and policy.allow_metadata_endpoints):
                code = "metadata_blocked" if category == "metadata" else "host_blocked"
                raise _reject(code, detail, url)

    if not policy.is_host_allowed(normalized.host):
        raise _reject(
            "host_not_allowed",
            "host %r is not on the allowlist" % (normalized.host,),
            url,
        )

    path = normalize_path(parts.path)
    query = parts.query
    host_text = str(normalized.ip) if normalized.is_ip else normalized.host
    netloc = "[%s]" % host_text if normalized.is_ipv6_literal else host_text
    if explicit_port:
        netloc = "%s:%d" % (netloc, port)
    canonical = "%s://%s%s" % (scheme, netloc, path)
    if query:
        canonical = "%s?%s" % (canonical, query)

    return ValidatedUrl(
        url=canonical,
        scheme=scheme,
        host=host_text,
        port=port,
        path=path,
        query=query,
        explicit_port=explicit_port,
        host_is_ip=normalized.is_ip,
        ip=normalized.ip,
    )


def is_same_origin(left: ValidatedUrl, right: ValidatedUrl) -> bool:
    """True when two validated URLs share scheme, host, and port."""
    return left.origin == right.origin


def audit_url(url: str, policy: Optional[GuardPolicy] = None) -> dict:
    """Non-throwing URL validation result for policy engines and CLIs."""
    try:
        validated = validate_url(url, policy)
    except SsrfCageError as exc:
        return {
            "ok": False,
            "code": exc.code,
            "detail": exc.reason,
            "url": exc.url,
        }
    return {
        "ok": True,
        "url": validated.url,
        "scheme": validated.scheme,
        "host": validated.host,
        "port": validated.port,
        "path": validated.path,
        "host_is_ip": validated.host_is_ip,
    }


def assert_safe_url(url: str, policy: Optional[GuardPolicy] = None) -> ValidatedUrl:
    """Throwing alias for :func:`validate_url` with a security-oriented name."""
    return validate_url(url, policy)


def audit_ip(value: str, policy: Optional[GuardPolicy] = None) -> dict:
    """Non-throwing IP validation result for resolver callbacks."""
    try:
        address = check_ip(value, policy)
    except SsrfCageError as exc:
        return {
            "ok": False,
            "code": exc.code,
            "detail": exc.reason,
            "ip": value,
        }
    return {"ok": True, "ip": str(address), "version": address.version}
