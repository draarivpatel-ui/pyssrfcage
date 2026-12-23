"""Host canonicalisation for URL security checks.

The goal is a single canonical spelling for every host so that allowlists and
blocklists cannot be bypassed with an alternate encoding of the same target.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Optional, Union
from urllib.parse import unquote

from .errors import SsrfCageError
from .ipguard import IPAddress, parse_ipv4_legacy

__all__ = ["NormalizedHost", "normalize_host", "normalize_path"]

_ALLOWED_LABEL_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_")


@dataclass(frozen=True)
class NormalizedHost:
    """A host reduced to its canonical ASCII form."""

    host: str
    original: str
    is_ip: bool = False
    ip: Optional[IPAddress] = None
    has_zone_id: bool = False
    is_ipv6_literal: bool = False


def _reject(reason: str, url: Optional[str] = None) -> "SsrfCageError":
    return SsrfCageError("malformed_host", reason, url)


def _looks_like_ipv4_number(host: str) -> bool:
    """True when the final label is numeric, which browsers read as IPv4."""
    last = host.rsplit(".", 1)[-1] if host else ""
    if not last:
        return False
    lowered = last.lower()
    if lowered.startswith("0x"):
        return all(ch in "0123456789abcdef" for ch in lowered[2:]) and len(lowered) > 2
    return last.isdigit()


def _validate_ascii_labels(host: str) -> None:
    if len(host) > 253:
        raise _reject("host is longer than 253 characters")
    labels = host.split(".")
    for label in labels:
        if not label:
            raise _reject("host contains an empty label")
        if len(label) > 63:
            raise _reject("host label is longer than 63 characters")
        if not set(label) <= _ALLOWED_LABEL_CHARS:
            bad = sorted(set(label) - _ALLOWED_LABEL_CHARS)
            raise _reject("host label contains illegal characters: %r" % (bad,))


def _decode_punycode_labels(host: str) -> None:
    """Reject dangling ``xn--`` labels that do not decode to Unicode."""
    for label in host.split("."):
        if not label.startswith("xn--"):
            continue
        payload = label[4:]
        if not payload:
            raise _reject("host contains an empty punycode label")
        try:
            payload.encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            raise _reject("host contains an invalid punycode label %r" % (label,))


def normalize_host(raw_host: str) -> NormalizedHost:
    """Canonicalise ``raw_host`` and classify it as a name or an IP literal.

    Raises:
        SsrfCageError: with code ``malformed_host`` when the host is empty or
            cannot be represented unambiguously.
    """
    original = raw_host
    if raw_host is None:
        raise _reject("host is missing")
    host = raw_host.strip()
    if not host:
        raise _reject("host is empty")

    bracketed = host.startswith("[") and host.endswith("]")
    if bracketed:
        host = host[1:-1]
    if not host:
        raise _reject("host is empty")

    try:
        host = unquote(host, errors="strict")
    except UnicodeDecodeError:
        raise _reject("host contains an invalid percent escape")
    if not host:
        raise _reject("host is empty after percent decoding")

    if ":" in host:
        zone_id = False
        if "%" in host:
            head, _, tail = host.partition("%")
            zone_id = True
            if not head:
                raise _reject("host is empty before the zone identifier")
            host = head
        address = _parse_ipv6(host.rstrip("."))
        return NormalizedHost(
            host=str(address),
            original=original,
            is_ip=True,
            ip=address,
            has_zone_id=zone_id,
            is_ipv6_literal=True,
        )

    if bracketed:
        raise _reject("bracketed host %r is not an IPv6 literal" % (host,))

    host = host.rstrip(".")
    if not host:
        raise _reject("host is only dots")
    host = host.lower()

    ascii_host = host
    if any(ord(ch) > 127 for ch in host):
        try:
            ascii_host = host.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            raise _reject("host cannot be encoded as IDNA")
        ascii_host = ascii_host.rstrip(".")

    _validate_ascii_labels(ascii_host)
    _decode_punycode_labels(ascii_host)

    literal = parse_ipv4_legacy(ascii_host)
    if literal is not None:
        return NormalizedHost(
            host=str(literal),
            original=original,
            is_ip=True,
            ip=literal,
        )

    if _looks_like_ipv4_number(ascii_host):
        raise _reject(
            "host %r looks like a numeric IPv4 address but is not a valid one"
            % (ascii_host,)
        )

    return NormalizedHost(host=ascii_host, original=original)


def _parse_ipv6(host: str) -> ipaddress.IPv6Address:
    try:
        return ipaddress.IPv6Address(host)
    except ValueError:
        raise _reject("host %r is not a valid IPv6 literal" % (host,))


def normalize_path(path: str) -> str:
    """Remove dot segments from ``path`` and guarantee a leading slash.

    Empty segments are kept, as RFC 3986 and browsers do, because servers may
    treat ``/a//b`` and ``/a/b`` as different resources.
    """
    if not path.startswith("/"):
        path = "/" + path
    parts = path.split("/")[1:]
    segments = []
    for segment in parts:
        if segment == "..":
            if segments:
                segments.pop()
        elif segment != ".":
            segments.append(segment)
    if parts[-1] in (".", ".."):
        segments.append("")
    return "/" + "/".join(segments)
