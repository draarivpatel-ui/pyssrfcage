"""Structured error types raised by :mod:`pyssrfcage`.

Every rejection carries a stable machine readable ``code`` so callers can map
failures onto their own error handlers without string matching prose.
"""

from __future__ import annotations

import re
from typing import Dict, Optional

__all__ = ["SsrfCageError", "CODES", "redact_input"]

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_USERINFO_RE = re.compile(r"//[^/?#]*@")
# "//user:password@host" and "https:user:password@host" are read as URLs too.
_AUTHORITY_START_RE = re.compile(r"[\x00-\x20\s\ufeff]*(?:[A-Za-z][A-Za-z0-9+.\t\r\n-]*:)?[\s/\\]*")
_AUTHORITY_END_RE = re.compile(r"[/?#]|$")


def redact_input(value: Optional[str]) -> Optional[str]:
    """Return a bounded form of input with URL credentials masked."""
    if value is None:
        return None
    text = str(value)
    start_match = _AUTHORITY_START_RE.match(text)
    start = start_match.end() if start_match else 0
    end_match = _AUTHORITY_END_RE.search(text, start)
    at = text.rfind("@", start, end_match.start() if end_match else len(text))
    if at >= 0 and (start or ":" in text[:at]):
        text = text[:start] + "[redacted]" + text[at:]
    text = _USERINFO_RE.sub("//[redacted]@", text)
    text = _CONTROL_RE.sub("?", text)
    if len(text) > 240:
        text = text[:240] + "...[truncated]"
    return text


#: Mapping of every ``SsrfCageError.code`` to a short human readable summary.
CODES: Dict[str, str] = {
    "empty_url": "URL is empty or not a string",
    "url_too_long": "URL exceeds the configured maximum length",
    "malformed_url": "URL cannot be parsed",
    "scheme_missing": "URL is missing a scheme",
    "scheme_not_allowed": "URL scheme is not on the allowlist",
    "host_missing": "URL is missing a host",
    "malformed_host": "Host is not a valid DNS name or IP literal",
    "host_not_allowed": "Host is not on the allowlist",
    "host_blocked": "Host is on the blocklist",
    "userinfo_not_allowed": "URL carries userinfo credentials",
    "control_char": "URL contains control characters",
    "null_byte": "URL contains a null byte",
    "backslash": "URL contains a backslash",
    "whitespace": "URL contains whitespace",
    "port_invalid": "URL port is not a valid TCP port",
    "port_not_allowed": "URL port is not on the allowlist",
    "ip_blocked": "Address is in a non-public range",
    "metadata_blocked": "Address is a cloud metadata endpoint",
    "cidr_blocked": "Address matches a caller supplied blocked CIDR",
    "zone_id": "IPv6 address carries a zone identifier",
    "dns_failure": "DNS resolution failed",
    "dns_empty": "DNS resolution returned no addresses",
    "dns_invalid": "DNS resolution returned an unparseable address",
    "dns_rebinding": "DNS answers changed between repeated lookups",
    "redirect_limit": "Redirect chain exceeds the hop limit",
    "redirect_loop": "Redirect chain returns to a URL already visited",
    "redirect_invalid": "Redirect location is not a valid URL",
    "insecure_redirect": "Redirect downgrades HTTPS to plain HTTP",
    "method_invalid": "HTTP method is not a valid token",
    "header_invalid": "HTTP header name or value is invalid",
    "request_timeout": "Request exceeded its total time limit",
    "response_too_large": "Response body exceeds the configured size limit",
    "response_invalid": "HTTP response cannot be parsed safely",
    "request_failed": "Pinned request failed",
    "tls_failed": "TLS certificate verification or handshake failed",
}


class SsrfCageError(Exception):
    """Raised when URL validation or a guarded operation fails.

    Attributes:
        code: stable identifier, always one of the keys in :data:`CODES`.
        reason: human readable explanation of the rejection.
        url: the offending URL when it is known, with credentials masked.
    """

    __slots__ = ("code", "reason", "url")

    def __init__(self, code: str, reason: str, url: Optional[str] = None) -> None:
        self.code = code
        self.reason = reason
        self.url = redact_input(url)
        message = "%s: %s" % (code, reason)
        if self.url is not None:
            message = "%s (url=%r)" % (message, self.url)
        super().__init__(message)

    def to_dict(self) -> Dict[str, Optional[str]]:
        """Return a JSON serialisable representation of the failure."""
        return {"code": self.code, "reason": self.reason, "url": self.url}

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return "SsrfCageError(code=%r, url=%r)" % (self.code, self.url)
