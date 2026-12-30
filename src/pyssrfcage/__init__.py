"""pyssrfcage: SSRF, DNS rebinding, and redirect chain protection.

Zero runtime dependencies. Standard library only.

    >>> from pyssrfcage import validate_url, SsrfCageError
    >>> validate_url("https://example.com/").url
    'https://example.com/'
    >>> validate_url("https://169.254.169.254/latest/meta-data/")
    Traceback (most recent call last):
        ...
    pyssrfcage.errors.SsrfCageError: metadata_blocked: cloud metadata endpoint 169.254.169.254 ...
"""

from __future__ import annotations

from .errors import CODES, SsrfCageError, redact_input
from .ipguard import classify_ip, classify_hostname, embedded_ipv4, parse_ipv4_legacy
from .normalize import NormalizedHost, normalize_host
from .policy import DEFAULT_POLICY, GuardPolicy
from .redirect import (
    SENSITIVE_HEADERS,
    RedirectChain,
    RedirectDecision,
    RedirectHop,
    check_redirect,
    strip_sensitive_headers,
    validate_redirect_chain,
)
from .resolver import (
    ResolvedUrl,
    resolve_and_validate,
    resolve_and_validate_async,
    system_resolver,
)
from .scan import ScanFinding, ScanResult, scan_tool_arguments
from .transport import PinnedResponse, pinned_request
from .validator import (
    ValidatedUrl,
    assert_safe_url,
    audit_ip,
    audit_url,
    check_ip,
    is_same_origin,
    validate_url,
)

__version__ = "1.2.0"

__all__ = [
    "CODES",
    "DEFAULT_POLICY",
    "GuardPolicy",
    "NormalizedHost",
    "PinnedResponse",
    "RedirectChain",
    "RedirectDecision",
    "RedirectHop",
    "ResolvedUrl",
    "SENSITIVE_HEADERS",
    "ScanFinding",
    "ScanResult",
    "SsrfCageError",
    "ValidatedUrl",
    "__version__",
    "assert_safe_url",
    "audit_ip",
    "audit_url",
    "check_ip",
    "check_redirect",
    "classify_hostname",
    "classify_ip",
    "embedded_ipv4",
    "is_same_origin",
    "normalize_host",
    "parse_ipv4_legacy",
    "pinned_request",
    "redact_input",
    "resolve_and_validate",
    "resolve_and_validate_async",
    "scan_tool_arguments",
    "strip_sensitive_headers",
    "system_resolver",
    "validate_redirect_chain",
    "validate_url",
]
