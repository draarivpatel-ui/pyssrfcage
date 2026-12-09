"""FastAPI dependency helpers for pyssrfcage."""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from ..errors import SsrfCageError
from ..policy import GuardPolicy
from ..validator import ValidatedUrl, validate_url

__all__ = ["make_guarded_url", "guarded_url_error"]


def make_guarded_url(
    policy: Optional[GuardPolicy] = None,
) -> Callable[[str], ValidatedUrl]:
    """Return a FastAPI dependency that validates a URL string."""

    def guarded_url(url: str) -> ValidatedUrl:
        return validate_url(url, policy)

    return guarded_url


def guarded_url_error(exc: SsrfCageError) -> Dict[str, Any]:
    """Map an SsrfCageError to an HTTP 400 response body."""
    return {
        "status_code": 400,
        "detail": {
            "code": exc.code,
            "reason": exc.reason,
        },
    }
