"""Flask redirect helper for pyssrfcage."""

from __future__ import annotations

from typing import Any, Optional

from ..policy import GuardPolicy
from ..redirect import check_redirect

__all__ = ["safe_redirect"]


def safe_redirect(
    current_url: str,
    location: str,
    policy: Optional[GuardPolicy] = None,
    code: int = 302,
) -> Any:
    """Return a Flask redirect to ``location`` if ``policy`` accepts it.

    ``current_url`` is the URL a relative ``location`` starts from, and it has
    to pass ``policy`` too. The response points to the canonical target.
    Raises :class:`SsrfCageError` when either URL is refused.
    """
    target = check_redirect(current_url, location, policy).to_url
    # Imported here so that the module loads, and refuses, without Flask.
    from flask import redirect

    return redirect(target.url, code=code)
