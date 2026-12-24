"""Bounded recursive scanner for nested tool arguments.

The scanner finds URL-shaped strings in ordinary JSON-like dictionaries and
lists. It never evaluates input, never follows object attributes, and treats
cycles or hostile containers as data rather than control flow.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from .errors import SsrfCageError, redact_input
from .policy import DEFAULT_POLICY, GuardPolicy
from .validator import validate_url

__all__ = ["ScanFinding", "ScanResult", "scan_tool_arguments"]

_URL_KEY_RE = re.compile(
    r"^(url|uri|href|link|target|endpoint|website|webhook|callback|redirect|"
    r"redirect_uri|next|return_to|image_url|avatar_url|src|dest|destination)$",
    re.IGNORECASE,
)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HIERARCHICAL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
# HTTP clients accept these schemes even without slashes, so "https:127.0.0.1"
# is a real network destination.
_SPECIAL_SCHEME_RE = re.compile(r"^(https?|wss?|ftp|file):", re.IGNORECASE)
# URL parsers drop leading spaces and control characters, and drop tabs and
# newlines anywhere, so " https://127.0.0.1/" still reaches loopback.
# Python HTTP clients also drop leading non-ASCII spaces, and JavaScript trim()
# drops a byte order mark.
_LEADING_IGNORED_RE = re.compile(r"^[\x00-\x20\s\ufeff]+")
_IGNORED_ANYWHERE_RE = re.compile(r"[\t\n\r]")


@dataclass(frozen=True)
class ScanFinding:
    """One URL-shaped value discovered during a scan."""

    path: str
    value: str
    ok: bool
    code: Optional[str] = None
    detail: Optional[str] = None
    normalized: Optional[str] = None


@dataclass(frozen=True)
class ScanResult:
    """Aggregate result returned by :func:`scan_tool_arguments`."""

    ok: bool
    findings: Tuple[ScanFinding, ...]
    rejected: int
    scanned: int
    truncated: bool


def _looks_like_url(value: str) -> bool:
    text = _LEADING_IGNORED_RE.sub("", value)
    # Only well-known schemes are looked for after joining lines, so prose with
    # a URL on its second line is not mistaken for one long unknown scheme.
    return bool(
        _HIERARCHICAL_RE.match(text)
        or _SPECIAL_SCHEME_RE.match(_IGNORED_ANYWHERE_RE.sub("", text))
    )


def _looks_like_url_value(value: str) -> bool:
    # Here the whole string is the destination, so read it as a browser does:
    # "java\nscript:" is "javascript:" and "/\n/host" is "//host".
    text = _IGNORED_ANYWHERE_RE.sub("", _LEADING_IGNORED_RE.sub("", value))
    # Browsers read a backslash as a slash, so a leading pair of them means "//".
    return bool(_SCHEME_RE.match(text) or text[:2].replace("\\", "/") == "//")


def _validate_for_scan(value: str, path: str, policy: GuardPolicy) -> ScanFinding:
    shown = redact_input(value) or ""
    try:
        validated = validate_url(value, policy)
    except SsrfCageError as exc:
        return ScanFinding(
            path=path,
            value=shown,
            ok=False,
            code=exc.code,
            detail=exc.reason,
        )
    return ScanFinding(
        path=path,
        value=shown,
        ok=True,
        normalized=validated.url,
    )


def scan_tool_arguments(
    value: Any,
    policy: Optional[GuardPolicy] = None,
    max_depth: int = 12,
    max_nodes: int = 10000,
) -> ScanResult:
    """Scan nested dictionaries, tuples and lists for unsafe URLs.

    Strings that look like absolute URLs are checked wherever they occur.
    Strings under URL-named keys are checked more broadly so scheme-relative
    callbacks and unusual schemes cannot slip through a tool schema. When a
    bound stops the scan early, ``truncated`` is true and ``ok`` is false,
    because an incomplete scan cannot approve its input.
    """
    policy = policy or DEFAULT_POLICY
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0:
        raise ValueError("max_depth must be a nonnegative integer")
    if not isinstance(max_nodes, int) or isinstance(max_nodes, bool) or max_nodes < 1:
        raise ValueError("max_nodes must be a positive integer")

    findings: List[ScanFinding] = []
    seen = set()
    state = {"nodes": 0, "truncated": False}

    def visit(node: Any, path: str, depth: int, url_key: bool = False) -> None:
        state["nodes"] += 1
        if state["nodes"] > max_nodes:
            state["truncated"] = True
            return
        if depth > max_depth:
            state["truncated"] = True
            return
        if isinstance(node, str):
            if _looks_like_url(node) or (url_key and _looks_like_url_value(node)):
                findings.append(_validate_for_scan(node, path, policy))
            return
        if isinstance(node, (list, tuple)):
            marker = id(node)
            if marker in seen:
                return
            seen.add(marker)
            for index, child in enumerate(node):
                if state["nodes"] > max_nodes:
                    state["truncated"] = True
                    break
                visit(child, "%s[%d]" % (path, index), depth + 1, url_key)
            return
        if isinstance(node, dict):
            marker = id(node)
            if marker in seen:
                return
            seen.add(marker)
            for key, child in node.items():
                if state["nodes"] > max_nodes:
                    state["truncated"] = True
                    break
                key_text = key if isinstance(key, str) else str(key)
                child_path = "%s.%s" % (path, key_text)
                names_url = _URL_KEY_RE.match(key_text) is not None
                if isinstance(child, str) and names_url and _looks_like_url_value(child):
                    findings.append(_validate_for_scan(child, child_path, policy))
                else:
                    visit(child, child_path, depth + 1, names_url and not isinstance(child, dict))
            return

    visit(value, "$", 0)
    rejected = sum(1 for finding in findings if not finding.ok)
    return ScanResult(
        ok=rejected == 0 and not state["truncated"],
        findings=tuple(findings),
        rejected=rejected,
        scanned=len(findings),
        truncated=state["truncated"],
    )
