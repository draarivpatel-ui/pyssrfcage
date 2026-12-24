"""Command line interface: ``python -m pyssrfcage check <url>``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .errors import SsrfCageError
from .policy import GuardPolicy
from .redirect import validate_redirect_chain
from .resolver import resolve_and_validate
from .validator import validate_url

__all__ = ["main", "build_parser"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pyssrfcage",
        description="Reject SSRF unsafe URLs before you fetch them.",
    )
    parser.add_argument("--version", action="version", version="pyssrfcage 1.1.2")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="validate a single URL")
    check.add_argument("url", help="the URL to check")
    check.add_argument(
        "--allow-http",
        action="store_true",
        help="permit plain http URLs on port 80",
    )
    check.add_argument(
        "--allow-private",
        action="store_true",
        help="permit RFC1918 and IPv6 unique local addresses",
    )
    check.add_argument(
        "--allow-metadata",
        action="store_true",
        help="permit cloud metadata endpoints, dangerous",
    )
    check.add_argument(
        "--allow-downgrade",
        action="store_true",
        help="permit a redirect from https to http",
    )
    check.add_argument(
        "--allowed-host",
        action="append",
        default=None,
        metavar="HOST",
        help="restrict to this host, repeatable, *.example.com matches subdomains",
    )
    check.add_argument(
        "--allowed-port",
        action="append",
        default=None,
        type=int,
        metavar="PORT",
        help="add an allowed port, repeatable",
    )
    check.add_argument(
        "--blocked-cidr",
        action="append",
        default=None,
        metavar="CIDR",
        help="block an additional CIDR range, repeatable",
    )
    check.add_argument(
        "--redirect",
        action="append",
        default=None,
        metavar="LOCATION",
        help="append a redirect Location value, repeatable",
    )
    check.add_argument(
        "--max-redirects",
        type=int,
        default=5,
        metavar="N",
        help="maximum redirect hops, default 5",
    )
    check.add_argument(
        "--resolve",
        action="store_true",
        help="resolve DNS, check every answer and print the pinned address",
    )
    check.add_argument(
        "--check-rebinding",
        action="store_true",
        help="resolve twice and reject changed DNS answer sets",
    )
    check.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit machine readable JSON",
    )
    return parser


def _policy_from_args(args: argparse.Namespace) -> GuardPolicy:
    allowed_ports = frozenset(args.allowed_port) if args.allowed_port else None
    allowed_hosts = frozenset(host.lower() for host in args.allowed_host) if args.allowed_host else None
    blocked_cidrs = tuple(args.blocked_cidr) if args.blocked_cidr else ()
    return GuardPolicy(
        allow_http=args.allow_http,
        allow_private_networks=args.allow_private,
        allow_metadata_endpoints=args.allow_metadata,
        allow_downgrade=args.allow_downgrade,
        allowed_hosts=allowed_hosts,
        allowed_ports=allowed_ports,
        blocked_cidrs=blocked_cidrs,
        max_redirects=args.max_redirects,
        check_rebinding=args.check_rebinding,
    )


def _emit(payload: dict, as_json: bool, text: str, stream) -> None:
    if as_json:
        stream.write(json.dumps(payload, sort_keys=True) + "\n")
    else:
        stream.write(text + "\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "check":
        parser.error("unknown command %r" % (args.command,))

    try:
        policy = _policy_from_args(args)
    except ValueError as exc:
        sys.stderr.write("error: %s\n" % (exc,))
        return 2

    resolver = None
    if args.resolve:
        from .resolver import system_resolver

        resolver = system_resolver

    try:
        if args.redirect:
            if resolver is not None:
                # validate_redirect_chain resolves the hops, not the start URL.
                resolve_and_validate(args.url, policy, resolver)
            chain = validate_redirect_chain(args.url, args.redirect, policy, resolver)
            payload = {
                "ok": True,
                "url": chain.start.url,
                "finalUrl": chain.final_url,
                "hops": chain.total_hops,
                "crossOriginHops": len(chain.cross_origin_hops),
                "strippedHeaders": list(chain.stripped_headers),
                "downgraded": chain.downgraded,
            }
            if chain.final_resolved is not None:
                payload["pinnedIp"] = chain.final_resolved.pinned_ip
                payload["addresses"] = list(chain.final_resolved.addresses)
            text = "OK %s (final %s, %d hops)" % (
                chain.start.url,
                chain.final_url,
                chain.total_hops,
            )
            if chain.final_resolved is not None:
                text += " pinned %s" % chain.final_resolved.pinned_ip
            _emit(payload, args.as_json, text, sys.stdout)
            return 0

        if resolver is not None:
            resolved = resolve_and_validate(args.url, policy, resolver)
            payload = {
                "ok": True,
                "url": resolved.url,
                "pinnedIp": resolved.pinned_ip,
                "addresses": list(resolved.addresses),
            }
            text = "OK %s pinned %s" % (resolved.url, resolved.pinned_ip)
            _emit(payload, args.as_json, text, sys.stdout)
            return 0

        validated = validate_url(args.url, policy)
        payload = {"ok": True, "url": validated.url}
        _emit(payload, args.as_json, "OK %s" % (validated.url,), sys.stdout)
        return 0
    except SsrfCageError as exc:
        payload = {"ok": False, "error": exc.to_dict()}
        text = "BLOCKED %s: %s" % (exc.code, exc.reason)
        _emit(payload, args.as_json, text, sys.stdout)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
