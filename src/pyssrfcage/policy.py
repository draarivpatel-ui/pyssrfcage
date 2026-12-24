"""Immutable policy objects describing what a URL is allowed to be."""

from __future__ import annotations

import functools
import ipaddress
from dataclasses import dataclass, field, replace
from typing import FrozenSet, Iterable, Optional, Tuple, Union

from .errors import SsrfCageError
from .ipguard import IPAddress, embedded_ipv4
from .normalize import normalize_host

__all__ = ["GuardPolicy", "DEFAULT_POLICY", "DEFAULT_PORTS"]

DEFAULT_PORTS = {"https": 443, "http": 80}


@functools.lru_cache(maxsize=64)
def _compile_cidrs(
    cidrs: Tuple[str, ...],
) -> Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...]:
    networks = []
    for cidr in cidrs:
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError as exc:
            raise ValueError("invalid blocked CIDR %r: %s" % (cidr, exc))
    return tuple(networks)


def _normalize_pattern(host: str) -> str:
    """Fold a configured host pattern into the canonical URL form.

    Patterns must go through the same host pipeline as URLs. Without this
    step a blocklist entry written as ``buecher.example`` in Unicode would
    never match the punycode spelling a URL produces, and a legacy IPv4 or
    an uncompressed IPv6 entry would never match the canonical literal.
    Every one of those is a silent blocklist bypass.
    """
    if not isinstance(host, str):
        raise ValueError("host patterns must be strings, got %r" % (host,))
    pattern = host.strip()
    if not pattern:
        raise ValueError("host pattern must not be empty")
    if pattern == "*":
        return pattern
    wildcard = pattern.startswith("*.")
    if wildcard:
        pattern = pattern[2:]
        if not pattern:
            raise ValueError("wildcard host pattern needs a suffix: %r" % (host,))
    try:
        folded = normalize_host(pattern).host
    except SsrfCageError as exc:
        raise ValueError("invalid host pattern %r: %s" % (host, exc.reason))
    return "*." + folded if wildcard else folded


def _unmapped(host: str) -> str:
    """Return the IPv4 spelling of an IPv4 mapped literal, or ``host`` itself.

    ``::ffff:8.8.8.8`` and ``8.8.8.8`` reach the same machine, so a blocklist
    entry for one has to cover the other.
    """
    if ":" not in host:
        return host
    try:
        mapped = ipaddress.IPv6Address(host).ipv4_mapped
    except ValueError:
        return host
    return host if mapped is None else str(mapped)


def _fold_candidate(host: str) -> str:
    """Canonicalise a host before comparing it with the configured patterns."""
    if not isinstance(host, str):
        return host
    try:
        return normalize_host(host).host
    except SsrfCageError:
        # Not a valid host on its own. Keep the previous best effort fold so
        # a comparison fails closed instead of raising during validation.
        candidate = host.strip().lower().rstrip(".")
        if candidate.startswith("[") and candidate.endswith("]"):
            candidate = candidate[1:-1]
        return candidate


@dataclass(frozen=True)
class GuardPolicy:
    """Rules applied by :func:`pyssrfcage.validate_url` and friends.

    The default policy is deliberately strict: HTTPS only, no credentials,
    standard ports only, and every non public address rejected.
    """

    allow_http: bool = False
    allow_private_networks: bool = False
    allow_metadata_endpoints: bool = False
    allow_downgrade: bool = False
    allow_userinfo: bool = False
    allowed_hosts: Optional[FrozenSet[str]] = None
    blocked_hosts: FrozenSet[str] = field(default_factory=frozenset)
    allowed_ports: Optional[FrozenSet[int]] = None
    blocked_cidrs: Tuple[str, ...] = ()
    max_redirects: int = 5
    max_url_length: int = 8192
    check_rebinding: bool = False

    def __post_init__(self) -> None:
        if self.max_redirects < 0:
            raise ValueError("max_redirects must be zero or greater")
        if self.max_url_length < 1:
            raise ValueError("max_url_length must be positive")

        # One entry may be given as plain text, and a generator can be read only
        # once. Empty text is a list without entries, and so is None in a block list.
        for name in ("allowed_hosts", "allowed_ports", "blocked_hosts", "blocked_cidrs"):
            entries = getattr(self, name)
            if entries is None and name.startswith("blocked"):
                entries = ()
            if entries is not None:
                entries = ((entries,) if entries else ()) if isinstance(entries, str) else tuple(entries)
                object.__setattr__(self, name, entries)
        if self.allowed_hosts is not None:
            normalized = frozenset(
                _normalize_pattern(host) for host in self.allowed_hosts
            )
            object.__setattr__(self, "allowed_hosts", normalized)
        object.__setattr__(
            self,
            "blocked_hosts",
            frozenset(_normalize_pattern(host) for host in self.blocked_hosts),
        )
        if self.allowed_ports is not None:
            for port in self.allowed_ports:
                if not isinstance(port, int) or isinstance(port, bool):
                    raise ValueError("allowed_ports must contain integers")
                if not 1 <= port <= 65535:
                    raise ValueError("allowed port %r is outside 1-65535" % (port,))
            object.__setattr__(
                self, "allowed_ports", frozenset(int(port) for port in self.allowed_ports)
            )
        _compile_cidrs(self.blocked_cidrs)

    @property
    def schemes(self) -> FrozenSet[str]:
        """Schemes accepted by this policy."""
        if self.allow_http:
            return frozenset({"https", "http"})
        return frozenset({"https"})

    def default_port(self, scheme: str) -> Optional[int]:
        return DEFAULT_PORTS.get(scheme)

    def is_port_allowed(self, scheme: str, port: int) -> bool:
        if self.allowed_ports is not None:
            return port in self.allowed_ports
        default = self.default_port(scheme)
        return default is not None and port == default

    def is_host_allowed(self, host: str) -> bool:
        """Check the allowlist. An empty allowlist means every host is allowed."""
        if self.allowed_hosts is None:
            return True
        candidate = _fold_candidate(host)
        if not isinstance(candidate, str):
            return False
        for pattern in self.allowed_hosts:
            if pattern.startswith("*."):
                if candidate.endswith(pattern[1:]) and candidate != pattern[2:]:
                    return True
            elif candidate == pattern:
                return True
        return False

    def is_host_explicitly_blocked(self, host: str) -> bool:
        if not self.blocked_hosts:
            return False
        candidate = _fold_candidate(host)
        if not isinstance(candidate, str):
            return False
        candidate = _unmapped(candidate)
        for pattern in self.blocked_hosts:
            if pattern.startswith("*."):
                if candidate.endswith(pattern[1:]) and candidate != pattern[2:]:
                    return True
            elif pattern == "*" or candidate == _unmapped(pattern):
                return True
        return False

    def matched_blocked_cidr(self, address: IPAddress) -> Optional[str]:
        """Return the blocked CIDR containing ``address``, or ``None``.

        IPv6 addresses that tunnel an IPv4 address are also checked through
        every embedded IPv4 address. Without that step a caller who blocks
        ``10.1.0.0/16`` would still accept ``https://[::ffff:10.1.2.3]/``,
        because the outer address is IPv6 and never compares equal to an
        IPv4 network.
        """
        networks = _compile_cidrs(self.blocked_cidrs)
        if not networks:
            return None
        candidates: Tuple[IPAddress, ...] = (address,)
        if isinstance(address, ipaddress.IPv6Address):
            embedded = tuple(inner for _label, inner in embedded_ipv4(address))
            if embedded:
                candidates = (address,) + embedded
        for candidate in candidates:
            for network in networks:
                if candidate in network:
                    return str(network)
        return None

    def with_overrides(self, **changes: object) -> "GuardPolicy":
        """Return a copy of this policy with ``changes`` applied."""
        return replace(self, **changes)

    @classmethod
    def allowlist(cls, hosts: Iterable[str], **kwargs: object) -> "GuardPolicy":
        """Build a policy that only accepts the given hosts."""
        return cls(allowed_hosts=frozenset(hosts), **kwargs)  # type: ignore[arg-type]


#: The policy used when a caller does not supply one.
DEFAULT_POLICY = GuardPolicy()
