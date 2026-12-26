"""DNS resolution hooks that pin the address used for the real connection.

Resolving a name and then letting the HTTP client resolve it again is the
classic DNS rebinding window. ``resolve_and_validate`` closes that window by
returning the exact address the caller must connect to. The optional
``check_rebinding`` policy performs a second lookup and rejects unstable
answer sets for callers that want detection as well as pinning.
"""

from __future__ import annotations

import asyncio
import inspect
import socket
from dataclasses import dataclass
from typing import Awaitable, Callable, Iterable, Optional, Sequence, Tuple, Union

from .errors import SsrfCageError
from .policy import DEFAULT_POLICY, GuardPolicy
from .validator import ValidatedUrl, check_ip, validate_url

__all__ = [
    "Resolver",
    "AsyncResolver",
    "ResolvedUrl",
    "system_resolver",
    "resolve_and_validate",
    "resolve_and_validate_async",
]

Resolver = Callable[[str], Sequence[str]]
AsyncResolver = Callable[[str], Union[Sequence[str], Awaitable[Sequence[str]]]]


@dataclass(frozen=True)
class ResolvedUrl:
    """A validated URL plus the addresses its host resolves to.

    ``pinned_ip`` is the address to connect to. Passing it to the transport,
    or setting it as a ``Host`` header override on a connection to that IP,
    removes the second DNS lookup that rebinding attacks rely on.
    """

    url: str
    validated: ValidatedUrl
    addresses: Tuple[str, ...]
    pinned_ip: str

    def __post_init__(self) -> None:
        if not isinstance(self.addresses, tuple) or not self.addresses:
            raise TypeError("addresses must be a nonempty tuple")
        if any(not isinstance(address, str) for address in self.addresses):
            raise TypeError("every resolved address must be a string")
        if not isinstance(self.pinned_ip, str):
            raise TypeError("pinned_ip must be a string")
        if self.pinned_ip not in self.addresses:
            raise ValueError("pinned_ip must be one of the verified addresses")

    @property
    def scheme(self) -> str:
        return self.validated.scheme

    @property
    def host(self) -> str:
        return self.validated.host

    @property
    def port(self) -> int:
        return self.validated.port

    def verify(self, policy: Optional[GuardPolicy] = None) -> "ResolvedUrl":
        """Re-check every pinned address. Call immediately before connecting."""
        if not isinstance(self.pinned_ip, str):
            raise SsrfCageError("dns_invalid", "pinned_ip is not a string", self.url)
        if self.pinned_ip not in self.addresses:
            raise SsrfCageError(
                "dns_invalid",
                "pinned_ip is absent from the verified answer set",
                self.url,
            )
        check_ip(self.pinned_ip, policy, self.url)
        for address in self.addresses:
            check_ip(address, policy, self.url)
        return self


def system_resolver(host: str) -> Tuple[str, ...]:
    """Resolve ``host`` with :func:`socket.getaddrinfo`, preserving order."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SsrfCageError("dns_failure", "resolution of %r failed: %s" % (host, exc))
    except OSError as exc:
        raise SsrfCageError("dns_failure", "resolution of %r failed: %s" % (host, exc))

    seen = []
    for _family, _type, _proto, _canonname, sockaddr in infos:
        address = sockaddr[0]
        if address not in seen:
            seen.append(address)
    return tuple(seen)


def _validate_address_sequence(
    validated: ValidatedUrl,
    raw_addresses: Iterable[object],
    policy: GuardPolicy,
) -> Tuple[str, ...]:
    """Validate and deduplicate resolver output without trusting its order."""
    if isinstance(raw_addresses, (str, bytes)):
        raise SsrfCageError(
            "dns_invalid",
            "resolver returned a bare string instead of a sequence",
            validated.url,
        )

    try:
        answers = iter(raw_addresses)
    except TypeError:
        raise SsrfCageError(
            "dns_invalid",
            "resolver returned a non iterable %s instead of a sequence"
            % (type(raw_addresses).__name__,),
            validated.url,
        )

    addresses = []
    for item in answers:
        if not isinstance(item, str):
            raise SsrfCageError(
                "dns_invalid",
                "resolver returned a non string address %r" % (item,),
                validated.url,
            )
        address = check_ip(item, policy, validated.url)
        text = str(address)
        if text not in addresses:
            addresses.append(text)

    if not addresses:
        raise SsrfCageError(
            "dns_empty",
            "resolution of %r returned no addresses" % (validated.host,),
            validated.url,
        )
    return tuple(addresses)


def _make_resolved(validated: ValidatedUrl, addresses: Tuple[str, ...]) -> ResolvedUrl:
    return ResolvedUrl(
        url=validated.url,
        validated=validated,
        addresses=addresses,
        pinned_ip=addresses[0],
    )


def _call_sync_resolver(
    host: str,
    resolver: Optional[Resolver],
) -> Sequence[str]:
    if resolver is None:
        return system_resolver(host)
    if inspect.iscoroutinefunction(resolver):
        raise TypeError(
            "an async resolver was passed to the synchronous API, "
            "use resolve_and_validate_async instead"
        )
    try:
        result = resolver(host)
    except SsrfCageError:
        raise
    except (socket.gaierror, OSError) as exc:
        raise SsrfCageError("dns_failure", "resolution of %r failed: %s" % (host, exc))
    if inspect.isawaitable(result):
        close = getattr(result, "close", None)
        if close is not None:
            close()
        raise TypeError(
            "an async resolver was passed to the synchronous API, "
            "use resolve_and_validate_async instead"
        )
    return result


def _resolve_checked_sync(
    validated: ValidatedUrl,
    policy: GuardPolicy,
    resolver: Optional[Resolver],
) -> Tuple[str, ...]:
    first_raw = _call_sync_resolver(validated.host, resolver)
    first = _validate_address_sequence(validated, first_raw, policy)
    if not policy.check_rebinding:
        return first

    second_raw = _call_sync_resolver(validated.host, resolver)
    second = _validate_address_sequence(validated, second_raw, policy)
    if frozenset(first) != frozenset(second):
        raise SsrfCageError(
            "dns_rebinding",
            "resolution of %r changed between repeated lookups" % (validated.host,),
            validated.url,
        )
    return first


def resolve_and_validate(
    url: str,
    policy: Optional[GuardPolicy] = None,
    resolver: Optional[Resolver] = None,
) -> ResolvedUrl:
    """Validate ``url`` and pin the address its host resolves to.

    Every returned address is checked, so a name that resolves to a single
    private address is rejected even when other answers are public. When
    ``policy.check_rebinding`` is true the name is resolved twice and the
    answer sets must be identical apart from ordering.
    """
    policy = policy or DEFAULT_POLICY
    validated = validate_url(url, policy)

    if validated.host_is_ip:
        return ResolvedUrl(
            url=validated.url,
            validated=validated,
            addresses=(validated.host,),
            pinned_ip=validated.host,
        )

    return _make_resolved(
        validated,
        _resolve_checked_sync(validated, policy, resolver),
    )


async def _call_async_resolver(
    host: str,
    resolver: Optional[AsyncResolver],
) -> Sequence[str]:
    if resolver is None:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, system_resolver, host)
    try:
        raw = resolver(host)
        if inspect.isawaitable(raw):
            raw = await raw
    except SsrfCageError:
        raise
    except (socket.gaierror, OSError) as exc:
        raise SsrfCageError("dns_failure", "resolution of %r failed: %s" % (host, exc))
    return raw


async def _resolve_checked_async(
    validated: ValidatedUrl,
    policy: GuardPolicy,
    resolver: Optional[AsyncResolver],
) -> Tuple[str, ...]:
    first_raw = await _call_async_resolver(validated.host, resolver)
    first = _validate_address_sequence(validated, first_raw, policy)
    if not policy.check_rebinding:
        return first

    second_raw = await _call_async_resolver(validated.host, resolver)
    second = _validate_address_sequence(validated, second_raw, policy)
    if frozenset(first) != frozenset(second):
        raise SsrfCageError(
            "dns_rebinding",
            "resolution of %r changed between repeated lookups" % (validated.host,),
            validated.url,
        )
    return first


async def resolve_and_validate_async(
    url: str,
    policy: Optional[GuardPolicy] = None,
    resolver: Optional[AsyncResolver] = None,
) -> ResolvedUrl:
    """Async counterpart of :func:`resolve_and_validate`.

    ``resolver`` may be a coroutine function or a plain function returning a
    sequence. When omitted, the system resolver runs in the default executor.
    """
    policy = policy or DEFAULT_POLICY
    validated = validate_url(url, policy)

    if validated.host_is_ip:
        return ResolvedUrl(
            url=validated.url,
            validated=validated,
            addresses=(validated.host,),
            pinned_ip=validated.host,
        )

    return _make_resolved(
        validated,
        await _resolve_checked_async(validated, policy, resolver),
    )
