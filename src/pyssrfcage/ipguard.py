"""IP literal classification: blocked ranges, metadata endpoints, embedded IPv4.

The rules are expressed as explicit networks rather than ``ipaddress``
properties such as ``is_global`` because those differ between Python releases.
Deterministic answers matter more than convenience for a security boundary.
"""

from __future__ import annotations

import ipaddress
from typing import List, Optional, Tuple, Union

__all__ = [
    "IPAddress",
    "METADATA_IPV4",
    "METADATA_IPV6",
    "METADATA_HOSTNAMES",
    "BLOCKED_HOST_SUFFIXES",
    "SIX_TO_FOUR",
    "TEREDO",
    "NAT64",
    "NAT64_LOCAL",
    "IPV4_TRANSLATED",
    "classify_ip",
    "embedded_ipv4",
    "classify_hostname",
    "parse_ipv4_legacy",
]

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

#: Cloud metadata services reachable over IPv4.
METADATA_IPV4: Tuple[ipaddress.IPv4Address, ...] = (
    ipaddress.IPv4Address("169.254.169.254"),  # AWS, GCP, Azure, OpenStack
    ipaddress.IPv4Address("169.254.170.2"),  # AWS ECS task credentials
    ipaddress.IPv4Address("169.254.170.23"),  # AWS EKS Pod Identity
    ipaddress.IPv4Address("169.254.169.123"),  # AWS NTP, still sensitive
    ipaddress.IPv4Address("169.254.169.253"),  # AWS DNS
    ipaddress.IPv4Address("100.100.100.200"),  # Alibaba Cloud
    ipaddress.IPv4Address("192.0.0.192"),  # Oracle Cloud
    ipaddress.IPv4Address("168.63.129.16"),  # Azure platform services
)

#: Cloud metadata services reachable over IPv6.
METADATA_IPV6: Tuple[ipaddress.IPv6Address, ...] = (
    ipaddress.IPv6Address("fd00:ec2::254"),  # AWS IPv6 IMDS
    ipaddress.IPv6Address("fd00:ec2::23"),  # AWS EKS Pod Identity
    ipaddress.IPv6Address("fd00:ec2::123"),  # AWS NTP, still sensitive
    ipaddress.IPv6Address("fd00:ec2::253"),  # AWS DNS
    ipaddress.IPv6Address("fd20:ce::254"),  # GCP IPv6 metadata server
    ipaddress.IPv6Address("fd00:c1::a9fe:a9fe"),  # Oracle Cloud IPv6 IMDS
)

#: Hostnames that always resolve to a metadata service or the local machine.
METADATA_HOSTNAMES: Tuple[str, ...] = (
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
    "metadata.azure.com",
    "kubernetes.default",
    "kubernetes.default.svc",
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "broadcasthost",
)

#: Reserved special use suffixes (RFC 6761, RFC 6762, RFC 7686 and RFC 8375),
#: plus the reverse lookup zones, which never name a web server.
BLOCKED_HOST_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".onion",
)

SIX_TO_FOUR = ipaddress.IPv6Network("2002::/16")
TEREDO = ipaddress.IPv6Network("2001::/32")
NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
IPV4_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")

#: (network, category) pairs, ordered from most specific to least specific.
IPV4_RULES: Tuple[Tuple[ipaddress.IPv4Network, str], ...] = (
    (ipaddress.IPv4Network("169.254.0.0/16"), "link_local"),
    (ipaddress.IPv4Network("127.0.0.0/8"), "loopback"),
    (ipaddress.IPv4Network("0.0.0.0/8"), "unspecified"),
    (ipaddress.IPv4Network("10.0.0.0/8"), "private"),
    (ipaddress.IPv4Network("172.16.0.0/12"), "private"),
    (ipaddress.IPv4Network("192.168.0.0/16"), "private"),
    (ipaddress.IPv4Network("100.64.0.0/10"), "cgnat"),
    (ipaddress.IPv4Network("192.0.0.0/24"), "ietf_reserved"),
    (ipaddress.IPv4Network("192.31.196.0/24"), "as112"),
    (ipaddress.IPv4Network("192.52.193.0/24"), "amt"),
    (ipaddress.IPv4Network("192.175.48.0/24"), "direct_delegation_as112"),
    (ipaddress.IPv4Network("192.0.2.0/24"), "documentation"),
    (ipaddress.IPv4Network("198.51.100.0/24"), "documentation"),
    (ipaddress.IPv4Network("203.0.113.0/24"), "documentation"),
    (ipaddress.IPv4Network("198.18.0.0/15"), "benchmark"),
    (ipaddress.IPv4Network("192.88.99.0/24"), "six_to_four_relay"),
    (ipaddress.IPv4Network("224.0.0.0/4"), "multicast"),
    (ipaddress.IPv4Network("240.0.0.0/4"), "reserved"),
)

IPV6_RULES: Tuple[Tuple[ipaddress.IPv6Network, str], ...] = (
    (ipaddress.IPv6Network("::1/128"), "loopback"),
    (ipaddress.IPv6Network("::/128"), "unspecified"),
    (ipaddress.IPv6Network("::/96"), "ipv4_compatible"),
    (ipaddress.IPv6Network("fe80::/10"), "link_local"),
    (ipaddress.IPv6Network("fc00::/7"), "unique_local"),
    (ipaddress.IPv6Network("ff00::/8"), "multicast"),
    (ipaddress.IPv6Network("2001:db8::/32"), "documentation"),
    (ipaddress.IPv6Network("3fff::/20"), "documentation"),
    (ipaddress.IPv6Network("100::/64"), "discard"),
    (ipaddress.IPv6Network("2001:2::/48"), "benchmark"),
    (ipaddress.IPv6Network("2001:3::/32"), "amt"),
    (ipaddress.IPv6Network("2001:4:112::/48"), "as112"),
    (ipaddress.IPv6Network("2001:10::/28"), "orchid_deprecated"),
    (ipaddress.IPv6Network("2001:20::/28"), "orchidv2"),
    (ipaddress.IPv6Network("2001:30::/28"), "drone_remote_id"),
    (ipaddress.IPv6Network("2001::/32"), "teredo"),
    (ipaddress.IPv6Network("2001::/23"), "ietf_protocol"),
    (ipaddress.IPv6Network("2002::/16"), "six_to_four"),
    (ipaddress.IPv6Network("2620:4f:8000::/48"), "direct_delegation_as112"),
    (ipaddress.IPv6Network("5f00::/16"), "srv6"),
    (NAT64, "nat64"),
    (NAT64_LOCAL, "nat64_local"),
    # IPv4 mapped addresses (::ffff:0:0/96) are deliberately absent: they are
    # judged by their embedded IPv4 address so that dual stack resolvers which
    # return mapped public addresses keep working.
    (IPV4_TRANSLATED, "ipv4_translated"),
)

#: Categories lifted by ``GuardPolicy.allow_private_networks``.
RELAXABLE = frozenset({"private", "unique_local"})


def parse_ipv4_legacy(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse an IPv4 address written in any legacy or shorthand notation.

    Accepts dotted decimal, shorthand (``127.1``), octal (``0177.0.0.1``),
    hexadecimal (``0x7f000001``), and bare integer (``2130706433``) forms,
    mirroring the parsing rules used by browsers and ``inet_aton``.

    Returns ``None`` when ``host`` is not a numeric IPv4 literal at all.
    """
    if not host:
        return None
    allowed = set("0123456789abcdefABCDEFxX.")
    if any(ch not in allowed for ch in host):
        return None
    parts = host.split(".")
    if not parts or len(parts) > 4:
        return None
    if any(part == "" for part in parts):
        return None

    values: List[int] = []
    for part in parts:
        lowered = part.lower()
        if lowered.startswith("0x"):
            # WHATWG URL reads a bare "0x" as zero.
            digits = part[2:] or "0"
            try:
                values.append(int(digits, 16))
            except ValueError:
                return None
        elif len(part) > 1 and part[0] == "0":
            try:
                values.append(int(part, 8))
            except ValueError:
                return None
        elif part.isdigit():
            values.append(int(part, 10))
        else:
            return None

    if any(value < 0 for value in values):
        return None

    if len(values) == 1:
        if values[0] > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(values[0])

    if any(value > 0xFF for value in values[:-1]):
        return None

    if len(values) == 2:
        if values[1] > 0xFFFFFF:
            return None
        number = (values[0] << 24) | values[1]
        return ipaddress.IPv4Address(number)

    if len(values) == 3:
        if values[2] > 0xFFFF:
            return None
        number = (values[0] << 24) | (values[1] << 16) | values[2]
        return ipaddress.IPv4Address(number)

    if values[3] > 0xFF:
        return None
    return ipaddress.IPv4Address(bytes(values))


def embedded_ipv4(address: ipaddress.IPv6Address) -> Tuple[Tuple[str, ipaddress.IPv4Address], ...]:
    """Return every IPv4 address tunnelled inside ``address``.

    Covers IPv4 mapped (``::ffff:127.0.0.1``), IPv4 translated
    (``::ffff:0:127.0.0.1``), 6to4 (``2002:7f00:1::``), NAT64
    (``64:ff9b::127.0.0.1``), NAT64 local (``64:ff9b:1::127.0.0.1``), both
    the server and the bit inverted client address of Teredo
    (``2001:0::/32``), and the ISATAP interface identifier
    (``...:5efe:127.0.0.1``).
    """
    found: List[Tuple[str, ipaddress.IPv4Address]] = []
    mapped = address.ipv4_mapped
    if mapped is not None:
        found.append(("ipv4_mapped", mapped))
    packed = address.packed
    if address in SIX_TO_FOUR:
        found.append(("six_to_four", ipaddress.IPv4Address(packed[2:6])))
    if address in NAT64:
        found.append(("nat64", ipaddress.IPv4Address(packed[12:16])))
    if address in NAT64_LOCAL:
        found.append(("nat64_local", ipaddress.IPv4Address(packed[12:16])))
    if address in IPV4_TRANSLATED:
        found.append(("ipv4_translated", ipaddress.IPv4Address(packed[12:16])))
    if address in TEREDO:
        found.append(("teredo_server", ipaddress.IPv4Address(packed[4:8])))
        inverted = bytes(byte ^ 0xFF for byte in packed[12:16])
        found.append(("teredo_client", ipaddress.IPv4Address(inverted)))
    # ISATAP (RFC 5214) has no fixed prefix. The tunnel is identified by the
    # interface identifier marker 0000:5efe or, with the universal/local bit
    # set, 0200:5efe.
    interface_id = packed[8:16]
    if interface_id[2:4] == b"\x5e\xfe" and interface_id[0:2] in (
        b"\x00\x00",
        b"\x02\x00",
    ):
        found.append(("isatap", ipaddress.IPv4Address(interface_id[4:8])))
    return tuple(found)


def _match_ipv4(
    address: ipaddress.IPv4Address,
    allow_private_networks: bool,
) -> Optional[Tuple[str, str]]:
    for metadata in METADATA_IPV4:
        if address == metadata:
            return ("metadata", "cloud metadata endpoint %s" % metadata)
    for network, category in IPV4_RULES:
        if address in network:
            if allow_private_networks and category in RELAXABLE:
                return None
            return (category, "%s is inside %s" % (address, network))
    return None


def _match_ipv6(
    address: ipaddress.IPv6Address,
    allow_private_networks: bool,
) -> Optional[Tuple[str, str]]:
    for metadata in METADATA_IPV6:
        if address == metadata:
            return ("metadata", "cloud metadata endpoint %s" % metadata)

    for label, inner in embedded_ipv4(address):
        result = _match_ipv4(inner, allow_private_networks)
        if result is not None:
            return result
        if label == "ipv4_mapped":
            return None
        return (
            label,
            "%s tunnels public IPv4 %s via %s" % (address, inner, label),
        )

    for network, category in IPV6_RULES:
        if address in network:
            if allow_private_networks and category in RELAXABLE:
                return None
            return (category, "%s is inside %s" % (address, network))
    first_group = (address.packed[0] << 8) | address.packed[1]
    if not 0x2000 <= first_group < 0x4000:
        return ("reserved", "%s is outside the global unicast 2000::/3 range" % (address,))
    return None


def classify_ip(
    address: IPAddress,
    allow_private_networks: bool = False,
) -> Optional[Tuple[str, str]]:
    """Classify an address as blocked.

    Returns ``(category, detail)`` when the address must be rejected, or
    ``None`` when it is a public unicast address.
    """
    if isinstance(address, ipaddress.IPv4Address):
        return _match_ipv4(address, allow_private_networks)
    return _match_ipv6(address, allow_private_networks)


_LOCAL_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "broadcasthost",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)


def classify_hostname(host: str) -> Optional[Tuple[str, str]]:
    """Classify a DNS name.

    Returns ``("metadata" | "reserved", detail)`` when the name must be
    rejected, or ``None`` for an ordinary name.
    """
    lowered = host.lower().rstrip(".")
    for name in METADATA_HOSTNAMES:
        if lowered == name:
            category = "reserved" if name in _LOCAL_HOSTNAMES else "metadata"
            return (category, "hostname %r is reserved" % name)
    for suffix in BLOCKED_HOST_SUFFIXES:
        if lowered.endswith(suffix) or lowered == suffix.lstrip("."):
            return ("reserved", "hostname %r is inside the reserved suffix %r" % (lowered, suffix))
    return None
