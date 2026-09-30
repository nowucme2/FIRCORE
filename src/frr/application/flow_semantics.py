"""Shape classification for the address and service values on a filter rule.

Nipper's network-filtering issues are all statements about the *shape* of a
rule's dimensions -- any, a subnet, an address range, a host, a port range, a
protocol -- rather than about any particular address.  Reading that shape has
to survive the forms the vendors actually write.  FortiOS stores a network as
``10.1.0.0 255.255.0.0`` and Cisco writes the same block with a wildcard mask,
so a helper that only accepted CIDR reported a 1,434-rule FortiGate as using
no subnets at all while Nipper counted 462 of them.
"""

import ipaddress
from functools import lru_cache
import re
from dataclasses import dataclass, field


#: Values that place no limit on an address dimension.  ``0.0.0.0`` on its own
#: is included: paired with a mask it is the default route, and alone it is how
#: several vendors write "unspecified", never a reachable host.
ANY_ADDRESS_TOKENS = {
    "any",
    "all",
    "*",
    "0.0.0.0",
    "0.0.0.0/0",
    "0.0.0.0 0.0.0.0",
    "0.0.0.0/0.0.0.0",
    "::",
    "::/0",
}

#: Substrings a parser writes when it could not resolve a value.  Reading one
#: of these as a host would report an unparsed object as a restriction the
#: device does not have.
_UNRESOLVED_MARKERS = (
    "not extracted",
    "resolved at run time",
    "unresolved",
    "not confirmed",
)

_PROTOCOL_TOKENS = {
    "tcp",
    "udp",
    "sctp",
    "icmp",
    "icmp6",
    "icmpv6",
    "ip",
    "ipv4",
    "ipv6",
    "gre",
    "esp",
    "ah",
    "igmp",
}

#: Protocol names that restrict nothing below the IP layer.  A rule carrying
#: one of these permits GRE and ESP as readily as the TCP application it was
#: written for.
_ANY_PROTOCOL_TOKENS = {"ip", "ipv4", "ipv6", "all", "any", "0"}

_ICMP_TOKENS = {"icmp", "icmp6", "icmpv6", "ping", "ping6", "echo-request", "echo-reply", "traceroute"}


@dataclass(frozen=True)
class AddressShape:
    """What one address value on a rule actually covers.

    ``kind`` is one of ``any``, ``host``, ``subnet``, ``range`` or ``unknown``.
    ``unknown`` is deliberately distinct from ``host``: an FQDN or an object the
    parser could not resolve says nothing about breadth, and counting it as a
    single host would let an unparsed group read as a tight restriction.
    """

    kind: str
    label: str
    size: int = 1
    prefixlen: int | None = None

    @property
    def is_any(self) -> bool:
        return self.kind == "any"

    @property
    def is_broad(self) -> bool:
        """Covers more than one address without covering everything."""
        return self.kind in {"subnet", "range"}


def _is_contiguous_mask(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    bits = int(address)
    width = address.max_prefixlen
    inverted = (~bits) & ((1 << width) - 1)
    return ((inverted + 1) & inverted) == 0


def _network_from_pair(first: str, second: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Read ``address mask`` where the mask may be a netmask or a wildcard.

    A netmask is contiguous ones from the left and a Cisco wildcard is
    contiguous ones from the right, so the two are told apart by which of the
    value and its inverse is a valid mask -- not by the vendor, because an ASA
    ``access-list`` and an IOS ``ip access-list`` disagree inside one family.
    """
    try:
        address = ipaddress.ip_address(first)
        mask = ipaddress.ip_address(second)
    except ValueError:
        return None
    if address.version != mask.version:
        return None
    for candidate in (mask, ipaddress.ip_address((~int(mask)) & ((1 << mask.max_prefixlen) - 1))):
        if not _is_contiguous_mask(candidate):
            continue
        try:
            return ipaddress.ip_network(f"{address}/{candidate}", strict=False)
        except ValueError:
            continue
    return None


def _shape_for_network(network) -> AddressShape:
    if network.prefixlen == 0:
        return AddressShape("any", str(network), network.num_addresses, 0)
    if network.prefixlen == network.max_prefixlen:
        return AddressShape("host", str(network.network_address), 1, network.prefixlen)
    return AddressShape("subnet", str(network), network.num_addresses, network.prefixlen)


def plausible_range(start, end) -> bool:
    """A range an address object could hold, not a name that looks like one.

    FortiOS names a virtual IP after the addresses it maps --
    ``180.179.29.138-192.168.96.27`` is a VIP publishing a public address on
    a private one -- and a rule naming the VIP carries that text.  Read as a
    range it covers eleven million addresses from the internet into the LAN,
    which made one rule "shadow" hundreds.  No address object runs from a
    public address into private space, so such a value is kept as a name.
    """
    return start.is_private == end.is_private


def _range_shape(text: str) -> AddressShape | None:
    """Read ``start-end``, including the ``10.1.155.120-122`` short form."""
    if "-" not in text:
        return None
    start_text, _, end_text = text.partition("-")
    try:
        start = ipaddress.ip_address(start_text.strip())
    except ValueError:
        return None
    end_text = end_text.strip()
    try:
        end = ipaddress.ip_address(end_text)
    except ValueError:
        if not end_text.isdigit() or start.version != 4:
            return None
        octets = str(start).split(".")
        try:
            end = ipaddress.ip_address(".".join([*octets[:3], end_text]))
        except ValueError:
            return None
    if end.version != start.version or int(end) < int(start):
        return None
    if not plausible_range(start, end):
        return None
    size = int(end) - int(start) + 1
    label = f"{start}-{end}"
    return AddressShape("host" if size == 1 else "range", label, size)


#: A parser marks a negated match value -- FortiOS `set dstaddr-negate enable`,
#: "everything except these" -- by prefixing it. Read as the object it names,
#: an internet-bound rule excluding the internal networks reported "whole
#: subnet 10.0.0.0/8 as destination", the opposite of what it allows; read as
#: an unknown name it raised nothing at all. It is "any, except ...".
NEGATED_PREFIX = "not:"


def is_negated(value: str) -> bool:
    return str(value).strip().strip('"').lower().startswith(NEGATED_PREFIX)


def negated_target(value: str) -> str:
    return str(value).strip().strip('"')[len(NEGATED_PREFIX):]


def display_value(value: str) -> str:
    """``not:CBE_NET`` reads as ``any except CBE_NET``."""
    return f"any except {negated_target(value)}" if is_negated(value) else value


def flatten_address_values(values: list[str]) -> list[str]:
    """One address per element.

    Object expansion resolves a group by joining its members into a **single**
    string, so ``policy.sources`` can hold 78 elements one of which is 2,935
    characters carrying 201 addresses.  Anything reading an element as one
    address is then wrong in both directions: ``address_shape`` returns
    ``unknown`` for the whole blob, so a group containing a public address
    reads as private, and an evidence line saying "and 75 more" counts objects
    while showing hundreds of addresses.

    Order is preserved and duplicates are dropped, because the same host
    commonly appears in several groups on one rule.
    """
    flattened: list[str] = []
    seen: set[str] = set()
    for value in values:
        for part in str(value).split(","):
            part = part.strip()
            if part and part not in seen:
                seen.add(part)
                flattened.append(part)
    return flattened


#: A rulebase names the same address over and over: one Firepower export
#: expands to 38,771 rules, and re-reading every value on every one of them --
#: each read parsing an `ipaddress` object -- is where a 9 MB review spent its
#: time. The result depends only on the string and `AddressShape` is frozen,
#: so it is safe to share.
@lru_cache(maxsize=200_000)
def address_shape(value: str) -> AddressShape:
    text = (value or "").strip().strip('"')
    lowered = text.lower()
    if not text or lowered in ANY_ADDRESS_TOKENS:
        return AddressShape("any", text or "any", 0)
    if is_negated(text):
        return AddressShape("any", f"any except {negated_target(text)}", 0)
    if any(marker in lowered for marker in _UNRESOLVED_MARKERS):
        return AddressShape("unknown", text)
    ranged = _range_shape(text)
    if ranged is not None:
        return ranged
    if "/" in text:
        try:
            return _shape_for_network(ipaddress.ip_network(text, strict=False))
        except ValueError:
            return AddressShape("unknown", text)
    parts = text.split()
    if len(parts) == 2:
        network = _network_from_pair(parts[0], parts[1])
        return _shape_for_network(network) if network is not None else AddressShape("unknown", text)
    try:
        return AddressShape("host", str(ipaddress.ip_address(text)), 1)
    except ValueError:
        return AddressShape("unknown", text)


@dataclass(frozen=True)
class ServiceShape:
    """What one service value on a rule actually permits.

    ``ports`` holds inclusive ``(low, high)`` pairs so that a port range is a
    first-class observation rather than something inferred from a string.
    ``names`` carries the normalized word tokens of the value, which is how a
    service the parser left unresolved (``TCP-3389``, ``web-browsing``) can
    still be matched against a service category.
    """

    kind: str  # any | any_protocol | ports | protocol | named | unknown
    raw: str
    protocols: frozenset[str] = field(default_factory=frozenset)
    ports: tuple[tuple[int, int], ...] = ()
    names: frozenset[str] = field(default_factory=frozenset)

    @property
    def is_any(self) -> bool:
        return self.kind == "any"

    @property
    def permits_every_protocol(self) -> bool:
        """No restriction below the IP layer, so GRE/ESP pass as well as TCP."""
        if self.kind in {"any", "any_protocol"}:
            return True
        return bool(self.protocols & {"ip", "ipv4", "ipv6"}) and not self.ports

    @property
    def has_port_range(self) -> bool:
        return any(high > low for low, high in self.ports)

    @property
    def permits_icmp(self) -> bool:
        if self.is_any or self.permits_every_protocol:
            return True
        return bool((self.protocols | self.names) & _ICMP_TOKENS)

    @property
    def is_icmp_only(self) -> bool:
        """Carries ICMP and nothing else, so no TCP/UDP category applies.

        FortiOS names its ICMP services ``echo-request`` and ``echo-reply``,
        whose word tokens include ``echo``.  Without this the TCP echo service
        on port 7 matched 75 ICMP rules on the reference export.
        """
        return bool(self.protocols) and self.protocols <= {"icmp", "icmp6", "icmpv6"}

    def covers_port(self, port: int) -> bool:
        return any(low <= port <= high for low, high in self.ports)


def _port_spans(token: str) -> tuple[tuple[int, int], ...]:
    """Read ``443``, ``1-65535``, ``88 464`` and ``5022-25`` into spans.

    ``5022-25`` is the abbreviated upper bound FortiOS writes for
    ``TCP 5022-5025``; taken literally it is an inverted span and the range
    would be missed.
    """
    spans: list[tuple[int, int]] = []
    for part in re.split(r"[\s,]+", token.strip()):
        if not part:
            continue
        match = re.fullmatch(r"(\d{1,5})\s*-\s*(\d{1,5})", part)
        if match:
            low, high = int(match.group(1)), int(match.group(2))
            if high < low:
                prefix = str(low)[: len(str(low)) - len(str(high))]
                high = int(f"{prefix}{high}") if prefix else high
            if low <= high <= 65535:
                spans.append((low, high))
            continue
        if part.isdigit() and int(part) <= 65535:
            spans.append((int(part), int(part)))
    return tuple(spans)


def _name_tokens(text: str) -> frozenset[str]:
    lowered = text.lower()
    return frozenset(token for token in re.split(r"[^a-z0-9]+", lowered) if token)


def service_shape(value: str) -> ServiceShape:
    text = (value or "").strip().strip('"')
    lowered = text.lower()
    if not text or lowered in {"any", "all", "any service"} or is_negated(text):
        # Every service except the named ones: unrestricted for the purpose
        # of any category the rule does not name.
        return ServiceShape("any", text or "any")
    if any(marker in lowered for marker in _UNRESOLVED_MARKERS):
        return ServiceShape("unknown", text)

    segments = [segment for segment in lowered.split("/") if segment]
    protocols = {segment for segment in segments if segment in _PROTOCOL_TOKENS}
    remainder = [segment for segment in segments if segment not in _PROTOCOL_TOKENS]

    if not protocols and len(segments) == 1:
        # A bare token: either a protocol name that restricts nothing, or a
        # service the parser did not resolve to a port.  ``TCP-49152-65535``
        # arrives here whenever the object was not in the export, and the port
        # span has to be read off the raw remainder -- splitting it into word
        # tokens first turns one range into two unrelated port numbers.
        if lowered in _ANY_PROTOCOL_TOKENS:
            return ServiceShape("any_protocol", text, frozenset({lowered}))
        tokens = _name_tokens(text)
        prefix = re.match(rf"^({'|'.join(sorted(_PROTOCOL_TOKENS, key=len, reverse=True))})[-_ ]+(.+)$", lowered)
        protocol_names = tokens & _PROTOCOL_TOKENS
        ports = _port_spans(prefix.group(2).replace("_", "-")) if prefix else ()
        if ports:
            return ServiceShape("ports", text, frozenset(protocol_names), ports, tokens)
        if protocol_names:
            return ServiceShape("protocol", text, frozenset(protocol_names), names=tokens)
        return ServiceShape("named", text, names=tokens)

    ports = _port_spans(" ".join(remainder))
    names = _name_tokens(text)
    if ports:
        return ServiceShape("ports", text, frozenset(protocols), ports, names)
    if protocols and protocols <= _ANY_PROTOCOL_TOKENS:
        return ServiceShape("any_protocol", text, frozenset(protocols), names=names)
    return ServiceShape("protocol" if protocols else "named", text, frozenset(protocols), names=names)
