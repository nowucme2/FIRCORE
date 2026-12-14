"""Reading ``display current-configuration`` text from Huawei VRP (2026-12-10).

Shared by the inventory parser and the hardening reader so both see the same
blocks, ports and access lists.

VRP writes one top-level command per line in column zero, separates sections
with a lone ``#`` and indents the commands of a view by one space per level
(``aaa`` > `` authentication-scheme X`` > ``  authentication-mode hwtacacs``).
A setting at its default is not displayed, and several defaults are the
opposite of Cisco's: a trunk carries only VLAN 1 until ``port trunk allow-pass
vlan`` adds more, proxy ARP and directed-broadcast forwarding are off, and
ICMP redirects are sent until ``undo icmp redirect send``.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
# Lines and blocks


@dataclass
class Block:
    """A top-level command and the indented view lines under it."""

    header: str
    number: int
    #: (line number, indentation, stripped text)
    body: list[tuple[int, int, str]] = field(default_factory=list)

    def has(self, pattern: str) -> bool:
        return self.find(pattern) is not None

    def find(self, pattern: str) -> tuple[int, str] | None:
        regex = re.compile(pattern, re.IGNORECASE)
        for number, _, text in self.body:
            if regex.search(text):
                return number, text
        return None

    def find_all(self, pattern: str) -> list[tuple[int, re.Match]]:
        regex = re.compile(pattern, re.IGNORECASE)
        found = []
        for number, _, text in self.body:
            match = regex.search(text)
            if match:
                found.append((number, match))
        return found


_BANNER_START = re.compile(r"^header\s+(?:login|shell)\s+information\s+(\S)", re.IGNORECASE)


def banner_lines(lines: list[str]) -> set[int]:
    """Line numbers (1-based) that continue a multi-line ``header ... information`` text.

    VRP takes the first character after ``information`` as the delimiter
    (normally ``"``) and prints the text up to the same character, often over
    several lines in column zero.  Those lines are free text: read as
    commands, a banner that mentions ``telnet`` or starts a line with
    ``interface`` would turn into one.
    """
    inside: set[int] = set()
    delimiter: str | None = None
    for number, raw in enumerate(lines, start=1):
        text = raw.strip()
        if delimiter is not None:
            inside.add(number)
            if delimiter in text:
                delimiter = None
            continue
        match = _BANNER_START.match(text)
        if match and match.group(1) not in text[match.end():]:
            delimiter = match.group(1)
    return inside


def read_blocks(lines: list[str]) -> list[Block]:
    skip = banner_lines(lines)
    blocks: list[Block] = []
    current: Block | None = None
    for number, raw in enumerate(lines, start=1):
        if number in skip:
            continue
        text = raw.strip()
        if not text or text == "#" or text.startswith("!"):
            # ``#`` closes nothing on its own inside a view (BGP writes `` #``
            # between address families), but a column-zero ``#`` ends the view.
            if text == "#" and not raw[:1].isspace():
                current = None
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent == 0:
            current = Block(header=text, number=number)
            blocks.append(current)
            continue
        if current is not None:
            current.body.append((number, indent, text))
    return blocks


def top_level(blocks: list[Block], pattern: str) -> list[tuple[int, re.Match]]:
    regex = re.compile(pattern, re.IGNORECASE)
    found = []
    for block in blocks:
        match = regex.match(block.header)
        if match:
            found.append((block.number, match))
    return found


def first_top(blocks: list[Block], pattern: str) -> tuple[int, re.Match] | None:
    found = top_level(blocks, pattern)
    return found[0] if found else None


def sub_views(block: Block, pattern: str) -> list[Block]:
    """Nested views inside ``block`` whose header matches ``pattern``.

    ``aaa`` holds ``authentication-scheme X`` with its own indented lines; the
    result is one ``Block`` per such view, body relative to it.
    """
    regex = re.compile(pattern, re.IGNORECASE)
    views: list[Block] = []
    current: Block | None = None
    level = 0
    for number, indent, text in block.body:
        if current is not None and indent > level:
            current.body.append((number, indent, text))
            continue
        current = None
        if regex.match(text):
            current = Block(header=text, number=number)
            level = indent
            views.append(current)
    return views


# --------------------------------------------------------------------------- #
# VLAN lists


def parse_vlans(text: str) -> set[int] | None:
    """``10 20 30 to 40`` -> {10, 20, 30..40}; ``all`` -> ``None`` (every VLAN)."""
    tokens = text.strip().lower().split()
    if "all" in tokens:
        return None
    vlans: set[int] = set()
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.isdigit():
            if index + 2 < len(tokens) and tokens[index + 1] == "to" and tokens[index + 2].isdigit():
                low, high = int(token), int(tokens[index + 2])
                if 0 < low <= high <= 4094:
                    vlans.update(range(low, high + 1))
                index += 3
                continue
            vlans.add(int(token))
        index += 1
    return vlans


def every_vlan(vlans: set[int] | None) -> bool:
    """True when a list leaves out no user VLAN (``all`` or ``2 to 4094``)."""
    return vlans is None or set(range(2, 4095)) <= vlans


def show_vlans(vlans: set[int] | list[int], limit: int = 6) -> str:
    ordered = sorted(vlans)
    shown = ", ".join(str(v) for v in ordered[:limit])
    return f"{shown} and {len(ordered) - limit} more" if len(ordered) > limit else shown


def sample(names: list[str], limit: int = 3) -> str:
    shown = ", ".join(names[:limit])
    return f"{shown} and {len(names) - limit} more" if len(names) > limit else shown


# --------------------------------------------------------------------------- #
# Interfaces

_ADDRESS = re.compile(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d{1,2})(\s+sub)?\b", re.IGNORECASE)


@dataclass
class Port:
    name: str
    number: int
    block: Block
    shutdown: bool = False
    link_type: str | None = None  # access | trunk | hybrid | dot1q-tunnel
    default_vlan: int | None = None
    trunk_pvid: int | None = None
    trunk_vlans: set[int] | None = field(default_factory=set)
    trunk_vlan1_removed: bool = False
    hybrid_pvid: int | None = None
    hybrid_tagged: set[int] | None = field(default_factory=set)
    hybrid_untagged: set[int] | None = field(default_factory=set)
    hybrid_vlan1_removed: bool = False
    addresses: list[str] = field(default_factory=list)
    eth_trunk: str | None = None
    description: str | None = None
    vrf: str | None = None

    @property
    def kind(self) -> str:
        low = self.name.lower()
        if low.startswith("vlanif"):
            return "vlanif"
        if low.startswith(("loopback", "null", "tunnel", "nve", "virtual-template", "dialer", "vbdif")):
            return "logical"
        if low.startswith("meth"):
            return "management"
        if low.startswith("eth-trunk"):
            return "aggregate"
        return "physical"

    @property
    def mode(self) -> str | None:
        """``access`` / ``trunk`` as the shared model means them, or ``None`` (not a switch port)."""
        if self.link_type == "trunk":
            return "trunk"
        if self.link_type == "access":
            return "access"
        if self.link_type == "hybrid":
            # A hybrid port is how VRP builds an access port with a voice VLAN
            # (untagged data PVID, tagged voice VLAN); it is an edge port, not
            # an inter-switch link.  Tagged VLANs make it a trunk otherwise.
            if self.block.has(r"^voice-vlan\s+\d+\s+enable") or self.block.has(r"^stp edged-port enable"):
                return "access"
            tagged = self.hybrid_tagged
            return "trunk" if tagged is None or tagged else "access"
        if self.link_type is None and self.default_vlan is not None:
            return "access"
        return None

    @property
    def access_vlan(self) -> int:
        if self.link_type == "hybrid":
            return self.hybrid_pvid or 1
        return self.default_vlan or 1

    @property
    def native_vlan(self) -> int:
        if self.link_type == "hybrid":
            return self.hybrid_pvid or 1
        return self.trunk_pvid or 1

    @property
    def native_carried(self) -> bool:
        """Whether the PVID's untagged traffic actually crosses this trunk.

        A trunk carries VLAN 1 by default; ``undo port trunk allow-pass vlan
        1`` removes it.  A PVID other than 1 is carried only if it is allowed.
        """
        if self.link_type == "hybrid":
            if self.native_vlan == 1:
                return not self.hybrid_vlan1_removed
            untagged = self.hybrid_untagged
            return untagged is None or self.native_vlan in untagged
        if self.native_vlan == 1:
            return not self.trunk_vlan1_removed
        return self.trunk_vlans is None or self.native_vlan in self.trunk_vlans

    @property
    def carried_vlans(self) -> set[int] | None:
        if self.link_type == "hybrid":
            if self.hybrid_tagged is None or self.hybrid_untagged is None:
                return None
            return self.hybrid_tagged | self.hybrid_untagged
        return self.trunk_vlans

    @property
    def routed(self) -> bool:
        """An enabled layer-3 interface that forwards transit traffic."""
        return bool(self.addresses) and not self.shutdown and self.kind in {"vlanif", "physical", "aggregate"}


def _mask_to_len(mask: str) -> int | None:
    if mask.isdigit():
        return int(mask)
    try:
        return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def prefix_length_to_mask(length: int) -> str:
    return str(ipaddress.ip_network(f"0.0.0.0/{length}").netmask)


def read_ports(blocks: list[Block]) -> list[Port]:
    ports: list[Port] = []
    for block in blocks:
        match = re.match(r"^interface\s+(\S+)\s*$", block.header, re.IGNORECASE)
        if not match:
            continue
        port = Port(name=match.group(1), number=block.number, block=block)
        for _, _, text in block.body:
            low = text.lower()
            if low == "shutdown":
                port.shutdown = True
            elif low == "undo shutdown":
                port.shutdown = False
            elif m := re.match(r"port link-type\s+(access|trunk|hybrid|dot1q-tunnel)\b", low):
                port.link_type = m.group(1)
            elif m := re.match(r"port default vlan\s+(\d+)", low):
                port.default_vlan = int(m.group(1))
            elif m := re.match(r"port trunk pvid vlan\s+(\d+)", low):
                port.trunk_pvid = int(m.group(1))
            elif m := re.match(r"undo port trunk allow-pass vlan\s+(.+)", low):
                removed = parse_vlans(m.group(1))
                if removed is None or 1 in removed:
                    port.trunk_vlan1_removed = True
                if removed is not None and port.trunk_vlans is not None:
                    port.trunk_vlans -= removed
            elif m := re.match(r"port trunk allow-pass vlan\s+(.+)", low):
                added = parse_vlans(m.group(1))
                port.trunk_vlans = None if added is None or port.trunk_vlans is None else port.trunk_vlans | added
            elif m := re.match(r"port hybrid pvid vlan\s+(\d+)", low):
                port.hybrid_pvid = int(m.group(1))
            elif m := re.match(r"port hybrid (tagged|untagged) vlan\s+(.+)", low):
                added = parse_vlans(m.group(2))
                attr = "hybrid_tagged" if m.group(1) == "tagged" else "hybrid_untagged"
                current = getattr(port, attr)
                setattr(port, attr, None if added is None or current is None else current | added)
            elif m := re.match(r"undo port hybrid vlan\s+(.+)", low):
                removed = parse_vlans(m.group(1))
                if removed is None or 1 in removed:
                    port.hybrid_vlan1_removed = True
            elif m := _ADDRESS.match(text):
                length = _mask_to_len(m.group(2))
                if length is not None:
                    port.addresses.append(f"{m.group(1)}/{length}")
            elif m := re.match(r"eth-trunk\s+(\d+)\s*$", low):
                port.eth_trunk = f"Eth-Trunk{m.group(1)}"
            elif m := re.match(r"description\s+(.+)", text, re.IGNORECASE):
                port.description = m.group(1).strip()
            elif m := re.match(r"ip binding vpn-instance\s+(\S+)", text, re.IGNORECASE):
                port.vrf = m.group(1)
        ports.append(port)
    return ports


def member_parents(ports: list[Port]) -> dict[str, Port]:
    """Eth-Trunk member name -> the Eth-Trunk port it belongs to."""
    by_name = {port.name.lower(): port for port in ports}
    parents: dict[str, Port] = {}
    for port in ports:
        if port.eth_trunk:
            parent = by_name.get(port.eth_trunk.lower())
            if parent is not None:
                parents[port.name] = parent
    return parents


# --------------------------------------------------------------------------- #
# Addresses


def wildcard_to_text(address: str, wildcard: str) -> str:
    """``10.1.1.0 0.0.0.255`` -> ``10.1.1.0/24``; ``10.1.1.5 0`` -> ``10.1.1.5``.

    VRP accepts either a wildcard or (on newer releases) a prefix length after
    ``source``/``destination``.  A non-contiguous wildcard is kept as written.
    """
    if wildcard in {"0", "0.0.0.0"}:
        return address
    if wildcard.isdigit():
        length = int(wildcard)
        if length == 32:
            return address
        try:
            return str(ipaddress.ip_network(f"{address}/{length}", strict=False))
        except ValueError:
            return f"{address} {wildcard}"
    try:
        inverted = ".".join(str(255 - int(octet)) for octet in wildcard.split("."))
        return str(ipaddress.ip_network(f"{address}/{inverted}", strict=False))
    except ValueError:
        return f"{address} wildcard {wildcard}"


#: Port names VRP prints in place of the number in ACL rules.
PORT_NAMES = {
    "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19, "cmd": 514, "daytime": 13,
    "discard": 9, "dns": 53, "domain": 53, "echo": 7, "exec": 512, "finger": 79, "ftp": 21,
    "ftp-data": 20, "gopher": 70, "hostname": 101, "irc": 194, "klogin": 543, "kshell": 544,
    "login": 513, "lpd": 515, "mobilip-ag": 434, "mobilip-mn": 435, "nameserver": 42,
    "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139, "nntp": 119, "ntp": 123, "pop2": 109,
    "pop3": 110, "rip": 520, "smtp": 25, "snmp": 161, "snmptrap": 162, "sunrpc": 111, "syslog": 514,
    "tacacs": 49, "tacacs-ds": 65, "talk": 517, "telnet": 23, "tftp": 69, "time": 37, "uucp": 540,
    "who": 513, "whois": 43, "www": 80, "https": 443, "ssh": 22, "xdmcp": 177,
}


def port_number(token: str) -> int | None:
    if token.isdigit():
        return int(token)
    return PORT_NAMES.get(token.lower())


# --------------------------------------------------------------------------- #
# Access lists


@dataclass
class AclRule:
    acl: str
    number: int
    line_number: int
    text: str
    action: str
    protocol: str = "ip"
    sources: list[str] = field(default_factory=lambda: ["any"])
    destinations: list[str] = field(default_factory=lambda: ["any"])
    services: list[str] = field(default_factory=lambda: ["any"])
    source_ports: list[str] = field(default_factory=list)
    logging: bool = False
    time_range: str | None = None


@dataclass
class Acl:
    name: str
    kind: str  # basic | advance | other
    number: int
    rules: list[AclRule] = field(default_factory=list)
    description: str | None = None


_ACL_NUMBER = re.compile(r"^acl\s+(?:number\s+)?(\d+)(?:\s+.*)?$", re.IGNORECASE)
_ACL_NAME = re.compile(r"^acl\s+name\s+(\S+)(?:\s+(basic|advance|\d+))?", re.IGNORECASE)
_RULE = re.compile(r"^rule\s+(?:(\d+)\s+)?(permit|deny)\b\s*(.*)$", re.IGNORECASE)
_PROTOCOLS = {"ip", "tcp", "udp", "icmp", "gre", "igmp", "ospf", "ipinip", "sctp", "esp", "ah"}


def acl_kind(number: int | None, keyword: str | None = None) -> str:
    keyword = (keyword or "").lower()
    if keyword == "basic":
        return "basic"
    if keyword == "advance":
        return "advance"
    if keyword.isdigit():
        number = int(keyword)
    if number is None:
        return "other"
    if 2000 <= number <= 2999:
        return "basic"
    if 3000 <= number <= 3999:
        return "advance"
    return "other"


def _ports(protocol: str, tokens: list[str], index: int) -> tuple[list[str], int]:
    """Read ``eq 22`` / ``range 1000 2000`` / ``lt 1024`` / ``gt 1023`` at ``index``."""
    if index >= len(tokens):
        return [], index
    operator = tokens[index].lower()
    if operator == "range" and index + 2 < len(tokens):
        low, high = port_number(tokens[index + 1]), port_number(tokens[index + 2])
        if low is not None and high is not None:
            return [f"{protocol}/{low}-{high}"], index + 3
        return [f"{protocol}/{tokens[index + 1]}-{tokens[index + 2]}"], index + 3
    if operator in {"eq", "lt", "gt", "neq"} and index + 1 < len(tokens):
        value = port_number(tokens[index + 1])
        raw = tokens[index + 1]
        if value is None:
            return [f"{protocol}/{raw}"], index + 2
        if operator == "eq":
            return [f"{protocol}/{value}"], index + 2
        if operator == "lt":
            return [f"{protocol}/0-{max(value - 1, 0)}"], index + 2
        if operator == "gt":
            return [f"{protocol}/{value + 1}-65535"], index + 2
        # neq: everything but one port
        ranges = []
        if value > 0:
            ranges.append(f"{protocol}/0-{value - 1}")
        if value < 65535:
            ranges.append(f"{protocol}/{value + 1}-65535")
        return ranges, index + 2
    return [], index


def _address(tokens: list[str], index: int) -> tuple[str, int]:
    if index >= len(tokens):
        return "any", index
    token = tokens[index]
    if token.lower() == "any":
        return "any", index + 1
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", token) and index + 1 < len(tokens) and re.match(
        r"^(\d+\.\d+\.\d+\.\d+|\d{1,2})$", tokens[index + 1]
    ):
        return wildcard_to_text(token, tokens[index + 1]), index + 2
    if re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", token):
        return wildcard_to_text(*token.split("/")), index + 1
    if token.lower() == "address-set" and index + 1 < len(tokens):
        return tokens[index + 1], index + 2
    return token, index + 1


def parse_rule(acl: Acl, line_number: int, text: str, ordinal: int) -> AclRule | None:
    match = _RULE.match(text)
    if not match:
        return None
    number = int(match.group(1)) if match.group(1) else ordinal
    rule = AclRule(
        acl=acl.name, number=number, line_number=line_number, text=text,
        action="allow" if match.group(2).lower() == "permit" else "deny",
    )
    tokens = match.group(3).split()
    index = 0
    if acl.kind == "advance" and tokens and (tokens[0].lower() in _PROTOCOLS or tokens[0].isdigit()):
        rule.protocol = tokens[0].lower()
        index = 1
    destination_ports: list[str] = []
    while index < len(tokens):
        word = tokens[index].lower()
        if word == "source":
            value, index = _address(tokens, index + 1)
            rule.sources = [value]
            continue
        if word == "destination":
            value, index = _address(tokens, index + 1)
            rule.destinations = [value]
            continue
        if word == "destination-port":
            found, index = _ports(rule.protocol, tokens, index + 1)
            destination_ports.extend(found)
            continue
        if word == "source-port":
            found, index = _ports(rule.protocol, tokens, index + 1)
            rule.source_ports.extend(port.split("/", 1)[1] for port in found)
            continue
        if word == "logging":
            rule.logging = True
        elif word == "time-range" and index + 1 < len(tokens):
            rule.time_range = tokens[index + 1]
            index += 1
        index += 1
    if destination_ports:
        rule.services = destination_ports
    elif rule.protocol in {"ip", "0"}:
        rule.services = ["any"]
    else:
        rule.services = [rule.protocol]
    return rule


def read_acls(blocks: list[Block]) -> list[Acl]:
    acls: list[Acl] = []
    for block in blocks:
        header = block.header
        if re.match(r"^acl\s+ipv6\b", header, re.IGNORECASE):
            continue
        named = _ACL_NAME.match(header)
        numbered = _ACL_NUMBER.match(header) if not named else None
        if named:
            keyword = named.group(2)
            acl = Acl(name=named.group(1), kind=acl_kind(None, keyword), number=int(keyword) if keyword and keyword.isdigit() else 0)
        elif numbered:
            number = int(numbered.group(1))
            acl = Acl(name=str(number), kind=acl_kind(number), number=number)
        else:
            continue
        if acl.kind == "other":
            continue
        ordinal = 0
        for line_number, _, text in block.body:
            if text.lower().startswith("description "):
                acl.description = text[len("description "):].strip()
                continue
            ordinal += 5
            rule = parse_rule(acl, line_number, text, ordinal)
            if rule is not None:
                acl.rules.append(rule)
        acls.append(acl)
    return acls


#: References to an ACL that restrict who may administer the device rather
#: than filter transit traffic.  ``group(1)`` names the list.
MANAGEMENT_ACL_REFERENCES = (
    ("admin", re.compile(r"^acl\s+(?:name\s+)?(\S+)\s+inbound\b", re.IGNORECASE)),  # user-interface view
    ("admin", re.compile(r"^(?:ssh|stelnet)\s+(?:ipv4\s+)?server\s+acl\s+(?:name\s+)?(\S+)", re.IGNORECASE)),
    ("admin", re.compile(r"^telnet\s+(?:ipv4\s+)?server\s+acl\s+(?:name\s+)?(\S+)", re.IGNORECASE)),
    ("admin", re.compile(r"^http\s+(?:server\s+|secure-server\s+)?acl\s+(?:name\s+)?(\S+)", re.IGNORECASE)),
    ("admin", re.compile(r"^ftp\s+(?:ipv4\s+)?(?:server\s+)?acl\s+(?:name\s+)?(\S+)", re.IGNORECASE)),
    ("snmp", re.compile(r"^snmp-agent\s+acl\s+(?:name\s+)?(\S+)", re.IGNORECASE)),
    ("snmp", re.compile(r"^snmp-agent\s+(?:community|group)\b.*\bacl\s+(?:name\s+)?(\S+)", re.IGNORECASE)),
    ("ntp", re.compile(r"^ntp-service\s+access\s+\S+\s+(?:acl\s+)?(?:name\s+)?(\S+)", re.IGNORECASE)),
)

#: ``traffic-filter inbound acl 3000`` / ``traffic-filter outbound acl name WEB``
TRAFFIC_FILTER = re.compile(
    r"^traffic-filter\s+(?:vlan\s+(\d+)\s+)?(inbound|outbound)\s+acl\s+(?:name\s+)?(\S+)", re.IGNORECASE
)
