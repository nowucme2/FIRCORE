"""Shared reading of an Arista EOS ``show running-config`` (2026-12-10).

Used by both the parser and the hardening reader so the two never disagree
about which ports are switch ports, which access lists guard the management
plane, or what a BGP neighbor inherits from its peer group.

EOS defaults that decide results here, stated once:

* an ``Ethernet`` or ``Port-Channel`` interface is a layer-2 access port in
  VLAN 1 and is enabled unless the block says ``no switchport`` or
  ``shutdown``; ``show running-config`` prints neither default;
* a trunk carries every VLAN with native VLAN 1 untagged unless
  ``switchport trunk allowed vlan`` / ``switchport trunk native vlan`` say
  otherwise; a port in a ``switchport trunk group`` carries only the VLANs
  assigned to that group;
* EOS runs no DTP, so no trunk negotiates;
* SSH is enabled in the default VRF unless ``management ssh`` says
  ``shutdown``; Telnet and the eAPI (``management api http-commands``) are
  off unless their block says ``no shutdown``;
* the SSH, console and Telnet ``idle-timeout`` defaults to 0 (never);
* ``neighbor X maximum-routes`` defaults to 12000; only ``0`` removes the
  limit.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from frr.infrastructure.parsers.network_hardening import CliBlock, cli_blocks

# --------------------------------------------------------------------------- #
# Blocks


_BANNER = re.compile(r"^banner\s+(login|motd)\s*$", re.IGNORECASE)


def blank_banners(lines: list[str]) -> list[str]:
    """Replace banner text with empty lines, keeping line numbers.

    EOS writes a banner as free text in column 0 ended by ``EOF``; read as
    configuration, a banner line would open a top-level block of its own.
    """
    out: list[str] = []
    inside = False
    for raw in lines:
        if inside:
            out.append("")
            if raw.strip() == "EOF":
                inside = False
            continue
        out.append(raw)
        if _BANNER.match(raw.strip()) and not raw[:1].isspace():
            inside = True
    return out


def banners(lines: list[str]) -> dict[str, tuple[int, str]]:
    """``{"login": (line, text), "motd": (line, text)}`` for each banner set."""
    found: dict[str, tuple[int, str]] = {}
    current: str | None = None
    start = 0
    body: list[str] = []
    for number, raw in enumerate(lines, start=1):
        if current is not None:
            if raw.strip() == "EOF":
                found[current] = (start, "\n".join(body).strip())
                current = None
                continue
            body.append(raw.rstrip())
            continue
        match = _BANNER.match(raw.strip())
        if match and not raw[:1].isspace():
            current, start, body = match.group(1).lower(), number, []
    return found


def eos_blocks(config_text: str) -> tuple[list[str], list[CliBlock]]:
    lines = config_text.splitlines()
    return lines, cli_blocks(blank_banners(lines))


def top_level(blocks: list[CliBlock], pattern: str) -> list[CliBlock]:
    regex = re.compile(pattern, re.IGNORECASE)
    return [block for block in blocks if regex.search(block.header)]


def direct_body(block: CliBlock) -> list[tuple[int, str]]:
    """Lines directly under the header, not inside a nested ``vrf`` block."""
    if not block.body:
        return []
    base = min(indent for _, indent, _ in block.body)
    return [(number, text) for number, indent, text in block.body if indent == base]


def vrf_sections(block: CliBlock) -> dict[str, list[tuple[int, str]]]:
    """``vrf NAME`` sub-blocks of a management block and their lines."""
    sections: dict[str, list[tuple[int, str]]] = {}
    current: str | None = None
    depth = 0
    for number, indent, text in block.body:
        match = re.match(r"^vrf\s+(\S+)$", text, re.IGNORECASE)
        if match:
            current, depth = match.group(1), indent
            sections[current] = []
            continue
        if current is not None and indent > depth:
            sections[current].append((number, text))
            continue
        current = None
    return sections


# --------------------------------------------------------------------------- #
# Ports


@dataclass
class EosPort:
    name: str
    number: int
    block: CliBlock
    shutdown: bool = False
    routed: bool = False  # ``no switchport``
    mode: str | None = None  # access | trunk | dot1q-tunnel ... as stated
    access_vlan: int | None = None
    native_vlan: int | None = None
    native_tagged: bool = False
    allowed_vlans: str | None = None
    trunk_groups: list[str] = field(default_factory=list)
    channel_group: str | None = None
    address: str | None = None
    vrf: str | None = None
    description: str | None = None
    substantive: int = 0

    @property
    def kind(self) -> str:
        lowered = self.name.lower()
        if "." in lowered:
            return "subinterface"
        for prefix, kind in (
            ("ethernet", "ethernet"),
            ("port-channel", "port-channel"),
            ("vlan", "vlan"),
            ("loopback", "loopback"),
            ("management", "management"),
            ("vxlan", "vxlan"),
            ("tunnel", "tunnel"),
        ):
            if lowered.startswith(prefix):
                return kind
        return "other"

    @property
    def switchable(self) -> bool:
        """A port that is a switch port unless ``no switchport`` says otherwise."""
        return self.kind in {"ethernet", "port-channel"} and not self.routed

    def effective_mode(self) -> str:
        return "trunk" if self.mode == "trunk" else "access" if self.mode in {None, "access"} else self.mode


_NON_SUBSTANTIVE = re.compile(r"^(?:no\s+)?shutdown$|^description\b", re.IGNORECASE)


def read_eos_ports(blocks: list[CliBlock]) -> list[EosPort]:
    ports: list[EosPort] = []
    for block in blocks:
        match = re.match(r"^interface\s+(\S+)\s*$", block.header, re.IGNORECASE)
        if not match:
            continue
        port = EosPort(name=match.group(1), number=block.number, block=block)
        for _, _, text in block.body:
            low = text.lower()
            if not _NON_SUBSTANTIVE.match(text):
                port.substantive += 1
            if low == "shutdown":
                port.shutdown = True
            elif low == "no shutdown":
                port.shutdown = False
            elif low == "no switchport":
                port.routed = True
            elif low.startswith("description "):
                port.description = text.split(None, 1)[1]
            elif m := re.match(r"switchport mode (\S+)", low):
                port.mode = m.group(1)
            elif m := re.match(r"switchport access vlan (\d+)", low):
                port.access_vlan = int(m.group(1))
            elif low == "switchport trunk native vlan tag":
                port.native_tagged = True
            elif m := re.match(r"switchport trunk native vlan (\d+)", low):
                port.native_vlan = int(m.group(1))
            elif m := re.match(r"switchport trunk allowed vlan (.+)", low):
                value = m.group(1).strip()
                if value.startswith("add ") and port.allowed_vlans not in {None, "all"}:
                    port.allowed_vlans = f"{port.allowed_vlans},{value[4:]}"
                else:
                    port.allowed_vlans = value
            elif m := re.match(r"switchport trunk group (\S+)", low):
                port.trunk_groups.append(m.group(1))
            elif m := re.match(r"channel-group (\d+)\s+mode\s+\S+", low):
                port.channel_group = m.group(1)
            elif m := re.match(r"ip address (?:virtual\s+)?(\d\S*)(\s+secondary)?$", low):
                # ``ip address virtual A/len`` is the anycast gateway an MLAG
                # pair or EVPN fabric shares; it is the SVI's address.
                if not m.group(2):
                    port.address = m.group(1)
            elif m := re.match(r"vrf (?:forwarding\s+)?(\S+)$", text, re.IGNORECASE):
                port.vrf = m.group(1)
        ports.append(port)
    return ports


def switching_device(ports: list[EosPort], blocks: list[CliBlock]) -> bool:
    """Whether the device is deployed as a switch.

    Every EOS Ethernet port is a switch port by default, so a router whose
    unused ports were never touched still has them.  The device is a switch
    when something says so: a port configured for layer 2, a VLAN defined
    beyond VLAN 1, or a VLAN interface.
    """
    if any(port.kind == "vlan" for port in ports):
        return True
    if top_level(blocks, r"^vlan\s+(?!1$)[\d,\-]+$"):
        return True
    for port in ports:
        if port.switchable and port.block.has(r"^(switchport|spanning-tree\s+(portfast|bpduguard|guard))\b"):
            return True
    return False


def layer2_ports(ports: list[EosPort], blocks: list[CliBlock]) -> list[EosPort]:
    """Switch ports that carry their own layer-2 configuration.

    A port-channel member takes its layer-2 settings from the port-channel,
    so it is not assessed on its own.
    """
    if not switching_device(ports, blocks):
        return []
    return [port for port in ports if port.switchable and port.channel_group is None]


# --------------------------------------------------------------------------- #
# Access lists


@dataclass
class EosAcl:
    name: str
    number: int
    standard: bool
    family: str  # ip | ipv6 | mac
    entries: list[tuple[int, int | None, str]] = field(default_factory=list)  # line, seq, text
    remarks: dict[int, str] = field(default_factory=dict)  # line of entry -> remark above


_ACL_HEADER = re.compile(r"^(ip|ipv6|mac)\s+access-list\s+(standard\s+)?(\S+)\s*$", re.IGNORECASE)
_ACL_ENTRY = re.compile(r"^(?:(\d+)\s+)?(permit|deny)\s+(.*\S)\s*$", re.IGNORECASE)
_ACL_REMARK = re.compile(r"^(?:\d+\s+)?remark\s+(.*)$", re.IGNORECASE)


def read_acls(blocks: list[CliBlock]) -> list[EosAcl]:
    acls: list[EosAcl] = []
    for block in blocks:
        match = _ACL_HEADER.match(block.header)
        if not match:
            continue
        acl = EosAcl(
            name=match.group(3),
            number=block.number,
            standard=bool(match.group(2)),
            family=match.group(1).lower(),
        )
        remark: str | None = None
        for number, _, text in block.body:
            if m := _ACL_REMARK.match(text):
                remark = m.group(1).strip()
                continue
            entry = _ACL_ENTRY.match(text)
            if not entry:
                continue
            acl.entries.append((number, int(entry.group(1)) if entry.group(1) else None, text))
            if remark:
                acl.remarks[number] = remark
        acls.append(acl)
    return acls


@dataclass
class AclUse:
    #: ACL name -> [(interface, direction)] for interface bindings.
    interface: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    #: ACL name -> management services it restricts ("ssh", "telnet", "api", ...).
    management: dict[str, set[str]] = field(default_factory=dict)
    #: ACL names applied to the control plane or to SNMP/NTP serving.
    control_plane: set[str] = field(default_factory=set)
    snmp: set[str] = field(default_factory=set)
    #: ACL names a route-map or similar uses to select routes.
    routing: set[str] = field(default_factory=set)


_ACCESS_GROUP = re.compile(r"^(?:ip|ipv6)\s+access-group\s+(\S+)(?:\s+vrf\s+\S+)?\s+(in|out)\b", re.IGNORECASE)
#: Inside a management block the direction is optional: ``management ssh``
#: writes ``ip access-group ACL [vrf V] in``, the eAPI VRF sub-block writes
#: ``ip access-group ACL``.
_MGMT_ACCESS_GROUP = re.compile(r"^(?:ip|ipv6)\s+access-group\s+(\S+)(?:\s+vrf\s+\S+)?(?:\s+in)?\s*$", re.IGNORECASE)
_MANAGEMENT_SERVICE = {
    "management ssh": "ssh",
    "management telnet": "telnet",
    "management api http-commands": "api",
    "management api gnmi": "gnmi",
    "management api restconf": "restconf",
    "management api netconf": "netconf",
    "management http-server": "api",
}


def acl_uses(blocks: list[CliBlock], ports: list[EosPort]) -> AclUse:
    uses = AclUse()
    for port in ports:
        for _, _, text in port.block.body:
            if m := _ACCESS_GROUP.match(text):
                uses.interface.setdefault(m.group(1).lower(), []).append((port.name, m.group(2).lower()))
    for block in blocks:
        header = block.header.lower()
        service = _MANAGEMENT_SERVICE.get(header)
        if service:
            for _, _, text in block.body:
                if m := _MGMT_ACCESS_GROUP.match(text):
                    uses.management.setdefault(m.group(1).lower(), set()).add(service)
            continue
        if header == "system control-plane" or header == "control-plane":
            for _, _, text in block.body:
                if m := _ACCESS_GROUP.match(text):
                    uses.control_plane.add(m.group(1).lower())
            continue
        if m := re.match(r"^snmp-server\s+(?:ipv4|ipv6)\s+access-list\s+(\S+)", header):
            uses.snmp.add(m.group(1))
        elif m := re.match(r"^snmp-server\s+community\s+\S+(?:\s+view\s+\S+)?(?:\s+(?:ro|rw))?(?:\s+ipv6\s+\S+)?\s+(\S+)$", header):
            if m.group(1) not in {"ro", "rw"}:
                uses.snmp.add(m.group(1))
        elif m := re.match(r"^ntp\s+serve\s+(?:ip|ipv6)\s+access-group\s+(\S+)", header):
            uses.control_plane.add(m.group(1))
        elif header.startswith("route-map "):
            for _, _, text in block.body:
                if m := re.match(r"^match\s+(?:ip|ipv6)\s+address\s+(?:access-list\s+)?(\S+)$", text, re.IGNORECASE):
                    if m.group(1).lower() != "prefix-list":
                        uses.routing.add(m.group(1).lower())
    return uses


def management_only(acl: EosAcl, uses: AclUse) -> bool:
    name = acl.name.lower()
    plane = name in uses.management or name in uses.control_plane or name in uses.snmp
    return plane and name not in uses.interface


def acl_sources(acl: EosAcl) -> list[str]:
    """Sources the permit entries of an access list admit."""
    sources: list[str] = []
    for _, _, text in acl.entries:
        tokens = text.split()
        if tokens and tokens[0].isdigit():
            tokens = tokens[1:]
        if not tokens or tokens[0].lower() != "permit":
            continue
        rest = tokens[1:] if acl.standard else tokens[2:]
        if not rest:
            continue
        head = rest[0].lower()
        if head in {"any", "any4", "any6"}:
            sources.append("any")
        elif head == "host" and len(rest) > 1:
            sources.append(rest[1])
        elif "/" in head:
            sources.append(rest[0])
        elif len(rest) > 1 and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", rest[0]) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", rest[1]):
            try:
                prefix = 32 - bin(int(ipaddress.IPv4Address(rest[1]))).count("1")
                sources.append(str(ipaddress.ip_network(f"{rest[0]}/{prefix}", strict=False)))
            except ValueError:
                sources.append(f"{rest[0]} {rest[1]}")
        elif re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", rest[0]):
            sources.append(rest[0])
    return sources


# --------------------------------------------------------------------------- #
# Management services


@dataclass
class ServiceState:
    name: str
    block: CliBlock | None
    #: VRF name -> enabled.  "default" is the default VRF.
    vrfs: dict[str, bool] = field(default_factory=dict)
    #: VRF name -> ACL bound there (None when none).
    acls: dict[str, str | None] = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        return any(self.vrfs.values())


def _service_state(
    name: str, block: CliBlock | None, default_on: bool, default_vrf_follows_global: bool = True
) -> ServiceState:
    state = ServiceState(name=name, block=block)
    if block is None:
        state.vrfs["default"] = default_on
        state.acls["default"] = None
        return state
    direct = [text.lower() for _, text in direct_body(block)]
    top_on = default_on
    if "shutdown" in direct:
        top_on = False
    elif "no shutdown" in direct:
        top_on = True
    sections = vrf_sections(block)
    # SSH and Telnet serve the default VRF whenever they are on.  For the
    # eAPI it is not settled from the export once other VRFs are named, so
    # the default VRF is counted only when nothing else is configured or it
    # is named itself -- an unrestricted listener is not asserted on a guess.
    state.vrfs["default"] = top_on if (default_vrf_follows_global or not sections) else False
    state.acls["default"] = None
    for _, text in direct_body(block):
        if m := _MGMT_ACCESS_GROUP.match(text):
            vrf = re.search(r"\bvrf\s+(\S+)", text, re.IGNORECASE)
            state.acls[vrf.group(1) if vrf else "default"] = m.group(1)
    for vrf, lines in sections.items():
        lowered = [text.lower() for _, text in lines]
        on = "no shutdown" in lowered or ("shutdown" not in lowered and default_on)
        # A VRF named under the block is only served once its own
        # 'no shutdown' is given (EOS 4.2x); the global switch still governs.
        if vrf.lower() == "default":
            state.vrfs["default"] = top_on and on
        else:
            state.vrfs[vrf] = "no shutdown" in lowered
        for _, text in lines:
            if m := _MGMT_ACCESS_GROUP.match(text):
                state.acls[vrf] = m.group(1)
    return state


def management_states(blocks: list[CliBlock]) -> dict[str, ServiceState]:
    by_header = {block.header.lower(): block for block in blocks}
    states = {
        "ssh": _service_state("ssh", by_header.get("management ssh"), default_on=True),
        "telnet": _service_state("telnet", by_header.get("management telnet"), default_on=False),
    }
    api = by_header.get("management api http-commands")
    states["api"] = _service_state("api", api, default_on=False, default_vrf_follows_global=False) if api else ServiceState("api", None, {"default": False}, {})
    return states


def api_protocols(blocks: list[CliBlock]) -> tuple[bool, bool, tuple[int, str] | None, str | None]:
    """(https, http, line enabling http, ssl profile) for the eAPI listener."""
    https, http, http_line, profile = True, False, None, None
    for block in blocks:
        if block.header.lower() not in {"management api http-commands", "management http-server"}:
            continue
        for number, text in direct_body(block):
            low = text.lower()
            if low == "no protocol https":
                https = False
            elif m := re.match(r"protocol https(?:\s+ssl\s+profile\s+(\S+))?", low):
                https = True
                if m.group(1):
                    profile = text.split()[-1]
            elif re.match(r"protocol http(\s+port\s+\d+)?$", low):
                http, http_line = True, (number, text)
            elif low == "no protocol http":
                http = False
    return https, http, http_line, profile


# --------------------------------------------------------------------------- #
# BGP


@dataclass
class EosBgpPeer:
    name: str
    number: int
    vrf: str = "default"
    remote_as: str | None = None
    password: bool = False
    #: None when not stated (EOS default 12000); 0 means unlimited.
    maximum_routes: int | None = None
    maximum_routes_line: tuple[int, str] | None = None
    warning_only: bool = False
    accepted_limit: bool = False
    inbound_filter: bool = False
    shutdown: bool = False
    is_group: bool = False
    group: str | None = None


def read_eos_bgp(blocks: list[CliBlock]) -> tuple[str | None, int | None, list[EosBgpPeer]]:
    """Local AS, its line, and every neighbor with its peer group resolved."""
    for block in blocks:
        match = re.match(r"^router bgp\s+(\S+)", block.header, re.IGNORECASE)
        if not match:
            continue
        local_as = match.group(1)
        peers: dict[tuple[str, str], EosBgpPeer] = {}
        vrf = "default"
        vrf_indent: int | None = None
        for number, indent, text in block.body:
            if vrf_indent is not None and indent <= vrf_indent:
                vrf, vrf_indent = "default", None
            if m := re.match(r"^vrf\s+(\S+)$", text, re.IGNORECASE):
                vrf, vrf_indent = m.group(1), indent
                continue
            m = re.match(r"^neighbor\s+(\S+)\s+(.*)$", text, re.IGNORECASE)
            if not m:
                continue
            name, rest = m.group(1), m.group(2).strip()
            low = rest.lower()
            key = (vrf, name)
            peer = peers.get(key)
            if peer is None:
                default_group = peers.get(("default", name))
                # A peer group defined in the default instance is the same
                # group when a VRF configures it; an address is a new peer.
                peer = default_group if default_group is not None and default_group.is_group else None
            if peer is None:
                peer = peers.setdefault(key, EosBgpPeer(name=name, number=number, vrf=vrf))
            if low in {"peer group", "peer-group"}:
                peer.is_group = True
            elif gm := re.match(r"^peer[ -]group\s+(\S+)$", rest, re.IGNORECASE):
                peer.group = gm.group(1)
            elif am := re.match(r"^remote-as\s+(\S+)", low):
                peer.remote_as = am.group(1)
            elif low.startswith("password"):
                peer.password = True
            elif mm := re.match(r"^maximum-routes\s+(\d+)(.*)$", low):
                peer.maximum_routes = int(mm.group(1))
                peer.warning_only = "warning-only" in mm.group(2)
                peer.maximum_routes_line = (number, text)
            elif re.match(r"^maximum-accepted-routes\s+[1-9]", low):
                peer.accepted_limit = True
            elif re.match(r"^(?:route-map|prefix-list)\s+\S+\s+in$", low) or re.match(r"^(?:route-map|prefix-list)\s+in\s+\S+$", low):
                peer.inbound_filter = True
            elif low == "shutdown":
                peer.shutdown = True
        resolved: list[EosBgpPeer] = []
        for peer in peers.values():
            if peer.is_group:
                continue
            group = peers.get((peer.vrf, peer.group or "")) or peers.get(("default", peer.group or ""))
            if group is not None:
                merged = EosBgpPeer(**{**peer.__dict__})
                merged.remote_as = peer.remote_as or group.remote_as
                merged.password = peer.password or group.password
                if peer.maximum_routes is None:
                    merged.maximum_routes = group.maximum_routes
                    merged.maximum_routes_line = group.maximum_routes_line
                    merged.warning_only = group.warning_only
                merged.accepted_limit = peer.accepted_limit or group.accepted_limit
                merged.inbound_filter = peer.inbound_filter or group.inbound_filter
                merged.shutdown = peer.shutdown or group.shutdown
                peer = merged
            resolved.append(peer)
        return local_as, block.number, resolved
    return None, None, []


def ebgp(peer: EosBgpPeer, local_as: str | None) -> bool:
    if peer.remote_as in {None, "internal"}:
        return False
    if peer.remote_as == "external":
        return True
    return peer.remote_as != local_as
