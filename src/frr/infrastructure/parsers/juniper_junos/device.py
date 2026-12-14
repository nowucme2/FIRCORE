"""What an EX/MX/QFX configuration builds: ports, VLANs, routed units, filters, routing.

Read once from the statements in ``statements.py`` and used by both the
parser (the inventory) and the hardening reader (the switch/router controls),
so the two can never disagree about which port is an access port or which
VLAN it sits in.

Junos defaults this module relies on, each verified against Juniper's
documentation for EX (ELS and non-ELS), QFX and MX:

* a unit with ``family ethernet-switching`` and no ``interface-mode`` /
  ``port-mode`` is an access port;
* an access port with no ``vlan members`` belongs to VLAN ``default`` (ID 1);
* a trunk carries untagged traffic only when ``native-vlan-id`` is set, and
  carries only the VLANs listed in ``vlan members`` (``all`` = every VLAN);
* Junos has no DTP: a trunk never negotiates.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from frr.infrastructure.parsers.juniper_junos.statements import (
    Statement,
    interface_ranges,
    junos_statements,
)

#: Interfaces that are never a transit/routed data interface.
MANAGEMENT_INTERFACES = ("me0", "em0", "em1", "fxp0", "fxp1", "vme", "jsrv", "bme0", "re0:mgmt", "re1:mgmt")


@dataclass
class Unit:
    name: str  # ge-0/0/0.0
    physical: str
    unit: str
    line: int | None
    families: set[str] = field(default_factory=set)
    addresses: list[tuple[str, int | None]] = field(default_factory=list)
    addresses6: list[tuple[str, int | None]] = field(default_factory=list)
    other_inet: str | None = None  # "dhcp", "unnumbered lo0.0"
    disabled: bool = False
    description: str | None = None
    #: (family, direction, filter name, line)
    filters: list[tuple[str, str, str, int | None]] = field(default_factory=list)
    no_redirects: bool = False
    proxy_arp: tuple[str, int | None] | None = None
    targeted_broadcast: int | None = None
    vlan_tag: int | None = None
    # ethernet-switching
    es_line: int | None = None
    mode: str | None = None
    mode_line: int | None = None
    vlan_members: list[str] = field(default_factory=list)
    members_line: int | None = None
    native_vlan: str | None = None
    native_line: int | None = None
    storm_control: str | None = None
    #: VRRP group -> [line, authenticated]
    vrrp: dict[str, list] = field(default_factory=dict)


@dataclass
class Physical:
    name: str
    line: int | None
    disabled: bool = False
    description: str | None = None
    lag_parent: str | None = None
    native_vlan: str | None = None
    native_line: int | None = None
    substantive: int = 0
    units: dict[str, Unit] = field(default_factory=dict)


@dataclass
class Vlan:
    name: str
    line: int | None
    vlan_id: int | None = None
    l3_interface: str | None = None
    dhcp_security: int | None = None
    arp_inspection: int | None = None
    ip_source_guard: int | None = None
    members: list[str] = field(default_factory=list)  # non-ELS ``vlans X interface Y``


@dataclass
class SwitchPort:
    """A layer-2 port: the physical name when it is unit 0, else ``name.unit``."""

    name: str
    unit: Unit
    physical: Physical
    mode: str
    vlans: set[int] | None  # None = all
    access_vlan: int | None
    native_vlan: int | None
    #: Line that best shows the port's role (the interface-mode / family line).
    line: int | None
    enabled: bool


@dataclass
class FilterTerm:
    family: str
    filter: str
    term: str
    line: int | None
    from_: dict[str, list[str]] = field(default_factory=dict)
    excepted: dict[str, list[str]] = field(default_factory=dict)
    then: list[str] = field(default_factory=list)


@dataclass
class BgpNeighbor:
    address: str
    group: str
    instance: str | None
    line: int | None
    ebgp: bool
    peer_as: str | None
    authenticated: bool
    import_policy: bool
    prefix_limit: bool


@dataclass
class JunosDevice:
    statements: list[Statement]
    els: bool
    physicals: dict[str, Physical]
    vlans: dict[str, Vlan]
    ports: list[SwitchPort]
    filters: dict[tuple[str, str], list[FilterTerm]]
    filter_bindings: dict[tuple[str, str], list[tuple[str, str, int | None]]]
    prefix_lists: dict[str, list[str]]
    ranges: dict[str, list[str]]

    # ------------------------------------------------------------------ helpers
    def find(self, *prefix: str | None) -> list[Statement]:
        return [statement for statement in self.statements if statement.starts(*prefix)]

    def first(self, *prefix: str | None) -> Statement | None:
        return next(iter(self.find(*prefix)), None)

    def has(self, *prefix: str | None) -> bool:
        return self.first(*prefix) is not None

    @property
    def switching(self) -> bool:
        return bool(self.ports)

    def units(self) -> list[Unit]:
        return [unit for physical in self.physicals.values() for unit in physical.units.values()]

    def routed_units(self) -> list[Unit]:
        """Enabled IPv4/IPv6 units that forward transit traffic."""
        out = []
        for unit in self.units():
            physical = self.physicals[unit.physical]
            if unit.disabled or physical.disabled:
                continue
            if not (unit.addresses or unit.addresses6):
                continue
            if is_management(unit.physical) or unit.physical.startswith("lo"):
                continue
            out.append(unit)
        return out

    def resolve_vlan(self, token: str) -> set[int] | None:
        """A ``vlan members`` token -> VLAN ids; ``None`` for ``all``."""
        token = token.strip()
        low = token.lower()
        if low == "all":
            return None
        if low == "default":
            return {self.vlans["default"].vlan_id or 1} if "default" in self.vlans else {1}
        if re.fullmatch(r"\d+", token):
            return {int(token)}
        if m := re.fullmatch(r"(\d+)-(\d+)", token):
            low_id, high_id = int(m.group(1)), int(m.group(2))
            return set(range(low_id, min(high_id, 4094) + 1))
        vlan = self.vlans.get(token) or next((v for k, v in self.vlans.items() if k.lower() == low), None)
        if vlan and vlan.vlan_id is not None:
            return {vlan.vlan_id}
        return set()

    def vlan_names(self, vlan_id: int) -> list[str]:
        return [name for name, vlan in self.vlans.items() if vlan.vlan_id == vlan_id]

    def port_refs(self, token: str) -> list[str]:
        """Port names an ``interface X`` reference covers (range names resolved, unit stripped)."""
        if token in self.ranges:
            return [port_key(p) for p in self.ranges[token]]
        return [port_key(token)]


def is_management(name: str) -> bool:
    return name.lower().startswith(MANAGEMENT_INTERFACES)


def port_key(name: str) -> str:
    """``ge-0/0/1.0`` and ``ge-0/0/1`` name the same switch port."""
    return name[:-2] if name.endswith(".0") else name


_INET_FAMILIES = {"inet": "inet", "inet6": "inet6", "ethernet-switching": "ethernet-switching", "bridge": "bridge",
                  "mpls": "mpls", "iso": "iso", "any": "any"}


def _network(address: str) -> str | None:
    try:
        return str(ipaddress.ip_interface(address).network)
    except ValueError:
        return None


def build_device(config_text: str) -> JunosDevice:
    statements = junos_statements(config_text)
    els = not any(
        s.starts("ethernet-switching-options") or (len(s.low) > 4 and "port-mode" in s.low)
        or s.starts("interfaces", "vlan", "unit")
        for s in statements
    )
    physicals: dict[str, Physical] = {}
    vlans: dict[str, Vlan] = {}
    filters: dict[tuple[str, str], list[FilterTerm]] = {}
    bindings: dict[tuple[str, str], list[tuple[str, str, int | None]]] = {}
    prefix_lists: dict[str, list[str]] = {}

    def bind(family: str, name: str, where: str, direction: str, line: int | None) -> None:
        bindings.setdefault((family, name), []).append((where, direction, line))

    for s in statements:
        t, low = s.tokens, s.low
        if low[0] == "interfaces" and len(t) >= 3 and low[1] != "interface-range":
            name = t[1]
            physical = physicals.setdefault(name, Physical(name=name, line=s.line))
            rest, rlow = t[2:], low[2:]
            if rlow[0] == "unit" and len(rest) >= 2:
                unit_id = rest[1]
                unit = physical.units.setdefault(unit_id, Unit(f"{name}.{unit_id}", name, unit_id, s.line))
                _read_unit(unit, rest[2:], rlow[2:], s.line, bind)
                physical.substantive += 1
                continue
            if rlow[0] == "disable":
                physical.disabled = True
            elif rlow[0] == "description":
                physical.description = " ".join(rest[1:])
            elif rlow[0] in {"ether-options", "gigether-options"} and "802.3ad" in rlow and rlow.index("802.3ad") + 1 < len(rlow):
                physical.lag_parent = rest[rlow.index("802.3ad") + 1]
                physical.substantive += 1
            elif rlow[0] == "native-vlan-id" and len(rest) > 1:
                physical.native_vlan, physical.native_line = rest[1], s.line
                physical.substantive += 1
            else:
                physical.substantive += 1
            continue
        if low[0] == "vlans" and len(t) >= 3:
            name = t[1]
            vlan = vlans.setdefault(name, Vlan(name=name, line=s.line))
            rlow = low[2:]
            if rlow[0] == "vlan-id" and len(t) > 3 and t[3].isdigit():
                vlan.vlan_id = int(t[3])
            elif rlow[0] in {"l3-interface", "l3-interface-ingress-counting"} and len(t) > 3:
                vlan.l3_interface = t[3]
            elif rlow[0] == "interface" and len(t) > 3:
                vlan.members.append(port_key(t[3]))
            elif rlow[:2] == ["forwarding-options", "dhcp-security"]:
                vlan.dhcp_security = vlan.dhcp_security or s.line
                if "arp-inspection" in rlow:
                    vlan.arp_inspection = vlan.arp_inspection or s.line
                if "ip-source-guard" in rlow:
                    vlan.ip_source_guard = vlan.ip_source_guard or s.line
            elif "filter" in rlow:
                i = rlow.index("filter")
                if i + 2 < len(rlow) and rlow[i + 1] in {"input", "output"}:
                    bind("ethernet-switching", t[2 + i + 2], f"vlan {name}", rlow[i + 1], s.line)
            continue
        if s.starts("ethernet-switching-options", "secure-access-port", "vlan") and len(t) >= 5:
            for name in ([t[3]] if t[3].lower() != "all" else ["*all*"]):
                vlan = vlans.setdefault(name, Vlan(name=name, line=s.line))
                feature = low[4]
                if feature in {"examine-dhcp", "arp-inspection", "ip-source-guard", "examine-dhcpv6"}:
                    vlan.dhcp_security = vlan.dhcp_security or s.line
                if feature == "arp-inspection":
                    vlan.arp_inspection = vlan.arp_inspection or s.line
                if feature == "ip-source-guard":
                    vlan.ip_source_guard = vlan.ip_source_guard or s.line
            continue
        if low[0] == "firewall":
            _read_filter(s, filters)
            continue
        if s.starts("policy-options", "prefix-list") and len(t) >= 4:
            if re.match(r"^[0-9a-fA-F:.]+(?:/\d+)?$", t[3]):
                prefix_lists.setdefault(t[2], []).append(t[3])
            else:
                prefix_lists.setdefault(t[2], [])
            continue
        if s.starts("forwarding-options", "family") and "filter" in low:
            i = low.index("filter")
            if i + 2 < len(low):
                bind(low[2] if low[2] != "ethernet-switching" else "ethernet-switching", t[i + 2], "forwarding-table",
                     low[i + 1], s.line)

    if els and any(u.families & {"ethernet-switching"} for p in physicals.values() for u in p.units.values()):
        vlans.setdefault("default", Vlan(name="default", line=None, vlan_id=1))
    for physical in physicals.values():
        for unit in physical.units.values():
            for family, direction, name, line in unit.filters:
                bind(family, name, unit.name, direction, line)

    device = JunosDevice(statements, els, physicals, vlans, [], filters, bindings, prefix_lists,
                         interface_ranges(statements))
    device.ports = _switch_ports(device)
    return device


def _read_unit(unit: Unit, rest: list[str], rlow: list[str], line: int | None, bind) -> None:
    if not rlow:
        return
    head = rlow[0]
    if head == "disable":
        unit.disabled = True
        return
    if head == "description":
        unit.description = " ".join(rest[1:])
        return
    if head == "vlan-id" and len(rest) > 1 and rest[1].isdigit():
        unit.vlan_tag = int(rest[1])
        return
    if head == "proxy-arp":
        unit.proxy_arp = (rest[1] if len(rest) > 1 else "restricted", line)
        return
    if head != "family" or len(rlow) < 2:
        return
    family = rlow[1]
    unit.families.add(family)
    attr, alow = rest[2:], rlow[2:]
    if family == "ethernet-switching":
        unit.es_line = unit.es_line or line
        if not alow:
            return
        if alow[0] in {"interface-mode", "port-mode"} and len(alow) > 1:
            unit.mode, unit.mode_line = alow[1], line
        elif alow[:2] == ["vlan", "members"] and len(attr) > 2:
            unit.vlan_members.extend(attr[2:])
            unit.members_line = unit.members_line or line
        elif alow[0] == "native-vlan-id" and len(attr) > 1:
            unit.native_vlan, unit.native_line = attr[1], line
        elif alow[0] == "storm-control" and len(attr) > 1:
            unit.storm_control = attr[1]
        elif alow[0] == "filter" and len(alow) > 2 and alow[1] in {"input", "output"}:
            unit.filters.append(("ethernet-switching", alow[1], attr[2], line))
        return
    if family in {"inet", "inet6"}:
        if not alow:
            return
        if alow[0] == "address" and len(attr) > 1:
            target = unit.addresses if family == "inet" else unit.addresses6
            if attr[1] not in [a for a, _ in target]:
                target.append((attr[1], line))
            if "vrrp-group" in alow or "vrrp-inet6-group" in alow:
                key = "vrrp-group" if "vrrp-group" in alow else "vrrp-inet6-group"
                index = alow.index(key)
                if index + 1 < len(attr):
                    group = unit.vrrp.setdefault(f"{'VRRP' if key == 'vrrp-group' else 'VRRPv6'} {attr[index + 1]}", [line, False])
                    if any(a.startswith("authentication") for a in alow[index + 2:]):
                        group[1] = True
        elif alow[0] in {"dhcp", "dhcp-client"}:
            unit.other_inet = "dhcp"
        elif alow[0] == "unnumbered-address" and len(attr) > 1:
            unit.other_inet = f"unnumbered {attr[1]}"
        elif alow[0] == "no-redirects":
            unit.no_redirects = True
        elif alow[0] == "targeted-broadcast":
            unit.targeted_broadcast = unit.targeted_broadcast or line
        elif alow[0] == "filter" and len(alow) > 2:
            direction = alow[1]
            names = attr[2:]
            if direction in {"input", "output"}:
                unit.filters.append((family, direction, names[0], line))
            elif direction in {"input-list", "output-list"}:
                for name in names:
                    unit.filters.append((family, direction.split("-")[0], name, line))


def _read_filter(s: Statement, filters: dict[tuple[str, str], list[FilterTerm]]) -> None:
    t, low = s.tokens, s.low
    if len(low) >= 4 and low[1] == "family" and low[3] == "filter":
        family, rest = low[2], t[4:]
    elif len(low) >= 2 and low[1] == "filter":
        family, rest = "inet", t[2:]
    else:
        return
    if len(rest) < 3 or rest[1].lower() != "term":
        return
    name, term_name, body = rest[0], rest[2], rest[3:]
    terms = filters.setdefault((family, name), [])
    term = next((x for x in terms if x.term == term_name), None)
    if term is None:
        term = FilterTerm(family, name, term_name, s.line)
        terms.append(term)
    if not body:
        return
    kind = body[0].lower()
    values = body[1:]
    if kind == "from" and values:
        key = values[0].lower()
        args = values[1:]
        if args and args[-1].lower() == "except":
            term.excepted.setdefault(key, []).extend(args[:-1])
        else:
            term.from_.setdefault(key, []).extend(args)
    elif kind == "then" and values:
        term.then.append(" ".join(values).lower())


def _switch_ports(device: JunosDevice) -> list[SwitchPort]:
    ports: list[SwitchPort] = []
    vlan_membership: dict[str, set[int]] = {}
    for vlan in device.vlans.values():
        for member in vlan.members:
            if vlan.vlan_id is not None:
                vlan_membership.setdefault(member, set()).add(vlan.vlan_id)
    for physical in device.physicals.values():
        for unit in physical.units.values():
            if "ethernet-switching" not in unit.families:
                continue
            name = physical.name if unit.unit == "0" else unit.name
            mode = (unit.mode or "access").lower()
            mode = "trunk" if mode in {"trunk", "tagged-access"} else "access"
            vlans: set[int] | None = set()
            for token in unit.vlan_members:
                resolved = device.resolve_vlan(token)
                if resolved is None:
                    vlans = None
                    break
                vlans |= resolved
            if vlans is not None:
                vlans |= vlan_membership.get(name, set())
            native_token = physical.native_vlan or unit.native_vlan
            native = None
            if native_token:
                resolved = device.resolve_vlan(native_token)
                native = min(resolved) if resolved else None
            access_vlan = None
            if mode == "access":
                access_vlan = min(vlans) if vlans else 1
            ports.append(SwitchPort(
                name=name, unit=unit, physical=physical, mode=mode, vlans=vlans, access_vlan=access_vlan,
                native_vlan=native, line=unit.mode_line or unit.members_line or unit.es_line or unit.line,
                enabled=not (unit.disabled or physical.disabled),
            ))
    return ports


# --------------------------------------------------------------------------- #
# BGP


def bgp_neighbors(device: JunosDevice) -> list[BgpNeighbor]:
    local_as: dict[str | None, str] = {}
    levels: dict[tuple[str | None, str | None, str | None], dict] = {}
    for s in device.statements:
        t, low = s.tokens, s.low
        instance = None
        if low[0] == "routing-instances" and len(t) > 3:
            instance, t, low = t[1], t[2:], low[2:]
        if low[:2] == ["routing-options", "autonomous-system"] and len(t) > 2:
            local_as[instance] = t[2]
            continue
        if low[:2] != ["protocols", "bgp"] or len(t) < 3:
            continue
        rest, rlow = t[2:], low[2:]
        group = neighbor = None
        if rlow[0] == "group" and len(rest) > 1:
            group, rest, rlow = rest[1], rest[2:], rlow[2:]
            if rlow and rlow[0] == "neighbor" and len(rest) > 1:
                neighbor, rest, rlow = rest[1], rest[2:], rlow[2:]
        key = (instance, group, neighbor)
        entry = levels.setdefault(key, {"line": s.line, "family": False, "limit": False})
        if not rlow:
            continue
        head = rlow[0]
        if head == "type" and len(rlow) > 1:
            entry["type"] = rlow[1]
        elif head == "peer-as" and len(rest) > 1:
            entry["peer_as"] = rest[1]
        elif head.startswith("authentication-key"):
            entry["auth"] = True
        elif head == "import":
            entry["import"] = True
        elif head == "family":
            entry["family"] = True
            if "prefix-limit" in rlow or "accepted-prefix-limit" in rlow:
                entry["limit"] = True
    neighbors: list[BgpNeighbor] = []
    for (instance, group, neighbor), entry in levels.items():
        if neighbor is None:
            continue
        chain = [entry, levels.get((instance, group, None), {}), levels.get((instance, None, None), {})]

        def inherited(key: str, chain: list = chain):
            return next((level[key] for level in chain if key in level), None)

        peer_type = inherited("type")
        peer_as = inherited("peer_as")
        mine = local_as.get(instance) or local_as.get(None)
        if peer_type == "external":
            ebgp = True
        elif peer_type == "internal":
            ebgp = False
        else:
            ebgp = bool(peer_as and mine and peer_as != mine)
        # ``family`` at a more specific level replaces the families above it.
        family_level = next((level for level in chain if level.get("family")), {})
        neighbors.append(BgpNeighbor(
            address=neighbor, group=group or "", instance=instance, line=entry["line"], ebgp=ebgp,
            peer_as=peer_as, authenticated=bool(inherited("auth")), import_policy=bool(inherited("import")),
            prefix_limit=bool(family_level.get("limit")),
        ))
    return neighbors


__all__ = ["JunosDevice", "SwitchPort", "Unit", "bgp_neighbors", "build_device", "is_management", "port_key"]
