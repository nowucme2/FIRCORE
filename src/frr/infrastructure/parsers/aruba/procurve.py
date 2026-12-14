"""ArubaOS-Switch (formerly HPE ProCurve): 2530, 2930F/M, 3810M, 5400R.

The platform is VLAN-centric.  A port has no ``switchport mode``; its role
follows from the VLANs it belongs to:

* untagged in one VLAN and tagged in none -- an access port in that VLAN;
* tagged in one or more VLANs -- a trunk, whose untagged VLAN (if any) is the
  native VLAN;
* every port starts untagged in VLAN 1 (``DEFAULT_VLAN``), and the export lists
  VLAN 1's membership explicitly (``untagged 41-52`` / ``no untagged 1-40``).

Defaults this reader relies on, each from the ArubaOS-Switch 16.x management
and configuration guide:

* the Telnet server and plaintext web management are on unless the export says
  ``no telnet-server`` / ``no web-management [plaintext]`` (from 16.11 the
  factory configuration carries those lines; an upgraded switch keeps whatever
  it had);
* the SSH server is on unless ``no ip ssh``;
* ``console idle-timeout`` is 0 (never) unless set, in seconds;
* proxy ARP, directed broadcast, GVRP and DHCP snooping are off unless stated.
* there is no VLAN "allow all" on a trunk: every VLAN a port carries is named.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from functools import lru_cache

from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
    HardeningItem,
    HardeningSettings,
    Interface,
    LocalUser,
    Route,
)
from frr.infrastructure.parsers.aruba.common import (
    AclEntry,
    VlanFeature,
    banner_text,
    connected_interface,
    expand_ports,
    item,
    mask_banners,
    natural_key,
    parse_ace,
    prefix_of,
    sample,
    subnet_sources,
    to_policy,
    unquote,
    vlan_coverage,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.network_hardening import cli_blocks, parse_vlan_list, read_bgp

OS_NAME = "ArubaOS-Switch"

HEADER = re.compile(
    r"^;\s*(\S+)\s+Configuration Editor;\s*Created on release\s*#\s*([A-Z]{1,3})\.(\d+\.\d+\.\d+)",
    re.IGNORECASE | re.MULTILINE,
)

#: Product number in the header -> marketing name.
_PRODUCTS = {
    "j9772a": "2530-48G-PoE+", "j9773a": "2530-24G-PoE+", "j9775a": "2530-48G", "j9776a": "2530-24G",
    "j9727a": "2920-24G-PoE+", "j9729a": "2920-48G-PoE+", "j9728a": "2920-48G", "j9726a": "2920-24G",
    "jl253a": "2930F-24G-4SFP+", "jl254a": "2930F-48G-4SFP+", "jl255a": "2930F-24G-PoE+-4SFP+",
    "jl256a": "2930F-48G-PoE+-4SFP+", "jl319a": "2930M-24G", "jl321a": "2930M-48G", "jl322a": "2930M-48G-PoE+",
    "jl071a": "3810M-24G", "jl072a": "3810M-48G", "jl075a": "3810M-16SFP+", "jl076a": "3810M-40G-8SFP+",
    "j9850a": "5406R", "j9851a": "5412R", "j9821a": "5406R zl2", "j9822a": "5412R zl2",
}

_PORT = r"(?:[A-Za-z]{1,3})?\d+(?:/[A-Za-z]?\d+)?"
_PORT_TOKEN = re.compile(rf"^{_PORT}(?:[-,]{_PORT})*$")

_STP_PORT_FEATURES = ("admin-edge-port", "bpdu-protection", "root-guard", "loop-guard", "bpdu-filter")
#: ``console idle-timeout`` and severities as ArubaOS-Switch names them.
_SEVERITY = {"major": 2, "error": 3, "warning": 4, "info": 6, "debug": 7}


def is_port_list(token: str) -> bool:
    return bool(_PORT_TOKEN.match(token))


@dataclass
class PcPort:
    name: str
    line: int
    untagged: int | None = None
    untagged_line: int | None = None
    tagged: list[int] = field(default_factory=list)
    tagged_line: int | None = None
    enabled: bool = True
    description: str | None = None
    interface_line: int | None = None
    #: feature -> line number where it is turned on for this port
    flags: dict[str, int] = field(default_factory=dict)
    acl: tuple[str, str] | None = None
    trunk_parent: str | None = None
    #: Tagged VLANs that are voice VLANs ('voice' in the VLAN).  An IP phone
    #: port is untagged in the data VLAN and tagged in the voice VLAN; it is
    #: an access port, as 'switchport voice vlan' is on Cisco.
    voice: list[int] = field(default_factory=list)

    @property
    def mode(self) -> str | None:
        data = [vlan for vlan in self.tagged if vlan not in self.voice]
        if data or (self.tagged and self.untagged is None):
            return "trunk"
        if self.untagged is not None:
            return "access"
        return None

    @property
    def anchor(self) -> int:
        return self.interface_line or self.untagged_line or self.tagged_line or self.line


@dataclass
class PcVlan:
    vlan_id: int
    line: int
    name: str | None = None
    address: str | None = None
    address_line: int | None = None
    #: (line number, stripped text) of every statement in the block
    body: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class PcConfig:
    lines: list[str]
    top: list[tuple[int, str]]
    ports: dict[str, PcPort]
    vlans: dict[int, PcVlan]
    acl_entries: list[AclEntry]
    #: ACL name (lower) -> (interface, direction)
    bindings: dict[str, tuple[str, str]]
    blocks: list

    def first(self, pattern: str) -> tuple[int, str] | None:
        regex = re.compile(pattern, re.IGNORECASE)
        return next(((n, t) for n, t in self.top if regex.search(t)), None)

    def all(self, pattern: str) -> list[tuple[int, str]]:
        regex = re.compile(pattern, re.IGNORECASE)
        return [(n, t) for n, t in self.top if regex.search(t)]


def detect(config_text: str) -> int:
    if HEADER.search(config_text[:4000]):
        return 100
    markers = (
        re.search(r'^\s+name\s+"DEFAULT_VLAN"', config_text, re.MULTILINE),
        re.search(r"^password\s+manager\b", config_text, re.MULTILINE),
        re.search(r"^ip authorized-managers\s", config_text, re.MULTILINE),
        re.search(r"^\s+(?:no\s+)?untagged\s+[A-Za-z]?\d", config_text, re.MULTILINE),
        re.search(r"^spanning-tree\s+\S+\s+admin-edge-port", config_text, re.MULTILINE),
        re.search(r"^(?:timesync|sntp server priority)\s", config_text, re.MULTILINE),
    )
    hits = sum(1 for marker in markers if marker)
    return 60 + hits if hits >= 2 else 0


# --------------------------------------------------------------------------- #
# Structure


@lru_cache(maxsize=8)
def analyse(config_text: str) -> PcConfig:
    lines = config_text.splitlines()
    masked = mask_banners(lines)
    blocks = cli_blocks(masked)
    top = [(block.number, block.header) for block in blocks]
    ports: dict[str, PcPort] = {}
    vlans: dict[int, PcVlan] = {}
    acl_entries: list[AclEntry] = []
    bindings: dict[str, tuple[str, str]] = {}

    def port(name: str, number: int) -> PcPort:
        return ports.setdefault(name, PcPort(name=name, line=number))

    def flag(names: list[str], feature: str, number: int) -> None:
        for name in names:
            port(name, number).flags.setdefault(feature, number)

    def vlan_statement(vlan: PcVlan, number: int, text: str) -> None:
        low = text.lower()
        vlan.body.append((number, text))
        if m := re.match(r'^name\s+(.+)$', text, re.IGNORECASE):
            vlan.name = unquote(m.group(1))
        elif m := re.match(r"^untagged\s+(\S+)", low):
            for name in expand_ports(text.split()[1]):
                entry = port(name, number)
                entry.untagged, entry.untagged_line = vlan.vlan_id, number
        elif m := re.match(r"^tagged\s+(\S+)", low):
            for name in expand_ports(text.split()[1]):
                entry = port(name, number)
                if vlan.vlan_id not in entry.tagged:
                    entry.tagged.append(vlan.vlan_id)
                entry.tagged_line = entry.tagged_line or number
        elif m := re.match(r"^ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", low):
            try:
                network = ipaddress.ip_interface(f"{m.group(1)}/{m.group(2)}")
                vlan.address = f"{m.group(1)}/{network.network.prefixlen}"
            except ValueError:
                vlan.address = f"{m.group(1)} {m.group(2)}"
            vlan.address_line = number
        elif m := re.match(r"^ip address\s+(\d+\.\d+\.\d+\.\d+/\d+)", low):
            vlan.address, vlan.address_line = m.group(1), number
        elif low.startswith("ip address dhcp-bootp"):
            vlan.address, vlan.address_line = "dhcp", number
        elif m := re.match(r'^ip access-group\s+("[^"]+"|\S+)\s+(in|out|vlan)\b', text, re.IGNORECASE):
            bindings.setdefault(unquote(m.group(1)).lower(), (f"vlan {vlan.vlan_id}", m.group(2).lower()))

    def interface_statement(names: list[str], number: int, text: str) -> None:
        low = text.lower()
        for name in names:
            entry = port(name, number)
            if low == "disable":
                entry.enabled = False
            elif low == "enable":
                entry.enabled = True
            elif m := re.match(r"^name\s+(.+)$", text, re.IGNORECASE):
                entry.description = unquote(m.group(1))
            elif re.match(r"^(?:broadcast-limit\s+\d+|rate-limit\s+(?:bcast|mcast)\s+in\b)", low):
                entry.flags.setdefault("storm", number)
            elif low.startswith("dhcp-snooping trust"):
                entry.flags.setdefault("dhcp_trust", number)
            elif low.startswith("arp-protect trust"):
                entry.flags.setdefault("arp_trust", number)
            elif low.startswith("ip source-lockdown"):
                entry.flags.setdefault("source_lockdown", number)
            elif low == "loop-protect":
                entry.flags.setdefault("loop_protect", number)
            elif m := re.match(r"^spanning-tree\s+(.+)$", low):
                for feature in _STP_PORT_FEATURES:
                    if re.search(rf"\b{feature}\b", m.group(1)):
                        entry.flags.setdefault(feature, number)
            elif re.match(r"^port-security\s.*\blearn-mode\s+(static|configured|limited-continuous|port-access)", low):
                entry.flags.setdefault("port_security", number)
            elif low.startswith(("aaa port-access authenticator", "aaa port-access mac-based")):
                entry.flags.setdefault("port_access", number)
            elif m := re.match(r'^ip access-group\s+("[^"]+"|\S+)\s+(in|out)\b', text, re.IGNORECASE):
                entry.acl = (unquote(m.group(1)), m.group(2).lower())
                bindings.setdefault(unquote(m.group(1)).lower(), (name, m.group(2).lower()))

    for block in blocks:
        header = block.header
        low = header.lower()
        number = block.number
        if m := re.match(r"^vlan\s+(\d+)\s*(.*)$", header, re.IGNORECASE):
            vlan = vlans.setdefault(int(m.group(1)), PcVlan(vlan_id=int(m.group(1)), line=number))
            if m.group(2):
                vlan_statement(vlan, number, m.group(2).strip())
            for line_number, _, text in block.body:
                if text.lower() != "exit":
                    vlan_statement(vlan, line_number, text)
            continue
        if m := re.match(r"^interface\s+(\S+)\s*(.*)$", header, re.IGNORECASE):
            names = expand_ports(m.group(1))
            for name in names:
                entry = port(name, number)
                entry.interface_line = entry.interface_line or number
            if m.group(2):
                interface_statement(names, number, m.group(2).strip())
            for line_number, _, text in block.body:
                if text.lower() != "exit":
                    interface_statement(names, line_number, text)
            continue
        if m := re.match(r'^ip access-list\s+(extended|standard)\s+("[^"]+"|\S+)\s*$', header, re.IGNORECASE):
            name = unquote(m.group(2))
            standard = m.group(1).lower() == "standard"
            auto = 0
            remark: str | None = None
            for line_number, _, text in block.body:
                if note := re.match(r"^(?:\d+\s+)?remark\s+(.+)$", text, re.IGNORECASE):
                    remark = unquote(note.group(1))
                    continue
                entry_match = re.match(r"^(?:(\d+)\s+)?((?:permit|deny)\b.*)$", text, re.IGNORECASE)
                if not entry_match:
                    continue
                auto = int(entry_match.group(1)) if entry_match.group(1) else auto + 10
                ace = parse_ace(name, auto, line_number, text, entry_match.group(2), standard, wildcard=True)
                if ace:
                    ace.description, remark = remark, None
                    acl_entries.append(ace)
            continue
        if m := re.match(r"^access-list\s+(\d+)\s+((?:permit|deny)\b.*)$", header, re.IGNORECASE):
            name = m.group(1)
            sequence = sum(1 for entry in acl_entries if entry.acl == name) * 10 + 10
            ace = parse_ace(name, sequence, number, header, m.group(2), int(name) < 100, wildcard=True)
            if ace:
                acl_entries.append(ace)
            continue
        # Global statements that take a port list.
        if m := re.match(r"^spanning-tree\s+(\S+)\s+(.+)$", low):
            if is_port_list(m.group(1)):
                for feature in _STP_PORT_FEATURES:
                    if re.search(rf"\b{feature}\b", m.group(2)):
                        flag(expand_ports(header.split()[1]), feature, number)
            continue
        if m := re.match(r"^loop-protect\s+(\S+)\s*$", header, re.IGNORECASE):
            if is_port_list(m.group(1)):
                flag(expand_ports(m.group(1)), "loop_protect", number)
            continue
        if m := re.match(r"^(dhcp-snooping|arp-protect)\s+trust\s+(.+)$", header, re.IGNORECASE):
            flag(expand_ports(m.group(2)), "dhcp_trust" if m.group(1).lower() == "dhcp-snooping" else "arp_trust", number)
            continue
        if m := re.match(r"^ip source-lockdown\s+(\S+)", header, re.IGNORECASE):
            flag(expand_ports(m.group(1)), "source_lockdown", number)
            continue
        if m := re.match(r"^port-security\s+(\S+)\s+(.*)$", header, re.IGNORECASE):
            if re.search(r"learn-mode\s+(static|configured|limited-continuous|port-access)", m.group(2), re.IGNORECASE):
                flag(expand_ports(m.group(1)), "port_security", number)
            continue
        if m := re.match(r"^aaa port-access\s+(authenticator|mac-based)\s+(\S+)", header, re.IGNORECASE):
            if is_port_list(m.group(2)):
                flag(expand_ports(m.group(2)), "port_access", number)
            continue
        if m := re.match(r"^trunk\s+(\S+)\s+(trk\d+)\b", header, re.IGNORECASE):
            for name in expand_ports(m.group(1)):
                port(name, number).trunk_parent = m.group(2)[:1].upper() + m.group(2)[1:].lower()
            continue
    voice = {vlan.vlan_id for vlan in vlans.values() if any(text.lower() == "voice" for _, text in vlan.body)}
    for entry in ports.values():
        entry.voice = [vlan for vlan in entry.tagged if vlan in voice]
    return PcConfig(
        lines=lines, top=top, ports=ports, vlans=vlans, acl_entries=acl_entries, bindings=bindings, blocks=blocks
    )


# --------------------------------------------------------------------------- #
# Model


def _device_type(product: str | None) -> str:
    name = _PRODUCTS.get((product or "").lower())
    return f"Aruba {name} Switch" if name else "ArubaOS-Switch Switch"


def parse(config_text: str) -> CommonFirewallModel:
    config = analyse(config_text)
    header = HEADER.search(config_text[:4000])
    model = CommonFirewallModel(vendor=FirewallVendor.ARUBA, raw_config_hash=config_hash(config_text))
    model.os_name = OS_NAME
    model.os_version = header.group(3) if header else None
    model.device_type = _device_type(header.group(1) if header else None)
    if host := config.first(r"^hostname\s+"):
        model.system_settings.hostname = unquote(host[1].split(None, 1)[1])
        model.device_name = model.system_settings.hostname

    _interfaces(model, config)
    _policies(model, config)
    _routes(model, config)
    _management(model, config)
    _accounts(model, config)
    _services(model, config)
    return model


def _interfaces(model: CommonFirewallModel, config: PcConfig) -> None:
    model.layer2.spanning_tree_capable = True
    model.layer2.loop_guard_default = any("loop-guard" in port.flags for port in config.ports.values())
    for port in sorted(config.ports.values(), key=lambda p: natural_key(p.name)):
        parent = config.ports.get(port.trunk_parent) if port.trunk_parent else None
        source = parent or port
        mode = source.mode
        model.interfaces.append(Interface(
            name=port.name,
            enabled=port.enabled,
            description=port.description,
            interface_type="switchport",
            parent_interface=port.trunk_parent,
            switchport_mode=mode,
            vlan_id=source.untagged if mode == "access" else None,
            # ArubaOS-Switch has no trunk negotiation protocol (DTP is Cisco's).
            negotiation_disabled=mode == "trunk",
            portfast_enabled="admin-edge-port" in source.flags,
            bpdu_guard_enabled="bpdu-protection" in source.flags,
            root_guard_enabled="root-guard" in source.flags,
            port_security_enabled=bool({"port_security", "port_access"} & set(source.flags)),
            configured=mode is not None or port.trunk_parent is not None,
        ))
    for vlan in sorted(config.vlans.values(), key=lambda v: v.vlan_id):
        if not vlan.address:
            continue
        model.interfaces.append(Interface(
            name=f"vlan {vlan.vlan_id}",
            description=vlan.name,
            interface_type="vlan",
            ip_address=vlan.address,
            network_prefixes=prefix_of(vlan.address) if vlan.address != "dhcp" else [],
        ))


def _policies(model: CommonFirewallModel, config: PcConfig) -> None:
    model.security_policies = [
        to_policy(entry, config.bindings.get(entry.acl.lower())) for entry in config.acl_entries
    ]


def _routes(model: CommonFirewallModel, config: PcConfig) -> None:
    for _, text in config.all(r"^ip route\s"):
        tokens = text.split()
        if len(tokens) < 4:
            continue
        destination = tokens[2]
        rest = tokens[3:]
        if "/" not in destination and rest and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", rest[0]) and len(rest) > 1:
            try:
                destination = str(ipaddress.ip_network(f"{destination}/{rest[0]}", strict=False))
            except ValueError:
                destination = f"{destination} {rest[0]}"
            rest = rest[1:]
        gateway = rest[0] if rest and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", rest[0]) else None
        interface = None if gateway else (rest[0] if rest else None)
        model.routes.append(Route(
            destination=destination, gateway=gateway,
            interface=interface or connected_interface(gateway, model.interfaces),
        ))
    if config.first(r"^router ospf\b"):
        model.ospf.enabled = True
        model.ospf.instances = ["OSPF"]


def _management(model: CommonFirewallModel, config: PcConfig) -> None:
    sources: list[str] = []
    for _, text in config.all(r"^ip authorized-managers\s+\d"):
        tokens = text.split()
        address = tokens[2]
        mask = tokens[3] if len(tokens) > 3 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[3]) else "255.255.255.255"
        try:
            network = ipaddress.ip_network(f"{address}/{mask}", strict=False)
            sources.append(address if network.prefixlen == 32 else str(network))
        except ValueError:
            sources.append(f"{address} {mask}")
    model.management_access.allowed_sources = sources
    model.management_access.subnet_sources = subnet_sources(sources)

    timeout = config.first(r"^console idle-timeout\s+\d+$")
    if timeout:
        seconds = int(timeout[1].split()[2])
        if seconds == 0:
            model.system_settings.admin_session_logout_enabled = False
        else:
            model.system_settings.admin_timeout_minutes = max(1, math.ceil(seconds / 60))

    for kind, attribute in (("motd", "pre_login_banner"), ("exec", "post_login_banner")):
        banner = banner_text(config.lines, kind)
        if banner and banner[1]:
            setattr(model.system_settings, attribute, banner[1])
            setattr(model.system_settings, f"{attribute}_enabled", True)

    policy = model.system_settings.password_policy_settings
    if length := config.first(r"^password minimum-length\s+\d+"):
        policy.exported = True
        policy.minimum_length = int(length[1].split()[2])
    if config.first(r"^password complexity\b"):
        policy.exported = True
    if aging := config.first(r"^password aging-period\s+\d+|^password configuration aging-period\s+\d+"):
        days = int(aging[1].split()[-1])
        if config.first(r"^password configuration aging$|^password aging$") or "configuration" not in aging[1]:
            policy.exported = True
            policy.expiry_days = days
            model.system_settings.password_expiry_days = days
    if policy.exported:
        parts = []
        if policy.minimum_length is not None:
            parts.append(f"minimum length {policy.minimum_length}")
        model.system_settings.password_policy = ", ".join(parts) or "password complexity"


def _accounts(model: CommonFirewallModel, config: PcConfig) -> None:
    for role in ("manager", "operator"):
        lines = config.all(rf"^password\s+{role}\b")
        if not lines:
            if role == "manager":
                # No 'password manager' line: no manager password is set, and the
                # console and any enabled remote service give manager access.
                model.local_users.append(LocalUser(name="manager", privilege="manager", password_set=False))
            continue
        text = lines[0][1]
        name = re.search(r'user-name\s+("[^"]+"|\S+)', text, re.IGNORECASE)
        hashed = re.search(r"\b(plaintext|sha1|sha256|sha-256)\b", text, re.IGNORECASE)
        hash_type = None
        if hashed:
            hash_type = {"sha-256": "sha256"}.get(hashed.group(1).lower(), hashed.group(1).lower())
        model.local_users.append(LocalUser(
            name=unquote(name.group(1)) if name else role,
            privilege=role,
            password_set=True,
            credentials_exported=hashed is not None,
            password_hash_type=hash_type,
        ))
    for _, text in config.all(r"^aaa authentication local-user\s+"):
        name = re.match(r'^aaa authentication local-user\s+("[^"]+"|\S+)', text, re.IGNORECASE)
        group = re.search(r'\bgroup\s+("[^"]+"|\S+)', text, re.IGNORECASE)
        hashed = re.search(r"\bpassword\s+(plaintext|sha1|sha256)\b", text, re.IGNORECASE)
        model.local_users.append(LocalUser(
            name=unquote(name.group(1)),
            privilege=unquote(group.group(1)) if group else None,
            password_set=hashed is not None or " password" in text.lower(),
            credentials_exported=hashed is not None,
            password_hash_type=hashed.group(1).lower() if hashed else None,
        ))

    for _, text in config.all(r"^tacacs-server host\s+\S+"):
        model.aaa.tacacs_servers.append(text.split()[2])
    for _, text in config.all(r"^radius-server host\s+\S+"):
        model.aaa.radius_servers.append(text.split()[2])
    methods: list[str] = []
    for _, text in config.all(r"^aaa authentication\s+(ssh|telnet|console|web|login)\s+(login|enable)\s+"):
        for method in text.split()[4:]:
            if method.lower() in {"local", "tacacs", "radius", "peap-mschapv2", "ldap"} and method.lower() not in methods:
                methods.append(method.lower())
    model.aaa.authentication_methods = methods


def _services(model: CommonFirewallModel, config: PcConfig) -> None:
    # SNMP.  Each community answers v1 and v2c unless 'snmpv3 only'.
    v3_only = config.first(r"^snmpv3 only$") is not None
    disabled = config.first(r"^no snmp-server enable$") is not None
    communities = [] if v3_only else [
        unquote(re.match(r'^snmp-server community\s+("[^"]+"|\S+)', text, re.IGNORECASE).group(1))
        for _, text in config.all(r"^snmp-server community\s+\S+")
    ]
    v3 = config.first(r"^snmpv3 enable$") is not None
    model.snmp.communities = communities
    model.snmp.versions = (["v1", "v2c"] if communities else []) + (["v3"] if v3 else [])
    model.snmp.enabled = not disabled and bool(communities or v3)
    unprivate = []
    for _, text in config.all(r"^snmpv3 user\s+\S+"):
        name = unquote(re.match(r'^snmpv3 user\s+("[^"]+"|\S+)', text, re.IGNORECASE).group(1))
        if not re.search(r"\bpriv\b", text, re.IGNORECASE):
            level = "auth" if re.search(r"\bauth\b", text, re.IGNORECASE) else "noauth"
            unprivate.append(f"user {name} ({level})")
    model.snmp.v3_targets_without_privacy = unprivate if v3 else []

    # Time: SNTP or NTP, whichever 'timesync' selects (both are read).
    servers: list[str] = []
    authenticated: list[str] = []
    for _, text in config.all(r"^sntp server priority\s+\d+\s+\S+"):
        address = text.split()[4]
        servers.append(address)
        if re.search(r"\bkey-id\s+\d+", text, re.IGNORECASE):
            authenticated.append(address)
    for _, text in config.all(r"^ntp server\s+\S+"):
        address = text.split()[2]
        servers.append(address)
        if re.search(r"\bkey\s+\d+", text, re.IGNORECASE):
            authenticated.append(address)
    model.ntp.servers = list(dict.fromkeys(servers))
    model.ntp.enabled = bool(servers) and not config.first(r"^no timesync$")
    model.ntp.authentication_enabled = config.first(r"^(sntp|ntp) authentication\b") is not None
    model.ntp.authenticated_servers = sorted(set(authenticated))
    model.ntp.server_authentication_exported = True

    destinations = [text.split()[1] for _, text in config.all(r"^logging\s+\d+\.\d+\.\d+\.\d+")]
    model.logging.destinations = destinations
    model.logging.enabled = bool(destinations)
    if severity := config.first(r"^logging severity\s+\S+"):
        level = _SEVERITY.get(severity[1].split()[2].lower())
        if level is not None:
            model.syslog.severities = {"syslog": level}

    services = _service_list(config)
    if model.snmp.enabled:
        services.append("snmp")
    model.management_services = services


def _service_list(config: PcConfig) -> list[str]:
    services = []
    if not config.first(r"^no telnet-server$"):
        services.append("telnet")
    if not config.first(r"^no ip ssh$"):
        services.append("ssh")
    if not config.first(r"^no web-management(?:\s+plaintext)?$"):
        services.append("http")
    if config.first(r"^web-management ssl\b"):
        services.append("https")
    if config.first(r"^tftp server\b"):
        services.append("tftp")
    return services


def count_entries(config_text: str) -> int:
    return len(analyse(config_text).acl_entries)


# --------------------------------------------------------------------------- #
# Hardening


def read(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    config = analyse(config_text)
    lines = config.lines
    settings = HardeningSettings(aaa_assessed=True)
    items = settings.vendor_items

    members = {name for name, port in config.ports.items() if port.trunk_parent}
    live = [port for name, port in sorted(config.ports.items(), key=lambda kv: natural_key(kv[0]))
            if port.enabled and name not in members]
    # A port trusted for DHCP snooping or ARP protection is an uplink or a
    # server-facing infrastructure port, not a user access port.
    access = [port for port in live if port.mode == "access"
              and not {"dhcp_trust", "arp_trust"} & set(port.flags)]
    trunks = [port for port in live if port.mode == "trunk"]
    switching = any(port.mode for port in config.ports.values())
    anchor = access[0].anchor if access else None

    if switching:
        access_rows = [(port.name, port.untagged or 1, port.anchor) for port in access]

        def feature_state(global_pattern: str, vlan_pattern: str) -> VlanFeature:
            state = VlanFeature(global_line=config.first(global_pattern))
            for number, text in config.all(vlan_pattern):
                listed = parse_vlan_list(re.sub(vlan_pattern, "", text, flags=re.IGNORECASE))
                if listed:
                    state.vlans |= listed
                    state.vlan_lines.append(number)
            return state

        items["FRR-L2-008"] = vlan_coverage(
            "DHCP snooping", feature_state(r"^dhcp-snooping$", r"^dhcp-snooping vlan\s+"), access_rows, anchor, lines,
            "dhcp-snooping", "dhcp-snooping vlan", "; any of them can answer DHCP for its VLAN.",
        )
        items["FRR-L2-009"] = vlan_coverage(
            "ARP protection (dynamic ARP inspection)", feature_state(r"^arp-protect$", r"^arp-protect vlan\s+"),
            access_rows, anchor, lines, "arp-protect", "arp-protect vlan", "; ARP replies are forwarded unchecked.",
        )
        items["FRR-L2-010"] = []
        if access and not any("storm" in port.flags for port in access):
            items["FRR-L2-010"].append(item(
                f"{len(access)} access ports",
                f"None of the {len(access)} enabled access ports sets 'broadcast-limit' or 'rate-limit bcast/mcast in' "
                f"(for example {sample([p.name for p in access], 3)}).",
                anchor, lines))
        items["FRR-L2-015"] = []
        if access and not any("source_lockdown" in port.flags for port in access):
            items["FRR-L2-015"].append(item(
                f"{len(access)} access ports",
                f"No access port is covered by 'ip source-lockdown' (dynamic IP lockdown), so none checks the source "
                f"address against the DHCP-snooping bindings (for example {sample([p.name for p in access], 3)}).",
                anchor, lines))
        gvrp = config.first(r"^gvrp$")
        items["FRR-L2-011"] = [item(
            "GVRP",
            "'gvrp' is enabled. GVRP has no authentication: any device on a trunk can advertise VLANs and have the "
            "switch add them to its tagged ports (GVRP is off by default on ArubaOS-Switch).",
            gvrp[0], lines)] if gvrp else []
        vlan1_name = config.vlans.get(1).name if 1 in config.vlans else None
        items["FRR-L2-012"] = [
            item(port.name,
                 f"Trunk port {port.name} is tagged in VLAN(s) {sample([str(v) for v in sorted(port.tagged)])} and "
                 f"untagged in VLAN 1{f' ({vlan1_name})' if vlan1_name else ''}, so VLAN 1 is its native VLAN.",
                 port.untagged_line or port.anchor, lines)
            for port in trunks if port.untagged == 1
        ]
        items["FRR-L2-013"] = [
            item(port.name,
                 f"Access port {port.name} is enabled and untagged in VLAN 1{f' ({vlan1_name})' if vlan1_name else ''}.",
                 port.untagged_line or port.anchor, lines)
            for port in access if port.untagged == 1
        ]
        # A port carries only the VLANs it is tagged in; there is no "all".
        items["FRR-L2-014"] = []

    # ------------------------------------------------------------------ routing
    _routing_authentication(config, settings)
    items["FRR-INTF-006"] = []
    if directed := config.first(r"^ip directed-broadcast$"):
        items["FRR-INTF-006"].append(item(
            "ip directed-broadcast",
            "'ip directed-broadcast' is enabled globally, so the switch forwards packets addressed to the broadcast "
            "address of its routed VLANs (off by default).",
            directed[0], lines))
    items["FRR-INTF-007"] = []
    for vlan in sorted(config.vlans.values(), key=lambda v: v.vlan_id):
        for number, text in vlan.body:
            if re.match(r"^ip (local-)?proxy-arp$", text, re.IGNORECASE):
                items["FRR-INTF-007"].append(item(
                    f"vlan {vlan.vlan_id}", f"VLAN {vlan.vlan_id} has '{text}' enabled (off by default).", number, lines))
    if source_route := config.first(r"^(no\s+)?ip source-route$"):
        items["FRR-SERVICE-007"] = [] if source_route[1].lower().startswith("no ") else [item(
            "ip source-route", "'ip source-route' is configured, so the switch honours source-routed packets.",
            source_route[0], lines)]

    # ------------------------------------------------------------------ credentials
    manager = config.first(r"^password manager\b")
    if manager and re.search(r"\b(plaintext|sha1|sha256)\b", manager[1], re.IGNORECASE):
        items["FRR-AUTH-013"] = []
        if re.search(r"\bplaintext\b", manager[1], re.IGNORECASE):
            items["FRR-AUTH-013"].append(item(
                "password manager",
                "The manager (privileged) password is stored in clear text ('password manager ... plaintext').",
                manager[0], lines))
    encrypt = config.first(r"^encrypt-credentials\b")
    clear_secret = next(
        ((n, t) for n, t in config.top
         if re.search(r'\b(key|plaintext)\s+"[^"]*"', t, re.IGNORECASE) and "encrypted-key" not in t.lower()),
        None,
    )
    if encrypt:
        items["FRR-AUTH-014"] = []
    elif clear_secret:
        items["FRR-AUTH-014"] = [item(
            "encrypt-credentials",
            "'encrypt-credentials' is not configured and the configuration holds a secret in clear text (shown on "
            "this line), so anyone with a copy of the configuration can read it.",
            clear_secret[0], lines)]

    # ------------------------------------------------------------------ management crypto
    version = config.first(r"^ip ssh version\s+(1|1-or-2)$")
    if version:
        settings.weak_admin_crypto.append(item(
            "admin SSH", f"'{version[1]}' allows SSH protocol version 1.", version[0], lines))

    # ------------------------------------------------------------------ AAA
    tacacs = config.first(r"^tacacs-server host\s+")
    if tacacs:
        if not config.first(r"^aaa accounting commands\s+(start-stop|stop-only|interim-update)\s"):
            settings.aaa_accounting.append(item(
                "command accounting",
                "TACACS+ is configured but no 'aaa accounting commands' records the commands administrators run.",
                tacacs[0], lines))
        if not config.first(r"^aaa authorization commands\s+(tacacs|radius)"):
            settings.aaa_accounting.append(item(
                "command authorization",
                "TACACS+ is configured but no 'aaa authorization commands tacacs' checks each command against the "
                "server.",
                tacacs[0], lines))
    return settings


def _routing_authentication(config: PcConfig, settings: HardeningSettings) -> None:
    lines = config.lines
    ospf = config.first(r"^router ospf\b")
    rip = config.first(r"^router rip\b")
    for vlan in sorted(config.vlans.values(), key=lambda v: v.vlan_id):
        texts = [text.lower() for _, text in vlan.body]
        if ospf and any(re.match(r"^ip ospf\s+(\S+\s+)?area\s", t) for t in texts):
            passive = any(re.match(r"^ip ospf\s+(\S+\s+)?passive$", t) for t in texts)
            authenticated = any(re.search(r"^ip ospf\s+(\S+\s+)?(authentication-key|md5-auth-key-chain|md5-key)", t)
                                for t in texts)
            if not authenticated and not passive:
                settings.routing_auth.append(item(
                    f"OSPF on vlan {vlan.vlan_id}",
                    f"OSPF runs on VLAN {vlan.vlan_id} with no 'ip ospf authentication-key' or "
                    "'ip ospf md5-auth-key-chain', so any host on the VLAN can form an adjacency and inject routes.",
                    vlan.line, lines))
        if rip and any(t.startswith("ip rip") for t in texts):
            if not any(t.startswith("ip rip authentication") for t in texts):
                settings.routing_auth.append(item(
                    f"RIP on vlan {vlan.vlan_id}",
                    f"RIP runs on VLAN {vlan.vlan_id} with no authentication.", vlan.line, lines))
    _, _, peers = read_bgp(config.blocks)
    for peer in peers:
        if not peer.password and not peer.shutdown:
            settings.routing_auth.append(item(
                f"BGP neighbor {peer.name}",
                f"BGP neighbor {peer.name} has no TCP MD5 password, so the session can be spoofed or reset by a third "
                "party.",
                peer.number, lines))


__all__ = ["HardeningItem", "analyse", "count_entries", "detect", "parse", "read"]
