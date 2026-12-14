"""AOS-CX (ArubaOS-CX 10.x): CX 6100/6200/6300/6400, 8320/8325/8360/8400.

Port-centric, unlike ArubaOS-Switch: ``interface 1/1/1`` carries ``vlan access
10`` or ``vlan trunk native 1`` / ``vlan trunk allowed 10,20``.

Defaults this reader relies on (AOS-CX 10.x command reference and hardening
guide):

* a physical or LAG interface is administratively down unless ``no shutdown``
  is shown; a VLAN, loopback or management interface is up unless
  ``shutdown`` is shown;
* a trunk with no ``vlan trunk native`` uses native VLAN 1 untagged, and with
  no ``vlan trunk allowed`` list carries every VLAN;
* SSH, HTTPS and SNMP answer only on the VRFs named by ``ssh server vrf``,
  ``https-server vrf`` and ``snmp-server vrf``; there is no plaintext HTTP
  server;
* ``session-timeout`` defaults to 30 minutes and is not shown at its default;
* a default CoPP policy is applied on every platform that supports CoPP and is
  not shown in the running configuration;
* proxy ARP is off unless ``ip proxy-arp`` is set on the interface;
* secrets are written as ``ciphertext``, encrypted with the export password.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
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
    item,
    mask_banners,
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

OS_NAME = "ArubaOS-CX"

VERSION = re.compile(r"^!\s*Version\s+ArubaOS-CX\s+(?:([A-Za-z]+)\.)?(\d+\.\d+\.\d+)", re.IGNORECASE | re.MULTILINE)

_SEVERITY = {"emerg": 0, "alert": 1, "crit": 2, "err": 3, "warning": 4, "notice": 5, "info": 6, "debug": 7}


@dataclass
class CxInterface:
    name: str
    kind: str  # physical | lag | vlan | loopback | mgmt | other
    line: int
    body: list[tuple[int, str]] = field(default_factory=list)
    shutdown: bool | None = None
    routing: bool | None = None
    mode: str | None = None
    access_vlan: int | None = None
    native_vlan: int | None = None
    native_tagged: bool = False
    allowed: str | None = None
    address: str | None = None
    lag_parent: str | None = None
    vrf: str | None = None
    description: str | None = None
    flags: dict[str, int] = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        if self.shutdown is not None:
            return not self.shutdown
        return self.kind not in {"physical", "lag"}

    @property
    def substantive(self) -> bool:
        return any(not re.match(r"^(no\s+)?shutdown$|^description\b", text, re.IGNORECASE) for _, text in self.body)

    def find(self, pattern: str) -> tuple[int, str] | None:
        regex = re.compile(pattern, re.IGNORECASE)
        return next(((n, t) for n, t in self.body if regex.search(t)), None)


@dataclass
class CxVlan:
    vlan_id: int
    line: int
    name: str | None = None
    body: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class CxConfig:
    lines: list[str]
    top: list[tuple[int, str]]
    interfaces: list[CxInterface]
    vlans: dict[int, CxVlan]
    acl_entries: list[AclEntry]
    #: ACL name (lower) -> (interface, direction)
    bindings: dict[str, tuple[str, str]]
    management_acls: set[str]
    blocks: list

    def first(self, pattern: str) -> tuple[int, str] | None:
        regex = re.compile(pattern, re.IGNORECASE)
        return next(((n, t) for n, t in self.top if regex.search(t)), None)

    def all(self, pattern: str) -> list[tuple[int, str]]:
        regex = re.compile(pattern, re.IGNORECASE)
        return [(n, t) for n, t in self.top if regex.search(t)]


def detect(config_text: str) -> int:
    if VERSION.search(config_text[:4000]):
        return 100
    markers = (
        re.search(r"^!export-password:", config_text, re.MULTILINE),
        re.search(r"^\s+vlan access\s+\d+", config_text, re.MULTILINE),
        re.search(r"^\s+vlan trunk (?:native|allowed)\s", config_text, re.MULTILINE),
        re.search(r"^(?:ssh server|https-server|snmp-server) vrf\s", config_text, re.MULTILINE),
        re.search(r"^user\s+\S+\s+group\s+\S+\s+password\s+ciphertext\s", config_text, re.MULTILINE),
        re.search(r"^interface\s+\d+/\d+/\d+\s*$", config_text, re.MULTILINE),
        re.search(r"^access-list ip\s+\S+\s*$", config_text, re.MULTILINE),
    )
    hits = sum(1 for marker in markers if marker)
    return 60 + hits if hits >= 2 else 0


def _kind(name: str) -> str:
    low = name.lower()
    if re.match(r"^\d+/\d+/\d+", low):
        return "physical"
    if low.startswith("lag"):
        return "lag"
    if low.startswith("vlan"):
        return "vlan"
    if low.startswith("loopback"):
        return "loopback"
    if low == "mgmt":
        return "mgmt"
    return "other"


@lru_cache(maxsize=8)
def analyse(config_text: str) -> CxConfig:
    lines = config_text.splitlines()
    blocks = cli_blocks(mask_banners(lines))
    top = [(block.number, block.header) for block in blocks]
    interfaces: list[CxInterface] = []
    vlans: dict[int, CxVlan] = {}
    acl_entries: list[AclEntry] = []
    bindings: dict[str, tuple[str, str]] = {}
    management: set[str] = set()

    for block in blocks:
        header = block.header
        if m := re.match(r"^interface\s+(.+?)\s*$", header, re.IGNORECASE):
            name = re.sub(r"^(lag|vlan|loopback)\s+(\d+)$", r"\1\2", m.group(1), flags=re.IGNORECASE)
            interface = CxInterface(name=name, kind=_kind(name), line=block.number)
            interfaces.append(interface)
            for number, _, text in block.body:
                low = text.lower()
                if low in {"exit", "!"}:
                    continue
                interface.body.append((number, text))
                if low == "shutdown":
                    interface.shutdown = True
                elif low == "no shutdown":
                    interface.shutdown = False
                elif low == "routing":
                    interface.routing = True
                elif low == "no routing":
                    interface.routing = False
                elif m2 := re.match(r"^description\s+(.+)$", text, re.IGNORECASE):
                    interface.description = unquote(m2.group(1))
                elif m2 := re.match(r"^vlan access\s+(\d+)", low):
                    interface.mode, interface.access_vlan = "access", int(m2.group(1))
                elif m2 := re.match(r"^vlan trunk native\s+(\d+)(\s+tag)?", low):
                    interface.mode = "trunk"
                    interface.native_vlan = int(m2.group(1))
                    interface.native_tagged = bool(m2.group(2))
                elif m2 := re.match(r"^vlan trunk allowed\s+(.+)$", low):
                    interface.mode = "trunk"
                    value = m2.group(1).strip()
                    if value == "all" or interface.allowed == "all":
                        interface.allowed = "all"
                    else:
                        interface.allowed = f"{interface.allowed},{value}" if interface.allowed else value
                elif m2 := re.match(r"^lag\s+(\d+)$", low):
                    interface.lag_parent = f"lag{m2.group(1)}"
                elif m2 := re.match(r"^vrf attach\s+(\S+)", text, re.IGNORECASE):
                    interface.vrf = m2.group(1)
                elif m2 := re.match(r"^ip (?:address|static)\s+(\d+\.\d+\.\d+\.\d+/\d+)", low):
                    interface.address = interface.address or m2.group(1)
                elif re.match(r"^spanning-tree port-type admin-edge", low):
                    interface.flags.setdefault("admin-edge", number)
                elif re.match(r"^spanning-tree (bpdu-guard|root-guard|loop-guard|bpdu-filter)\b", low):
                    interface.flags.setdefault(low.split()[1], number)
                elif re.match(r"^rate-limit\s+(broadcast|multicast|unknown-unicast)\b", low):
                    interface.flags.setdefault("storm", number)
                elif re.match(r"^ipv4 source-lockdown|^ip source-lockdown", low):
                    interface.flags.setdefault("source_lockdown", number)
                elif low.startswith("port-access") or low.startswith("aaa authentication port-access"):
                    interface.flags.setdefault("port_access", number)
                elif low == "loop-protect":
                    interface.flags.setdefault("loop_protect", number)
                elif m2 := re.match(r"^apply access-list ip\s+(\S+)\s+(in|out|routed-in|routed-out)\b", text, re.IGNORECASE):
                    bindings.setdefault(m2.group(1).lower(), (name, m2.group(2).lower()))
            continue
        if m := re.match(r"^vlan\s+([\d,\-]+)\s*$", header, re.IGNORECASE):
            ids = sorted(parse_vlan_list(m.group(1)) or [])
            for vlan_id in ids:
                vlan = vlans.setdefault(vlan_id, CxVlan(vlan_id=vlan_id, line=block.number))
                for number, _, text in block.body:
                    if text.lower() in {"exit", "!"}:
                        continue
                    vlan.body.append((number, text))
                    if m2 := re.match(r"^name\s+(.+)$", text, re.IGNORECASE):
                        vlan.name = unquote(m2.group(1))
                    elif m2 := re.match(r"^apply access-list ip\s+(\S+)\s+(in|out)\b", text, re.IGNORECASE):
                        bindings.setdefault(m2.group(1).lower(), (f"vlan {vlan_id}", m2.group(2).lower()))
            continue
        if m := re.match(r"^access-list ip\s+(\S+)\s*$", header, re.IGNORECASE):
            name = m.group(1)
            comment: str | None = None
            for number, _, text in block.body:
                if note := re.match(r"^\d+\s+comment\s+(.+)$", text, re.IGNORECASE):
                    comment = note.group(1).strip()
                    continue
                entry = re.match(r"^(\d+)\s+((?:permit|deny)\b.*)$", text, re.IGNORECASE)
                if not entry:
                    continue
                ace = parse_ace(name, int(entry.group(1)), number, text, entry.group(2), False, wildcard=False)
                if ace:
                    ace.description, comment = comment, None
                    acl_entries.append(ace)
            continue
        if m := re.match(r"^apply access-list ip\s+(\S+)\s+control-plane\b", header, re.IGNORECASE):
            management.add(m.group(1).lower())
    return CxConfig(
        lines=lines, top=top, interfaces=interfaces, vlans=vlans, acl_entries=acl_entries,
        bindings=bindings, management_acls=management, blocks=blocks,
    )


# --------------------------------------------------------------------------- #
# Model


def parse(config_text: str) -> CommonFirewallModel:
    config = analyse(config_text)
    version = VERSION.search(config_text[:4000])
    model = CommonFirewallModel(vendor=FirewallVendor.ARUBA, raw_config_hash=config_hash(config_text))
    model.os_name = OS_NAME
    model.os_version = version.group(2) if version else None
    # The image prefix (FL, GL, TL, ...) names the hardware family's software
    # train; it is kept as written rather than mapped to a model.
    train = version.group(1) if version and version.group(1) else None
    model.device_type = f"Aruba CX Switch ({train})" if train else "Aruba CX Switch"
    if host := config.first(r"^hostname\s+\S+"):
        model.system_settings.hostname = unquote(host[1].split(None, 1)[1])
        model.device_name = model.system_settings.hostname

    _interfaces(model, config)
    model.security_policies = [
        to_policy(entry, config.bindings.get(entry.acl.lower()))
        for entry in config.acl_entries
        if entry.acl.lower() not in config.management_acls
    ]
    _routes(model, config)
    _management(model, config)
    _accounts(model, config)
    _services(model, config)
    return model


def _interfaces(model: CommonFirewallModel, config: CxConfig) -> None:
    model.layer2.spanning_tree_capable = True
    model.layer2.loop_guard_default = any("loop-guard" in i.flags for i in config.interfaces)
    by_name = {interface.name: interface for interface in config.interfaces}
    for interface in config.interfaces:
        parent = by_name.get(interface.lag_parent) if interface.lag_parent else None
        source = parent or interface
        # An enabled port with no statement beyond 'no shutdown' is unused
        # rather than routed; it has no address to judge it by.
        layer2 = source.mode is not None or (interface.kind in {"physical", "lag"} and (
            source.routing is False or (not interface.substantive and not interface.lag_parent)))
        model.interfaces.append(Interface(
            name=interface.name,
            enabled=interface.enabled,
            description=interface.description,
            ip_address=interface.address,
            network_prefixes=prefix_of(interface.address) if interface.address else [],
            vrf=interface.vrf or ("mgmt" if interface.kind == "mgmt" else None),
            parent_interface=interface.lag_parent,
            interface_type="switchport" if layer2 else ("vlan" if interface.kind == "vlan" else
                                                        "loopback" if interface.kind == "loopback" else "physical"),
            switchport_mode=source.mode if layer2 else None,
            vlan_id=source.access_vlan if source.mode == "access" else None,
            # AOS-CX has no trunk negotiation protocol (DTP is Cisco's).
            negotiation_disabled=source.mode == "trunk",
            portfast_enabled="admin-edge" in source.flags,
            bpdu_guard_enabled="bpdu-guard" in source.flags,
            root_guard_enabled="root-guard" in source.flags,
            port_security_enabled="port_access" in source.flags,
            configured=interface.substantive or interface.kind not in {"physical", "lag"},
        ))


def _routes(model: CommonFirewallModel, config: CxConfig) -> None:
    for _, text in config.all(r"^ip route\s+\S+/\d+\s+\S+"):
        tokens = text.split()
        destination, target = tokens[2], tokens[3]
        gateway = target if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", target) else None
        interface = None if gateway else target
        model.routes.append(Route(
            destination=destination, gateway=gateway,
            interface=interface or connected_interface(gateway, model.interfaces),
        ))
    instances = [f"OSPF {text.split()[2]}" for _, text in config.all(r"^router ospf\s+\S+")]
    if instances:
        model.ospf.enabled = True
        model.ospf.instances = instances


def _management(model: CommonFirewallModel, config: CxConfig) -> None:
    services: list[str] = []
    if config.first(r"^ssh server vrf\s"):
        services.append("ssh")
    if config.first(r"^https-server vrf\s"):
        services.append("https")
    if config.first(r"^telnet server\b"):
        services.append("telnet")
    if config.first(r"^snmp-server vrf\s"):
        services.append("snmp")
    model.management_services = services

    sources = sorted({
        source
        for entry in config.acl_entries
        if entry.acl.lower() in config.management_acls and entry.action == "allow"
        for source in entry.sources
    })
    model.management_access.allowed_sources = sources
    model.management_access.subnet_sources = subnet_sources(sources)

    timeout = config.first(r"^session-timeout\s+\d+$")
    if timeout is None:
        for block in config.blocks:
            if block.header.lower() == "cli-session" and (found := block.find(r"^timeout\s+\d+$")):
                timeout = (found[0], f"session-timeout {found[1].split()[1]}")
    if timeout:
        minutes = int(timeout[1].split()[1])
        if minutes == 0:
            model.system_settings.admin_session_logout_enabled = False
        else:
            model.system_settings.admin_timeout_minutes = minutes

    for kind, attribute in (("motd", "pre_login_banner"), ("exec", "post_login_banner")):
        banner = banner_text(config.lines, kind)
        if banner and banner[1]:
            setattr(model.system_settings, attribute, banner[1])
            setattr(model.system_settings, f"{attribute}_enabled", True)

    policy = model.system_settings.password_policy_settings
    for block in config.blocks:
        if block.header.lower() != "password complexity":
            continue
        policy.exported = True
        policy.enabled = not block.has(r"^disable$")
        for _, _, text in block.body:
            low = text.lower()
            for key, attribute in (("minimum-length", "minimum_length"), ("uppercase-count", "minimum_uppercase"),
                                   ("lowercase-count", "minimum_lowercase"), ("numeric-count", "minimum_numbers"),
                                   ("special-char-count", "minimum_special"), ("history-count", "history_count")):
                if m := re.match(rf"^{key}\s+(\d+)$", low):
                    setattr(policy, attribute, int(m.group(1)))
        if policy.minimum_length is not None:
            model.system_settings.password_policy = f"minimum length {policy.minimum_length}"
    if length := config.first(r"^password minimum-length\s+\d+"):
        policy.exported = True
        policy.minimum_length = int(length[1].split()[2])
        model.system_settings.password_policy = f"minimum length {policy.minimum_length}"


def _accounts(model: CommonFirewallModel, config: CxConfig) -> None:
    for _, text in config.all(r"^user\s+\S+\s+group\s+\S+"):
        tokens = text.split()
        secret = re.search(r"\bpassword\s+(ciphertext|plaintext)\b", text, re.IGNORECASE)
        model.local_users.append(LocalUser(
            name=tokens[1],
            privilege=tokens[3],
            password_set=secret is not None,
            password_hash_type=secret.group(1).lower() if secret else None,
        ))
    for _, text in config.all(r"^tacacs-server host\s+\S+"):
        model.aaa.tacacs_servers.append(text.split()[2])
    for _, text in config.all(r"^radius-server host\s+\S+"):
        model.aaa.radius_servers.append(text.split()[2])
    methods: list[str] = []
    for _, text in config.all(r"^aaa authentication login\s+\S+\s+"):
        tokens = text.split()[4:]
        for index, token in enumerate(tokens):
            value = token.lower()
            if value == "group" and index + 1 < len(tokens):
                value = tokens[index + 1]
            elif index and tokens[index - 1].lower() == "group":
                continue
            if value not in methods:
                methods.append(value)
    model.aaa.authentication_methods = methods


def _services(model: CommonFirewallModel, config: CxConfig) -> None:
    agent = config.first(r"^snmp-server vrf\s") is not None
    communities = [text.split()[2] for _, text in config.all(r"^snmp-server community\s+\S+")]
    users = config.all(r"^snmpv3 user\s+\S+")
    model.snmp.enabled = agent
    model.snmp.communities = communities if agent else []
    model.snmp.versions = ((["v1", "v2c"] if communities else []) + (["v3"] if users else [])) if agent else []
    model.snmp.views = [text.split()[2] for _, text in config.all(r"^snmp-server view\s+\S+")]
    unprivate = []
    for _, text in users:
        if not re.search(r"\bpriv\b", text, re.IGNORECASE):
            level = "auth" if re.search(r"\bauth\b", text, re.IGNORECASE) else "noauth"
            unprivate.append(f"user {text.split()[2]} ({level})")
    for _, text in config.all(r"^snmp-server host\s+\S+\s+(trap|inform)\s+version\s+v3\b"):
        level = re.search(r"\b(noauth|auth|priv)\b", text.split("v3", 1)[1], re.IGNORECASE)
        if level and level.group(1).lower() != "priv":
            unprivate.append(f"{text.split()[2]} ({level.group(1).lower()})")
    model.snmp.v3_targets_without_privacy = unprivate if agent else []

    servers: list[str] = []
    authenticated: list[str] = []
    for _, text in config.all(r"^ntp server\s+\S+"):
        servers.append(text.split()[2])
        if re.search(r"\bkey\s+\d+", text, re.IGNORECASE):
            authenticated.append(text.split()[2])
    model.ntp.servers = list(dict.fromkeys(servers))
    model.ntp.enabled = bool(servers) and not config.first(r"^no ntp enable$")
    model.ntp.authentication_enabled = config.first(r"^ntp authentication$") is not None
    model.ntp.authenticated_servers = sorted(set(authenticated))
    model.ntp.server_authentication_exported = True

    destinations: list[str] = []
    severities: dict[str, int] = {}
    for _, text in config.all(r"^logging\s+\S+"):
        tokens = text.split()
        target = tokens[1]
        if not re.fullmatch(r"[\w.:-]+", target) or target.lower() in {"facility", "persistent-storage", "filter", "threshold"}:
            continue
        destinations.append(target)
        if (m := re.search(r"\bseverity\s+(\S+)", text, re.IGNORECASE)) and m.group(1).lower() in _SEVERITY:
            severities[f"syslog {target}"] = _SEVERITY[m.group(1).lower()]
    model.logging.destinations = destinations
    model.logging.enabled = bool(destinations)
    model.syslog.severities = severities


def count_entries(config_text: str) -> int:
    config = analyse(config_text)
    return sum(1 for entry in config.acl_entries if entry.acl.lower() not in config.management_acls)


# --------------------------------------------------------------------------- #
# Hardening


def read(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    config = analyse(config_text)
    lines = config.lines
    settings = HardeningSettings(aaa_assessed=True)
    items = settings.vendor_items

    ports = [i for i in config.interfaces if i.kind in {"physical", "lag"} and not i.lag_parent]
    live = [i for i in ports if i.enabled]
    access = [i for i in live if i.mode == "access"]
    trunks = [i for i in live if i.mode == "trunk"]
    switching = any(i.mode for i in ports)
    anchor = access[0].line if access else None

    if switching:
        rows = [(i.name, i.access_vlan or 1, i.line) for i in access]

        def per_vlan(pattern: str, global_pattern: str | None) -> VlanFeature:
            state = VlanFeature(
                global_line=config.first(global_pattern) if global_pattern else None,
                needs_global=global_pattern is not None,
            )
            for vlan in sorted(config.vlans.values(), key=lambda v: v.vlan_id):
                for number, text in vlan.body:
                    if re.match(pattern, text, re.IGNORECASE):
                        state.vlans.add(vlan.vlan_id)
                        state.vlan_lines.append(number)
            return state

        items["FRR-L2-008"] = vlan_coverage(
            "DHCPv4 snooping", per_vlan(r"^dhcpv4-snooping$", r"^dhcpv4-snooping$"), rows, anchor, lines,
            "dhcpv4-snooping", "dhcpv4-snooping (in the VLAN)", "; any of them can answer DHCP for its VLAN.",
        )
        items["FRR-L2-009"] = vlan_coverage(
            "ARP inspection", per_vlan(r"^arp inspection$", None), rows, anchor, lines,
            "arp inspection", "arp inspection (in the VLAN)", "; ARP replies are forwarded unchecked.",
        )
        items["FRR-L2-010"] = []
        if access and not any("storm" in i.flags for i in access):
            items["FRR-L2-010"].append(item(
                f"{len(access)} access ports",
                f"None of the {len(access)} enabled access ports sets 'rate-limit broadcast' or 'rate-limit multicast' "
                f"(for example {sample([i.name for i in access], 3)}).",
                anchor, lines))
        items["FRR-L2-015"] = []
        if access and not any("source_lockdown" in i.flags for i in access):
            items["FRR-L2-015"].append(item(
                f"{len(access)} access ports",
                f"None of the {len(access)} enabled access ports configures 'ipv4 source-lockdown' (for example "
                f"{sample([i.name for i in access], 3)}).",
                anchor, lines))
        if mvrp := config.first(r"^mvrp$"):
            items["FRR-L2-011"] = [item(
                "MVRP", "'mvrp' is enabled; MVRP has no authentication, so any device on a trunk can register VLANs.",
                mvrp[0], lines)]
        items["FRR-L2-012"] = [
            item(i.name,
                 f"Trunk {i.name} carries untagged traffic in VLAN 1 ("
                 + ("'vlan trunk native 1'" if i.native_vlan == 1 else "no 'vlan trunk native', so the default VLAN 1")
                 + ").",
                 (i.find(r"^vlan trunk native") or (i.line, ""))[0], lines)
            for i in trunks if (i.native_vlan or 1) == 1 and not i.native_tagged
        ]
        items["FRR-L2-013"] = [
            item(i.name, f"Access port {i.name} is enabled in VLAN 1 ('vlan access 1').",
                 (i.find(r"^vlan access") or (i.line, ""))[0], lines)
            for i in access if (i.access_vlan or 1) == 1
        ]
        items["FRR-L2-014"] = [
            item(i.name,
                 f"Trunk {i.name} " + ("has 'vlan trunk allowed all'" if i.allowed == "all" else
                                       "has no 'vlan trunk allowed' list")
                 + ", so it carries every VLAN on the switch.",
                 (i.find(r"^vlan trunk allowed") or (i.line, ""))[0], lines)
            for i in trunks if i.allowed in {None, "all"}
        ]

    # ------------------------------------------------------------------ routing
    _routing_authentication(config, settings)
    local_as, _, peers = read_bgp(config.blocks)
    if local_as is not None:
        external = [p for p in peers if not p.shutdown and p.remote_as not in {None, "internal", local_as}]
        items["FRR-ROUTE-005"] = [
            item(f"BGP neighbor {p.name}", f"eBGP neighbor {p.name} (AS {p.remote_as}) has no maximum-prefix limit.",
                 p.number, lines)
            for p in external if not p.max_prefix
        ]
        items["FRR-ROUTE-006"] = [
            item(f"BGP neighbor {p.name}",
                 f"eBGP neighbor {p.name} (AS {p.remote_as}) has no inbound route-map or prefix-list.", p.number, lines)
            for p in external if not p.inbound_filter
        ]

    routed = [i for i in config.interfaces if i.address and i.enabled and i.kind not in {"loopback", "mgmt"}]
    if config.first(r"^no ip icmp redirect$"):
        items["FRR-INTF-005"] = []
    directed = [(i, i.find(r"^ip directed-broadcast$")) for i in routed]
    if any(found for _, found in directed):
        items["FRR-INTF-006"] = [
            item(i.name, f"Interface {i.name} forwards directed broadcasts ('ip directed-broadcast').", found[0], lines)
            for i, found in directed if found
        ]
    items["FRR-INTF-007"] = [
        item(i.name, f"Interface {i.name} has '{found[1]}' enabled (off by default).", found[0], lines)
        for i in routed if (found := i.find(r"^ip (local-)?proxy-arp$"))
    ]
    # The default CoPP policy is applied and hidden from the running config.
    items["FRR-MGMT-013"] = []

    tacacs = config.first(r"^tacacs-server host\s+")
    if tacacs:
        if not config.first(r"^aaa accounting all-mgmt\s"):
            settings.aaa_accounting.append(item(
                "command accounting",
                "TACACS+ is configured but no 'aaa accounting all-mgmt' records the commands administrators run.",
                tacacs[0], lines))
        if not config.first(r"^aaa authorization commands\s"):
            settings.aaa_accounting.append(item(
                "command authorization",
                "TACACS+ is configured but no 'aaa authorization commands' checks each command against the server.",
                tacacs[0], lines))
    return settings


def _routing_authentication(config: CxConfig, settings: HardeningSettings) -> None:
    lines = config.lines
    area_auth = any(
        block.has(r"^area\s+\S+\s+authentication") or block.has(r"^authentication")
        for block in config.blocks if block.header.lower().startswith("router ospf")
    )
    passive_default = any(
        block.has(r"^passive-interface default$")
        for block in config.blocks if block.header.lower().startswith("router ospf")
    )
    for interface in config.interfaces:
        # A loopback forms no adjacency.
        if not interface.enabled or interface.kind == "loopback":
            continue
        ospf = interface.find(r"^ip ospf\s+\d+\s+area\s")
        passive = interface.find(r"^ip ospf passive$") or (passive_default and not interface.find(r"^no ip ospf passive$"))
        if ospf and not area_auth and not passive:
            if not interface.find(r"^ip ospf (authentication|message-digest-key|authentication-key|keychain)"):
                settings.routing_auth.append(item(
                    f"OSPF on {interface.name}",
                    f"OSPF runs on {interface.name} with no 'ip ospf authentication' and the area sets none, so any "
                    "host on the segment can form an adjacency and inject routes.",
                    ospf[0], lines))
    _, _, peers = read_bgp(config.blocks)
    for peer in peers:
        if not peer.password and not peer.shutdown:
            settings.routing_auth.append(item(
                f"BGP neighbor {peer.name}",
                f"BGP neighbor {peer.name} has no TCP MD5 password, so the session can be spoofed or reset by a third "
                "party.",
                peer.number, lines))
