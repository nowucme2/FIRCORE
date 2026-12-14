"""Switch and router hardening, read from Cisco-style CLI exports (2026-12-10).

Covers Cisco IOS / IOS-XE, NX-OS and -- through ``platform="eos"`` -- Arista
EOS, which writes the same interface, switchport and routing syntax.  The
readers fill ``HardeningSettings`` the same way ``parsers.hardening`` does for
the firewalls, so the switch/router controls in
``application/checks/network_device.py`` stay vendor-neutral:

* a control id present in ``vendor_items`` was assessed for this platform; an
  empty list means it passed;
* a control id absent was not assessed and the check says nothing.

Defaults matter more here than on a firewall, because Cisco hides a setting
that is at its default.  Each rule states which platform default it relies on:
IOS sends ICMP redirects, answers proxy ARP and honours source routing unless
told not to; NX-OS has proxy ARP off, has no source-routing knob at all and
ships with a CoPP profile.  A rule that depends on an IOS default is not run
on NX-OS or EOS.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from frr.domain.common_model import CommonFirewallModel, HardeningItem, HardeningSettings

# --------------------------------------------------------------------------- #
# Block reader


@dataclass
class CliBlock:
    """A top-level statement and the indented lines under it."""

    header: str
    number: int
    #: (line number, indentation, stripped text) for every line under it.
    body: list[tuple[int, int, str]] = field(default_factory=list)

    @property
    def lowered(self) -> list[str]:
        return [text.lower() for _, _, text in self.body]

    def has(self, pattern: str) -> bool:
        regex = re.compile(pattern, re.IGNORECASE)
        return any(regex.search(text) for _, _, text in self.body)

    def find(self, pattern: str) -> tuple[int, str] | None:
        regex = re.compile(pattern, re.IGNORECASE)
        for number, _, text in self.body:
            if regex.search(text):
                return number, text
        return None


#: Statements that only ever open a top-level block.  A terminal pager's
#: ``--More--`` prompt is removed by ``normalize_capture`` together with the
#: spaces after it, which leaves the next line indented by one space: on a
#: real IOS 15.2 export ``interface GigabitEthernet1/0/5`` then read as part of
#: ``interface GigabitEthernet1/0/4``, and the shutdown access port above it
#: inherited its settings.  These keywords never appear nested in IOS, NX-OS
#: or EOS, so an indented one is still a new block.
_ALWAYS_TOP_LEVEL = re.compile(
    r"^(?:interface\s+\S|line\s+(?:con|vty|aux)\b|router\s+(?:ospf|ospfv3|eigrp|bgp|rip|isis)\b|"
    r"banner\s|hostname\s|control-plane$|no\s+service\s|service\s)",
    re.IGNORECASE,
)


def cli_blocks(lines: list[str]) -> list[CliBlock]:
    blocks: list[CliBlock] = []
    current: CliBlock | None = None
    for number, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text or text == "!":
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent == 0 or _ALWAYS_TOP_LEVEL.match(text):
            current = CliBlock(header=text, number=number)
            blocks.append(current)
            continue
        if current is not None:
            current.body.append((number, indent, text))
    return blocks


def _item(subject: str, detail: str, number: int | None, lines: list[str]) -> HardeningItem:
    return HardeningItem(
        subject=subject,
        detail=detail,
        line_number=number,
        line=lines[number - 1].strip() if number and number <= len(lines) else None,
    )


def _sample(names: list[str], limit: int = 5) -> str:
    shown = ", ".join(names[:limit])
    return f"{shown} and {len(names) - limit} more" if len(names) > limit else shown


def parse_vlan_list(text: str) -> set[int] | None:
    """``10,20-22,30`` -> {10, 20, 21, 22, 30}; ``all`` -> ``None`` (every VLAN)."""
    text = text.strip().lower()
    if not text or text == "all":
        return None
    vlans: set[int] = set()
    for part in re.split(r"[,\s]+", text):
        if not part or part in {"add", "remove", "except"}:
            continue
        if "-" in part:
            low, _, high = part.partition("-")
            if low.isdigit() and high.isdigit() and int(high) - int(low) < 4096:
                vlans.update(range(int(low), int(high) + 1))
        elif part.isdigit():
            vlans.add(int(part))
    return vlans


# --------------------------------------------------------------------------- #
# Interfaces


@dataclass
class Port:
    name: str
    number: int
    block: CliBlock
    shutdown: bool = False
    mode: str | None = None  # access | trunk | routed | None (not stated)
    access_vlan: int | None = None
    native_vlan: int | None = None
    allowed_vlans: str | None = None
    address: bool = False

    @property
    def layer2(self) -> bool:
        return self.mode in {"access", "trunk"}


_NO_REDIRECT_TYPES = ("loopback", "null", "tunnel", "mgmt", "nve", "port-channel")


def read_ports(blocks: list[CliBlock]) -> list[Port]:
    ports: list[Port] = []
    for block in blocks:
        match = re.match(r"^interface\s+(\S+(?:\s+\d\S*)?)", block.header, re.IGNORECASE)
        if not match:
            continue
        port = Port(name=match.group(1), number=block.number, block=block)
        for _, _, text in block.body:
            low = text.lower()
            if low == "shutdown":
                port.shutdown = True
            elif low == "no switchport":
                port.mode = "routed"
            elif low.startswith("switchport mode "):
                value = low.split()[2]
                port.mode = "trunk" if value == "trunk" else "access" if value == "access" else port.mode
            elif m := re.match(r"switchport access vlan (\d+)", low):
                port.access_vlan = int(m.group(1))
                port.mode = port.mode or "access"
            elif m := re.match(r"switchport trunk native vlan (\d+)", low):
                port.native_vlan = int(m.group(1))
            elif m := re.match(r"switchport trunk allowed vlan (.+)", low):
                if port.allowed_vlans is None or m.group(1).startswith("add "):
                    port.allowed_vlans = m.group(1) if port.allowed_vlans is None else f"{port.allowed_vlans},{m.group(1)[4:]}"
                else:
                    port.allowed_vlans = m.group(1)
            elif re.match(r"ipv?6?\s*address\s+\d", low) or re.match(r"ip address \d", low):
                port.address = True
        ports.append(port)
    return ports


def _routed(port: Port) -> bool:
    return port.address and not port.shutdown and not port.name.lower().startswith(_NO_REDIRECT_TYPES)


# --------------------------------------------------------------------------- #
# BGP


@dataclass
class BgpPeer:
    name: str
    number: int
    remote_as: str | None = None
    password: bool = False
    max_prefix: bool = False
    inbound_filter: bool = False
    shutdown: bool = False
    is_group: bool = False
    parents: list[str] = field(default_factory=list)


_INBOUND = re.compile(r"^(?:prefix-list|route-map|distribute-list|filter-list)\s+\S+\s+in\b")


def _apply_peer_attribute(peer: BgpPeer, attribute: str) -> None:
    low = attribute.lower()
    if m := re.match(r"remote-as\s+(\S+)", low):
        peer.remote_as = m.group(1)
    elif low.startswith("password"):
        peer.password = True
    elif low.startswith("maximum-prefix"):
        peer.max_prefix = True
    elif _INBOUND.match(low):
        peer.inbound_filter = True
    elif low == "shutdown":
        peer.shutdown = True
    elif low == "peer-group":
        peer.is_group = True
    elif m := re.match(r"(?:peer-group|inherit\s+peer(?:-session|-policy)?|inherit\s+peer)\s+(\S+)", low):
        peer.parents.append(m.group(1))
    elif m := re.match(r"use\s+(?:session|policy|neighbor)-group\s+(\S+)", low):
        peer.parents.append(m.group(1))


def read_bgp(blocks: list[CliBlock]) -> tuple[str | None, int | None, list[BgpPeer]]:
    """Local AS, its line, and every neighbor with what it inherits resolved."""
    for block in blocks:
        match = re.match(r"^router bgp\s+(\S+)", block.header, re.IGNORECASE)
        if not match:
            continue
        local_as = match.group(1)
        peers: dict[str, BgpPeer] = {}
        nested: tuple[BgpPeer, int] | None = None
        for number, indent, text in block.body:
            low = text.lower()
            if nested and indent > nested[1]:
                _apply_peer_attribute(nested[0], re.sub(r"^neighbor\s+\S+\s+", "", text))
                continue
            nested = None
            if m := re.match(r"^(?:template\s+peer(?:-session|-policy)?|neighbor|peer-group)\s+(\S+)\s*(.*)$", text, re.IGNORECASE):
                name, rest = m.group(1), m.group(2).strip()
                peer = peers.setdefault(name, BgpPeer(name=name, number=number))
                if low.startswith(("template", "peer-group")):
                    peer.is_group = True
                if rest:
                    _apply_peer_attribute(peer, rest)
                else:
                    nested = (peer, indent)
        # Resolve inheritance: a value set on the group counts for the member.
        def resolved(peer: BgpPeer, depth: int = 0) -> BgpPeer:
            if depth > 5 or not peer.parents:
                return peer
            merged = BgpPeer(**{**peer.__dict__, "parents": []})
            for parent_name in peer.parents:
                parent = peers.get(parent_name)
                if parent is None:
                    continue
                parent = resolved(parent, depth + 1)
                merged.remote_as = merged.remote_as or parent.remote_as
                merged.password |= parent.password
                merged.max_prefix |= parent.max_prefix
                merged.inbound_filter |= parent.inbound_filter
            return merged

        members = [resolved(peer) for peer in peers.values() if not peer.is_group]
        return local_as, block.number, members
    return None, None, []


def _ebgp(peer: BgpPeer, local_as: str | None) -> bool:
    if peer.remote_as in {"external"}:
        return True
    if peer.remote_as in {None, "internal"}:
        return False
    return peer.remote_as != local_as


# --------------------------------------------------------------------------- #
# The reader


def read_cisco_like(config_text: str, contexts: list[CommonFirewallModel], platform: str) -> HardeningSettings:
    """``platform`` is ``ios`` (IOS / IOS-XE), ``nxos`` or ``eos``."""
    lines = config_text.splitlines()
    blocks = cli_blocks(lines)
    top = {block.header.lower(): block for block in blocks}
    top_lines = [(block.number, block.header.lower()) for block in blocks]
    ports = read_ports(blocks)
    settings = HardeningSettings(aaa_assessed=True)
    items = settings.vendor_items
    ios, nxos, eos = platform == "ios", platform == "nxos", platform == "eos"

    def first(pattern: str) -> tuple[int, str] | None:
        regex = re.compile(pattern, re.IGNORECASE)
        return next(((n, t) for n, t in top_lines if regex.search(t)), None)

    def present(pattern: str) -> bool:
        return first(pattern) is not None

    switching = any(port.layer2 for port in ports) or any(
        port.block.has(r"^switchport\b") for port in ports
    )
    routing = present(r"^ip routing\b") or present(r"^router\s") or (nxos and present(r"^feature\s+(ospf|bgp|eigrp)"))
    first_interface = next((port.number for port in ports), None)

    # ------------------------------------------------------------------ L2
    if switching:
        live = [port for port in ports if not port.shutdown]
        # A port-channel is configured through its members; counting it as an
        # access port put a bundle in the evidence the reader cannot act on.
        access = [port for port in live if port.mode == "access" and not port.name.lower().startswith(("port-channel", "po"))]
        trunks = [port for port in live if port.mode == "trunk"]
        access_vlans = sorted({port.access_vlan or 1 for port in access})
        anchor = access[0].number if access else first_interface

        def coverage(control: str, feature: str, global_pattern: str, vlan_pattern: str, extra: str) -> None:
            items[control] = []
            if not access:
                return
            glob = first(global_pattern)
            vlan_lines = [(n, t) for n, t in top_lines if re.match(vlan_pattern, t)]
            covered: set[int] = set()
            unlimited = False
            for _, text in vlan_lines:
                listed = parse_vlan_list(re.sub(vlan_pattern, "", text))
                if listed is None:
                    unlimited = True
                else:
                    covered |= listed
            if not glob and not vlan_lines:
                items[control].append(_item(
                    "not configured",
                    f"{feature} is not configured. The switch has {len(access)} access ports in VLAN(s) "
                    f"{_sample([str(v) for v in access_vlans])} (for example {_sample([p.name for p in access], 3)}){extra}",
                    anchor, lines))
                return
            if not vlan_lines:
                items[control].append(_item(
                    "no VLAN named",
                    f"'{glob[1]}' is enabled globally but no VLAN is named for it, so no access VLAN is protected "
                    f"(access VLANs: {_sample([str(v) for v in access_vlans])}).",
                    glob[0], lines))
                return
            if not glob and control == "FRR-L2-008":
                items[control].append(_item(
                    "global switch",
                    f"VLANs are listed for {feature} but the global 'ip dhcp snooping' command is missing, so "
                    "snooping is not running.",
                    vlan_lines[0][0], lines))
                return
            missing = [v for v in access_vlans if not unlimited and v not in covered]
            if missing:
                items[control].append(_item(
                    "VLAN " + _sample([str(v) for v in missing]),
                    f"{feature} protects VLAN(s) {_sample(sorted(str(v) for v in covered))} but not access VLAN(s) "
                    f"{_sample([str(v) for v in missing])}, which carry access ports.",
                    vlan_lines[0][0], lines))

        coverage(
            "FRR-L2-008", "DHCP snooping", r"^ip dhcp snooping$", r"^ip dhcp snooping vlan\s+",
            "; any of them can answer DHCP for its VLAN.",
        )
        if not eos:
            coverage(
                "FRR-L2-009", "Dynamic ARP Inspection", r"^ip arp inspection vlan\s", r"^ip arp inspection vlan\s+",
                "; ARP replies are forwarded unchecked.",
            )
        items["FRR-L2-010"] = []
        if access and not any(port.block.has(r"^storm-control\s+(broadcast|multicast|unicast)") for port in access):
            items["FRR-L2-010"].append(_item(
                f"{len(access)} access ports",
                f"None of the {len(access)} enabled access ports configures 'storm-control' (for example "
                f"{_sample([p.name for p in access], 3)}).",
                anchor, lines))
        if not eos:
            items["FRR-L2-015"] = []
            if access and not any(port.block.has(r"^ip verify source\b") for port in access):
                items["FRR-L2-015"].append(_item(
                    f"{len(access)} access ports",
                    f"None of the {len(access)} enabled access ports configures 'ip verify source' (for example "
                    f"{_sample([p.name for p in access], 3)}).",
                    anchor, lines))

        # VTP.  The password is kept in vlan.dat, not in the running-config,
        # so an export cannot prove one is set; server mode is the default.
        if ios or (nxos and present(r"^feature vtp\b")):
            items["FRR-L2-011"] = []
            mode = first(r"^vtp mode\s+(\S+)")
            mode_value = mode[1].split()[2] if mode else ("server" if ios else "server")
            if mode_value not in {"transparent", "off"}:
                version3 = present(r"^vtp version 3")
                password = present(r"^vtp password\b")
                if not (version3 and password):
                    items["FRR-L2-011"].append(_item(
                        f"VTP {mode_value} mode",
                        (f"'{mode[1]}' is configured" if mode else "No 'vtp mode transparent' or 'vtp mode off' is "
                         "configured, so the switch runs VTP in its default server mode")
                        + ". A VTP password is not shown in the running-config; confirm with 'show vtp status' and "
                        "'show vtp password'. Without one, any switch on a trunk can replace the VLAN database.",
                        mode[0] if mode else first_interface, lines))

        tag_native = present(r"^vlan dot1q tag native")
        items["FRR-L2-012"] = []
        if not tag_native:
            for port in trunks:
                if (port.native_vlan or 1) == 1:
                    items["FRR-L2-012"].append(_item(
                        port.name,
                        f"Trunk {port.name} carries untagged traffic in VLAN 1 "
                        f"({'stated' if port.native_vlan == 1 else 'no switchport trunk native vlan, so the default'}).",
                        port.number, lines))
        items["FRR-L2-013"] = [
            _item(port.name,
                  f"Access port {port.name} is in VLAN 1 "
                  f"({'switchport access vlan 1' if port.access_vlan == 1 else 'no switchport access vlan, so the default'}).",
                  port.number, lines)
            for port in access if (port.access_vlan or 1) == 1
        ]
        items["FRR-L2-014"] = [
            _item(port.name,
                  f"Trunk {port.name} has no 'switchport trunk allowed vlan' list"
                  + (" ('all')" if port.allowed_vlans == "all" else "") + ", so it carries every VLAN on the switch.",
                  port.number, lines)
            for port in trunks if port.allowed_vlans in {None, "all"}
        ]

    # ------------------------------------------------------------------ routing
    _routing_authentication(blocks, ports, lines, settings, nxos)

    local_as, bgp_line, peers = read_bgp(blocks)
    if local_as is not None:
        live_peers = [peer for peer in peers if not peer.shutdown]
        external = [peer for peer in live_peers if _ebgp(peer, local_as)]
        items["FRR-ROUTE-005"] = [
            _item(f"BGP neighbor {peer.name}",
                  f"eBGP neighbor {peer.name} (AS {peer.remote_as}) has no maximum-prefix limit.",
                  peer.number, lines)
            for peer in external if not peer.max_prefix
        ]
        items["FRR-ROUTE-006"] = [
            _item(f"BGP neighbor {peer.name}",
                  f"eBGP neighbor {peer.name} (AS {peer.remote_as}) has no inbound prefix-list, route-map, "
                  "distribute-list or filter-list.",
                  peer.number, lines)
            for peer in external if not peer.inbound_filter
        ]

    if not nxos:
        items["FRR-ROUTE-007"] = []
        for block in blocks:
            match = re.match(r"^router\s+(ospf|eigrp)\s+(\S+)", block.header, re.IGNORECASE)
            if not match or not block.has(r"^network\s"):
                continue
            if block.has(r"^passive-interface default") or block.has(r"^af-interface default") and block.has(r"^passive-interface$"):
                continue
            items["FRR-ROUTE-007"].append(_item(
                f"{match.group(1).upper()} {match.group(2)}",
                f"'{block.header}' has network statements but no 'passive-interface default', so it sends hellos "
                "on every interface those statements match.",
                block.number, lines))

    # ------------------------------------------------------------------ interfaces
    routed = [port for port in ports if _routed(port)]
    if ios or nxos:
        items["FRR-INTF-005"] = [
            _item(port.name, f"Layer-3 interface {port.name} sends ICMP redirects (no 'no ip redirects').", port.number, lines)
            for port in routed
            if not port.block.has(r"^no ip redirects") and not port.block.has(r"^(standby|hsrp)\b")
        ]
    items["FRR-INTF-006"] = [
        _item(port.name, f"Interface {port.name} forwards directed broadcasts ('ip directed-broadcast').",
              port.block.find(r"^ip directed-broadcast")[0], lines)
        for port in ports
        if not port.shutdown and port.block.find(r"^ip directed-broadcast")
    ]
    if ios and not present(r"^ip arp proxy disable"):
        items["FRR-INTF-007"] = [
            _item(port.name, f"Layer-3 interface {port.name} answers proxy ARP (no 'no ip proxy-arp').", port.number, lines)
            for port in routed if not port.block.has(r"^no ip proxy-arp")
        ]
    elif nxos or eos:
        items["FRR-INTF-007"] = [
            _item(port.name, f"Interface {port.name} has 'ip proxy-arp' enabled.", port.block.find(r"^ip proxy-arp")[0], lines)
            for port in routed if port.block.find(r"^ip proxy-arp")
        ]
    else:
        items["FRR-INTF-007"] = []

    # ------------------------------------------------------------------ services (IOS defaults)
    if ios:
        items["FRR-SERVICE-007"] = []
        if not present(r"^no ip source-route$"):
            items["FRR-SERVICE-007"].append(_item(
                "IP source routing",
                "'no ip source-route' is not configured; IOS honours source-routed packets by default.",
                None, lines))
        services: list[HardeningItem] = []
        for pattern, label in (
            (r"^service tcp-small-servers", "TCP small servers"),
            (r"^service udp-small-servers", "UDP small servers"),
            (r"^(ip finger|service finger)", "finger"),
            (r"^service config", "network configuration loading (service config)"),
            (r"^ip identd", "identd"),
            (r"^boot network", "network boot configuration"),
            (r"^service pad$", "PAD"),
        ):
            hit = first(pattern)
            if hit:
                services.append(_item(label, f"'{hit[1]}' is configured.", hit[0], lines))
        if not present(r"^no service pad$") and not present(r"^service pad$"):
            services.append(_item("PAD", "'no service pad' is not configured; the X.25 PAD service is on by default.", None, lines))
        if not present(r"^no ip bootp server$"):
            services.append(_item("BOOTP server", "'no ip bootp server' is not configured; the BOOTP server is on by default.", None, lines))
        items["FRR-SERVICE-008"] = services

        items["FRR-MGMT-014"] = []
        if not present(r"^service tcp-keepalives-in"):
            items["FRR-MGMT-014"].append(_item(
                "tcp-keepalives-in", "'service tcp-keepalives-in' is not configured.", None, lines))

        items["FRR-AUTH-013"] = []
        enable_password = first(r"^enable password\b")
        if enable_password:
            items["FRR-AUTH-013"].append(_item(
                "enable password",
                "The privileged-mode password is set with 'enable password'"
                + (" in clear text" if not re.match(r"enable password (7|level \d+ 7) ", enable_password[1]) else " with reversible type 7 encoding")
                + (", alongside an 'enable secret'" if present(r"^enable secret\b") else ", and no 'enable secret' is set")
                + ".",
                enable_password[0], lines))
        items["FRR-AUTH-014"] = []
        if not present(r"^service password-encryption$"):
            items["FRR-AUTH-014"].append(_item(
                "service password-encryption",
                "'service password-encryption' is not configured, so passwords without a stronger form are stored in "
                "clear text.",
                None, lines))

        logging_on = first(r"^logging (host|trap|\d+\.)")
        items["FRR-LOG-006"] = []
        if logging_on and not present(r"^service timestamps log datetime"):
            items["FRR-LOG-006"].append(_item(
                "timestamps",
                "'service timestamps log datetime' is not configured, so log messages carry uptime rather than the "
                "date and time of the event.",
                logging_on[0], lines))

        ssh_used = present(r"^ip ssh\b") or any(
            block.has(r"^transport input .*\b(ssh|all)\b") for block in blocks if block.header.lower().startswith("line vty")
        )
        version1 = first(r"^ip ssh version 1$")
        if version1:
            settings.weak_admin_crypto.append(_item("admin SSH", "'ip ssh version 1' allows SSH protocol version 1.", version1[0], lines))
        elif ssh_used and not present(r"^ip ssh version 2$"):
            settings.weak_admin_crypto.append(_item(
                "admin SSH",
                "'ip ssh version 2' is not configured, so the SSH server runs in compatibility mode (1.99) and "
                "accepts protocol version 1.",
                None, lines))

    # Control-plane policing: on a router, and on NX-OS (which ships a CoPP
    # profile).  Catalyst switches before the 9000 series (2960, 3750 on IOS
    # 15) have no CoPP to configure, and a Catalyst 9000 runs its built-in
    # 'system-cpp-policy', so a switch is not assessed.
    if (routing and ios and not switching) or nxos:
        items["FRR-MGMT-013"] = []
        cp = top.get("control-plane")
        policed = (cp is not None and cp.has(r"^service-policy input")) or present(r"^copp profile") or (
            "system-cpp-policy" in config_text.lower()
        )
        if not policed:
            items["FRR-MGMT-013"].append(_item(
                "control-plane",
                "No control-plane policy ('control-plane' / 'service-policy input') limits traffic to the CPU."
                + (" NX-OS normally carries a 'copp profile'; none is in this export." if nxos else "")
                + " If the platform cannot police its control plane, record that as the reason.",
                cp.number if cp else None, lines))

    # Command accounting / authorization once TACACS+ is in use.
    tacacs = first(r"^(tacacs server|tacacs-server host|aaa group server tacacs\+|tacacs-server host)")
    if tacacs:
        if not present(r"^aaa accounting (commands|cmds)\b") and not (nxos and present(r"^aaa accounting default group")):
            settings.aaa_accounting.append(_item(
                "command accounting",
                "TACACS+ is configured but no 'aaa accounting commands' records the commands administrators run.",
                tacacs[0], lines))
        if not present(r"^aaa authorization (commands|cmds)\b"):
            settings.aaa_accounting.append(_item(
                "command authorization",
                "TACACS+ is configured but no 'aaa authorization commands' checks each command against the server.",
                tacacs[0], lines))
    return settings


def _routing_authentication(
    blocks: list[CliBlock], ports: list[Port], lines: list[str], settings: HardeningSettings, nxos: bool
) -> None:
    """OSPF, EIGRP, RIP, BGP, HSRP and VRRP adjacencies that authenticate nothing."""
    interface_text = [text.lower() for port in ports for _, _, text in port.block.body]
    for block in blocks:
        header = block.header.lower()
        if m := re.match(r"^router ospf\s+(\S+)", header):
            if not (block.has(r"^network\s") or any(re.match(rf"ip (router )?ospf {re.escape(m.group(1))} area", t) for t in interface_text)):
                continue
            authenticated = block.has(r"^area\s+\S+\s+authentication") or block.has(r"^authentication") or any(
                t.startswith(("ip ospf authentication", "ip ospf message-digest-key", "ip ospf authentication-key"))
                for t in interface_text
            )
            if not authenticated:
                settings.routing_auth.append(_item(
                    f"OSPF {m.group(1)}",
                    f"'{block.header}' runs with no area or interface authentication, so any host on its segments "
                    "can form an adjacency and inject routes.",
                    block.number, lines))
        elif m := re.match(r"^router eigrp\s+(\S+)", header):
            authenticated = block.has(r"^authentication mode") or any(
                t.startswith(("ip authentication mode eigrp", "ip authentication key-chain eigrp", "authentication mode"))
                for t in interface_text
            )
            if not authenticated:
                settings.routing_auth.append(_item(
                    f"EIGRP {m.group(1)}",
                    f"'{block.header}' runs with no EIGRP authentication, so any host on its segments can form an "
                    "adjacency and inject routes.",
                    block.number, lines))
        elif header.startswith("router rip"):
            authenticated = any(t.startswith("ip rip authentication") for t in interface_text) or block.has(r"^authentication")
            if not authenticated:
                version2 = block.has(r"^version 2")
                settings.routing_auth.append(_item(
                    "RIP",
                    "RIP runs with no authentication" + ("" if version2 else " (and without 'version 2', RIPv1 cannot authenticate at all)")
                    + ".",
                    block.number, lines))
    local_as, _, peers = read_bgp(blocks)
    for peer in peers:
        if not peer.password and not peer.shutdown:
            settings.routing_auth.append(_item(
                f"BGP neighbor {peer.name}",
                f"BGP neighbor {peer.name} has no TCP MD5/TCP-AO password, so the session can be spoofed or reset by "
                "a third party. If it runs inside an IPsec tunnel, record that as the compensating control.",
                peer.number, lines))
    for port in ports:
        if port.shutdown:
            continue
        groups: dict[str, tuple[int, bool]] = {}
        nested: tuple[str, int] | None = None  # NX-OS / EOS: 'hsrp 10' / 'vrrp 10' with a body

        def note(group: str, number: int, authenticated: bool) -> None:
            seen = groups.get(group, (number, False))
            groups[group] = (seen[0], seen[1] or authenticated)

        for number, indent, text in port.block.body:
            low = text.lower()
            if nested and indent > nested[1]:
                note(nested[0], number, low.startswith("authentication"))
                continue
            nested = None
            if m := re.match(r"^standby\s+(?:(\d+)\s+)?(ip|authentication)\b", low):
                note(f"HSRP {m.group(1) or '0'}", number, m.group(2) == "authentication")
            elif m := re.match(r"^vrrp\s+(\d+)\s+(ip|ipv4|address|authentication)\b", low):
                note(f"VRRP {m.group(1)}", number, m.group(2) == "authentication")
            elif m := re.match(r"^(hsrp|vrrp)\s+(\d+)\s*$", low):
                nested = (f"{m.group(1).upper()} {m.group(2)}", indent)
                note(nested[0], number, False)
        for group, (number, authenticated) in groups.items():
            if not authenticated:
                settings.routing_auth.append(_item(
                    f"{group} on {port.name}",
                    f"{group} on {port.name} has no authentication, so another host on the segment can claim the "
                    "virtual gateway address and take over the traffic.",
                    number, lines))


def read_ios(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    nxos = any((context.os_name or "") == "Cisco NX-OS" for context in contexts)
    return read_cisco_like(config_text, contexts, "nxos" if nxos else "ios")


__all__ = ["CliBlock", "Port", "cli_blocks", "parse_vlan_list", "read_cisco_like", "read_ios", "read_ports"]
