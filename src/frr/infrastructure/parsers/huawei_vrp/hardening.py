"""Switch/router hardening items for Huawei VRP: fills HardeningSettings.vendor_items.

A control id present in ``vendor_items`` was assessed (an empty list passed);
an id left out is one VRP has no equivalent for or the export cannot show.
Each rule names the VRP default it relies on, because a setting at its
default is not printed:

* a trunk carries only VLAN 1 until ``port trunk allow-pass vlan`` adds more,
  and its PVID is VLAN 1 until ``port trunk pvid vlan`` changes it;
* ICMP redirects are sent until ``undo icmp redirect send``;
* proxy ARP (``arp-proxy enable``) and directed-broadcast forwarding
  (``ip forward-broadcast``) are off;
* GVRP is off until ``gvrp`` is configured;
* log records carry the date (``info-center timestamp log date``) and the
  ``sysname``;
* every device runs a built-in ``cpu-defend`` policy, so an export without a
  custom one is not evidence that the control plane is unprotected.

Deliberately not assessed: FRR-SERVICE-007 / -008 (VRP has no source-route
knob or the IOS legacy small servers), FRR-MGMT-014 (no TCP keepalive setting
for VTY sessions), FRR-AUTH-014 (no ``service password-encryption``;
VRP stores secrets per command as ``cipher`` / ``irreversible-cipher``).
"""

from __future__ import annotations

import re

from frr.domain.common_model import CommonFirewallModel, HardeningItem, HardeningSettings
from frr.infrastructure.parsers.huawei_vrp.parser import secret_kind
from frr.infrastructure.parsers.huawei_vrp.vrp_text import (
    Block,
    Port,
    every_vlan,
    first_top,
    member_parents,
    parse_vlans,
    read_blocks,
    read_ports,
    sample,
    show_vlans,
    sub_views,
    top_level,
)


def _item(subject: str, detail: str, number: int | None, lines: list[str]) -> HardeningItem:
    return HardeningItem(
        subject=subject,
        detail=detail,
        line_number=number,
        line=lines[number - 1].strip() if number and number <= len(lines) else None,
    )


def read_huawei(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    lines = config_text.splitlines()
    blocks = read_blocks(lines)
    ports = read_ports(blocks)
    settings = HardeningSettings(aaa_assessed=True)
    _layer2(blocks, ports, lines, settings)
    _routing(blocks, ports, lines, settings)
    _interfaces(blocks, ports, lines, settings)
    _device(blocks, lines, settings)
    return settings


# --------------------------------------------------------------------------- #
# Layer 2


def _layer2(blocks: list[Block], ports: list[Port], lines: list[str], settings: HardeningSettings) -> None:
    items = settings.vendor_items
    members = member_parents(ports)
    # Eth-Trunk members are configured through the Eth-Trunk; the bundle is
    # assessed once, as itself.
    switch_ports = [port for port in ports if port.mode and port.name not in members]
    if not switch_ports:
        return
    live = [port for port in switch_ports if not port.shutdown]
    access = [port for port in live if port.mode == "access"]
    trunks = [port for port in live if port.mode == "trunk"]
    access_vlans = sorted({port.access_vlan for port in access})
    anchor = access[0].number if access else switch_ports[0].number
    vlan_blocks: dict[int, Block] = {}
    for block in blocks:
        match = re.match(r"^vlan\s+(\d+)$", block.header, re.IGNORECASE)
        if match:
            vlan_blocks[int(match.group(1))] = block

    def vlans_with(pattern: str, system_pattern: str | None = None) -> tuple[set[int], list[int]]:
        """VLANs a feature is enabled in (VLAN view or a system-view VLAN list) and the lines."""
        covered: set[int] = set()
        where: list[int] = []
        for vlan, block in vlan_blocks.items():
            found = block.find(pattern)
            if found:
                covered.add(vlan)
                where.append(found[0])
        if system_pattern:
            for number, match in top_level(blocks, system_pattern):
                listed = parse_vlans(match.group(1))
                covered |= set(range(1, 4095)) if listed is None else listed
                where.append(number)
        return covered, sorted(where)

    def per_port(feature: str, control: str, pattern: str, consequence: str,
                 system_pattern: str | None = None, global_line: tuple[int, str] | None = None) -> None:
        items[control] = []
        if not access:
            return
        covered, where = vlans_with(pattern, system_pattern)
        unprotected = [
            port for port in access
            if port.access_vlan not in covered and not port.block.has(pattern)
        ]
        if not unprotected:
            return
        if not covered and len(unprotected) == len(access) and not where:
            items[control].append(_item(
                "not configured",
                f"{feature} is not enabled on any access port or VLAN. The switch has {len(access)} enabled access "
                f"port(s) in VLAN(s) {show_vlans(access_vlans)} (for example {sample([p.name for p in access])}); "
                f"{consequence}",
                anchor, lines))
            return
        missing = sorted({port.access_vlan for port in unprotected})
        items[control].append(_item(
            "VLAN " + show_vlans(missing),
            f"{feature} is not enabled for access VLAN(s) {show_vlans(missing)} or on their ports "
            f"(for example {sample([p.name for p in unprotected])}); {consequence}",
            where[0] if where else unprotected[0].number, lines))

    # FRR-L2-008 DHCP snooping: the system-view switch, then per VLAN or port.
    glob = first_top(blocks, r"^dhcp snooping enable(?:\s+ipv4)?\s*$")
    items["FRR-L2-008"] = []
    if access:
        covered, where = vlans_with(r"^dhcp snooping enable\s*$", r"^dhcp snooping enable\s+vlan\s+(.+)$")
        port_level = [port for port in access if port.block.has(r"^dhcp snooping enable\s*$")]
        if glob is None:
            if covered or port_level:
                first = (where or [port_level[0].number])[0]
                items["FRR-L2-008"].append(_item(
                    "global switch",
                    "DHCP snooping is enabled for VLANs or ports but the system-view 'dhcp snooping enable' is "
                    "missing, so snooping is not running.",
                    first, lines))
            else:
                items["FRR-L2-008"].append(_item(
                    "not configured",
                    f"DHCP snooping is not configured. The switch has {len(access)} enabled access port(s) in VLAN(s) "
                    f"{show_vlans(access_vlans)} (for example {sample([p.name for p in access])}); any of them can "
                    "answer DHCP for its VLAN.",
                    anchor, lines))
        else:
            unprotected = [p for p in access if p.access_vlan not in covered and p not in port_level]
            if unprotected and not covered and not port_level:
                items["FRR-L2-008"].append(_item(
                    "no VLAN named",
                    f"'{glob[1].group(0)}' is enabled in the system view but no VLAN or interface enables it, so no "
                    f"access VLAN is protected (access VLANs: {show_vlans(access_vlans)}).",
                    glob[0], lines))
            elif unprotected:
                missing = sorted({p.access_vlan for p in unprotected})
                items["FRR-L2-008"].append(_item(
                    "VLAN " + show_vlans(missing),
                    f"DHCP snooping protects VLAN(s) {show_vlans(covered) or 'none'} but not access VLAN(s) "
                    f"{show_vlans(missing)} (for example {sample([p.name for p in unprotected])}).",
                    (where or [glob[0]])[0], lines))

    # FRR-L2-009 / -015: VRP enables both per VLAN or per port; neither has a
    # device-wide form, and both check against the DHCP snooping bindings.
    per_port(
        "Dynamic ARP Inspection ('arp anti-attack check user-bind enable')", "FRR-L2-009",
        r"^arp (?:anti-attack check user-bind|detection) enable\b",
        "ARP packets are forwarded without being checked against the DHCP snooping bindings.",
    )
    per_port(
        "IP Source Guard ('ip source check user-bind enable')", "FRR-L2-015",
        r"^ip source check user-bind enable\b",
        "a host can send traffic from any source address.",
    )

    # FRR-L2-010 storm control.
    storm = r"^(?:broadcast-suppression|multicast-suppression|unicast-suppression|storm-control\s+(?:broadcast|multicast|unicast))\b"
    items["FRR-L2-010"] = []
    if access and not any(port.block.has(storm) for port in access):
        items["FRR-L2-010"].append(_item(
            f"{len(access)} access ports",
            f"None of the {len(access)} enabled access ports configures 'broadcast-suppression' or 'storm-control' "
            f"(for example {sample([p.name for p in access])}).",
            anchor, lines))

    # FRR-L2-011 GVRP / VCMP: VLAN propagation with no authentication.  GVRP
    # is off by default and has no authentication at all; VCMP is assessed
    # only where the export gives the switch a server or client role.
    items["FRR-L2-011"] = []
    gvrp = first_top(blocks, r"^gvrp\s*$")
    if gvrp:
        on_trunks = [port.name for port in trunks if port.block.has(r"^gvrp\s*$")]
        items["FRR-L2-011"].append(_item(
            "GVRP enabled",
            "GVRP is enabled in the system view"
            + (f" and on {sample(on_trunks)}" if on_trunks else "")
            + ". GVRP has no authentication: any device on a GVRP trunk can register VLANs on this switch.",
            gvrp[0], lines))
    vcmp = first_top(blocks, r"^vcmp role\s+(server|client)\b")
    if vcmp and not first_top(blocks, r"^vcmp authentication\b"):
        items["FRR-L2-011"].append(_item(
            f"VCMP {vcmp[1].group(1)} role",
            f"'{vcmp[1].group(0)}' is configured with no 'vcmp authentication', so a VCMP server on any trunk can "
            "change this switch's VLANs.",
            vcmp[0], lines))

    # FRR-L2-012 untagged VLAN 1 on trunks.
    items["FRR-L2-012"] = [
        _item(port.name,
              f"Trunk {port.name} carries untagged traffic in VLAN 1 ("
              + ("'port trunk pvid vlan 1'" if port.trunk_pvid == 1 or port.hybrid_pvid == 1 else "no PVID set, so the default VLAN 1")
              + " and VLAN 1 is not removed with 'undo port trunk allow-pass vlan 1').",
              port.number, lines)
        for port in trunks if port.native_vlan == 1 and port.native_carried
    ]
    # FRR-L2-013 access ports in VLAN 1.
    items["FRR-L2-013"] = [
        _item(port.name,
              f"Access port {port.name} is in VLAN 1 ("
              + ("'port default vlan 1'" if port.default_vlan == 1 or port.hybrid_pvid == 1 else "no 'port default vlan', so the default")
              + ").",
              port.number, lines)
        for port in access if port.access_vlan == 1
    ]
    # FRR-L2-014 trunks carrying every VLAN.  A VRP trunk carries VLAN 1 only
    # until VLANs are added, so only an explicit 'all' / '2 to 4094' counts.
    items["FRR-L2-014"] = [
        _item(port.name,
              f"Trunk {port.name} permits every VLAN ("
              + ("'all'" if port.carried_vlans is None else "VLANs 2 to 4094")
              + "), so any VLAN created later is extended over it.",
              (port.block.find(r"^port (?:trunk allow-pass|hybrid (?:un)?tagged) vlan") or (port.number,))[0], lines)
        for port in trunks if every_vlan(port.carried_vlans)
    ]


# --------------------------------------------------------------------------- #
# Routing


def _routing(blocks: list[Block], ports: list[Port], lines: list[str], settings: HardeningSettings) -> None:
    items = settings.vendor_items
    interface_text = [text.lower() for port in ports if not port.shutdown for _, _, text in port.block.body]

    # OSPF
    passive_items: list[HardeningItem] = []
    igp_seen = False
    for block in blocks:
        match = re.match(r"^ospf\s+(\d+)\b", block.header, re.IGNORECASE)
        if not match:
            continue
        process = match.group(1)
        areas = sub_views(block, r"^area\s+\S+")
        networks = any(area.has(r"^network\s") for area in areas)
        enabled_on = [t for t in interface_text if re.match(rf"ospf enable {process} area\b", t)]
        if not (networks or enabled_on):
            continue
        igp_seen = True
        authenticated = any(area.has(r"^authentication-mode\s+(?:md5|hmac|keychain|simple)") for area in areas) or any(
            t.startswith("ospf authentication-mode") and not t.startswith("ospf authentication-mode null")
            for t in interface_text
        )
        if not authenticated:
            settings.routing_auth.append(_item(
                f"OSPF {process}",
                f"'{block.header}' runs with no area 'authentication-mode' and no interface 'ospf authentication-mode', "
                "so any host on its segments can form an adjacency and inject routes.",
                block.number, lines))
        if not block.has(r"^silent-interface all$"):
            passive_items.append(_item(
                f"OSPF {process}",
                f"'{block.header}' has no 'silent-interface all', so it sends hellos on every interface its network "
                "statements match.",
                block.number, lines))

    # RIP
    for block in blocks:
        match = re.match(r"^rip(?:\s+(\d+))?\b", block.header, re.IGNORECASE)
        if not match or not block.has(r"^network\s"):
            continue
        igp_seen = True
        if not any(t.startswith("rip authentication-mode") for t in interface_text):
            version2 = block.has(r"^version 2")
            settings.routing_auth.append(_item(
                f"RIP {match.group(1) or '1'}",
                "RIP runs with no 'rip authentication-mode' on any interface"
                + ("" if version2 else " (and without 'version 2', RIPv1 cannot authenticate at all)") + ".",
                block.number, lines))
        if not block.has(r"^silent-interface all$"):
            passive_items.append(_item(
                f"RIP {match.group(1) or '1'}",
                f"'{block.header}' has no 'silent-interface all', so it sends updates on every interface its network "
                "statements match.",
                block.number, lines))

    # IS-IS
    for block in blocks:
        match = re.match(r"^isis(?:\s+(\d+))?\b", block.header, re.IGNORECASE)
        if not match or not block.has(r"^network-entity\s"):
            continue
        authenticated = block.has(r"^(?:area|domain)-authentication-mode\b") or any(
            t.startswith("isis authentication-mode") for t in interface_text
        )
        if not authenticated:
            settings.routing_auth.append(_item(
                f"IS-IS {match.group(1) or '1'}",
                f"'{block.header}' sets no area/domain authentication and no interface 'isis authentication-mode'.",
                block.number, lines))

    if igp_seen:
        items["FRR-ROUTE-007"] = passive_items

    # BGP
    peers, local_as, bgp_line = _bgp(blocks)
    if local_as is not None:
        external = [peer for peer in peers.values() if not peer["ignore"] and peer["as"] and peer["as"] != local_as]
        items["FRR-ROUTE-005"] = [
            _item(f"BGP peer {peer['name']}",
                  f"eBGP peer {peer['name']} (AS {peer['as']}) has no 'peer {peer['name']} route-limit'.",
                  peer["line"], lines)
            for peer in external if not peer["limit"]
        ]
        items["FRR-ROUTE-006"] = [
            _item(f"BGP peer {peer['name']}",
                  f"eBGP peer {peer['name']} (AS {peer['as']}) has no inbound 'route-policy', 'ip-prefix', "
                  "'filter-policy' or 'as-path-filter' ('... import').",
                  peer["line"], lines)
            for peer in external if not peer["filter"]
        ]
        for peer in peers.values():
            if not peer["password"] and not peer["ignore"]:
                settings.routing_auth.append(_item(
                    f"BGP peer {peer['name']}",
                    f"BGP peer {peer['name']} has no 'password', 'keychain' or 'tcp-ao', so the session can be "
                    "spoofed or reset by a third party. If it runs inside an IPsec tunnel, record that as the "
                    "compensating control.",
                    peer["line"], lines))

    # VRRP
    for port in ports:
        if port.shutdown:
            continue
        groups: dict[str, tuple[int, bool]] = {}
        for number, _, text in port.block.body:
            match = re.match(r"^vrrp vrid\s+(\d+)\s+(virtual-ip|authentication-mode)\b", text, re.IGNORECASE)
            if match:
                seen = groups.get(match.group(1), (number, False))
                groups[match.group(1)] = (seen[0], seen[1] or match.group(2).lower() == "authentication-mode")
        for vrid, (number, authenticated) in groups.items():
            if not authenticated:
                settings.routing_auth.append(_item(
                    f"VRRP {vrid} on {port.name}",
                    f"VRRP group {vrid} on {port.name} has no 'vrrp vrid {vrid} authentication-mode', so another host "
                    "on the segment can claim the virtual gateway address.",
                    number, lines))


def _bgp(blocks: list[Block]) -> tuple[dict[str, dict], str | None, int | None]:
    """Peers of the ``bgp`` view with what they and their peer group set."""
    for block in blocks:
        match = re.match(r"^bgp\s+(\S+)", block.header, re.IGNORECASE)
        if not match:
            continue
        local_as = match.group(1)
        entries: dict[str, dict] = {}
        groups: dict[str, dict] = {}

        def entry(name: str, number: int, groups: dict = groups, entries: dict = entries) -> dict:
            target = groups if name in groups else entries
            return target.setdefault(name, {
                "name": name, "line": number, "as": None, "password": False, "limit": False,
                "filter": False, "ignore": False, "group": None,
            })

        for number, _, text in block.body:
            if m := re.match(r"^group\s+(\S+)(?:\s+(external|internal))?", text, re.IGNORECASE):
                groups.setdefault(m.group(1), {
                    "name": m.group(1), "line": number, "as": None, "password": False, "limit": False,
                    "filter": False, "ignore": False, "group": None,
                    "kind": (m.group(2) or "").lower(),
                })
                continue
            m = re.match(r"^peer\s+(\S+)\s+(.*)$", text, re.IGNORECASE)
            if not m:
                continue
            peer = entry(m.group(1), number)
            rest = m.group(2).lower()
            if a := re.match(r"as-number\s+(\S+)", rest):
                peer["as"] = a.group(1)
            elif rest.startswith(("password", "keychain", "tcp-ao")):
                peer["password"] = True
            elif rest.startswith("route-limit"):
                peer["limit"] = True
            elif re.match(r"(?:route-policy|ip-prefix|filter-policy|as-path-filter)\s+\S+\s+import\b", rest):
                peer["filter"] = True
            elif rest == "ignore":
                peer["ignore"] = True
            elif g := re.match(r"group\s+(\S+)", m.group(2), re.IGNORECASE):
                peer["group"] = g.group(1)
        resolved: dict[str, dict] = {}
        for name, peer in entries.items():
            group = groups.get(peer["group"] or "")
            if group:
                peer = dict(peer)
                peer["as"] = peer["as"] or group["as"] or (local_as if group.get("kind") == "internal" else None)
                for key in ("password", "limit", "filter", "ignore"):
                    peer[key] = peer[key] or group[key]
            resolved[name] = peer
        return resolved, local_as, block.number
    return {}, None, None


# --------------------------------------------------------------------------- #
# Layer-3 interfaces


def _interfaces(blocks: list[Block], ports: list[Port], lines: list[str], settings: HardeningSettings) -> None:
    items = settings.vendor_items
    routed = [port for port in ports if port.routed]
    # ICMP redirects are sent by default; the system-view 'undo icmp redirect
    # send' turns them off device-wide, and some releases also accept it on
    # the interface.
    if first_top(blocks, r"^undo icmp redirect send\s*$"):
        items["FRR-INTF-005"] = []
    else:
        items["FRR-INTF-005"] = [
            _item(port.name,
                  f"Layer-3 interface {port.name} sends ICMP redirects: 'undo icmp redirect send' is not configured in "
                  "the system view or on the interface, and VRP sends them by default.",
                  port.number, lines)
            for port in routed if not port.block.has(r"^undo icmp redirect send\s*$")
        ]
    items["FRR-INTF-006"] = [
        _item(port.name, f"Interface {port.name} forwards directed broadcasts ('ip forward-broadcast').",
              port.block.find(r"^ip forward-broadcast\b")[0], lines)
        for port in ports if not port.shutdown and port.block.find(r"^ip forward-broadcast\b")
    ]
    items["FRR-INTF-007"] = [
        _item(port.name, f"Routed interface {port.name} answers proxy ARP ('arp-proxy enable'; VRP default is off).",
              port.block.find(r"^arp-proxy enable\s*$")[0], lines)
        for port in routed if port.block.find(r"^arp-proxy enable\s*$")
    ]


# --------------------------------------------------------------------------- #
# Device and management plane


def _device(blocks: list[Block], lines: list[str], settings: HardeningSettings) -> None:
    items = settings.vendor_items

    # FRR-MGMT-013: VRP always runs its default cpu-defend policy, so the
    # control is reported as met only when the export applies its own policy
    # and is otherwise left unassessed rather than failed.
    if first_top(blocks, r"^cpu-defend-policy\s+\S+") or any(
        block.has(r"^cpu-defend-policy\s+\S+") for block in blocks if block.header.lower().startswith("slot ")
    ):
        items["FRR-MGMT-013"] = []

    # FRR-AUTH-013 super password.
    items["FRR-AUTH-013"] = []
    for number, match in top_level(blocks, r"^super password(?:\s+level\s+(\d+))?\s+(simple|cipher|irreversible-cipher)\s+(\S+)"):
        kind = secret_kind(match.group(2), match.group(3))
        if kind == "irreversible-cipher":
            continue
        level = match.group(1) or "15"
        items["FRR-AUTH-013"].append(_item(
            f"super password level {level}",
            f"The level-{level} super password is stored "
            + ("in clear text ('simple')." if kind == "plaintext" else
               "with 'cipher', a reversible encryption whose key is built into the software, instead of "
               "'irreversible-cipher'."),
            number, lines))

    # FRR-LOG-006: assessed when logs leave the device.
    loghost = first_top(blocks, r"^info-center loghost\s+(?:ipv6\s+)?\d")
    if loghost:
        items["FRR-LOG-006"] = []
        stamp = first_top(blocks, r"^info-center timestamp log\s+(boot|none)\b")
        if stamp:
            items["FRR-LOG-006"].append(_item(
                "timestamps",
                f"'{stamp[1].group(0)}' is configured, so log messages carry "
                + ("time since boot rather than the date and time of the event." if stamp[1].group(1).lower() == "boot"
                   else "no time stamp at all."),
                stamp[0], lines))

    # Weak SSH on the management plane.
    ssh1 = first_top(blocks, r"^ssh server compatible-ssh1x enable\b")
    if ssh1:
        settings.weak_admin_crypto.append(_item(
            "admin SSH", "'ssh server compatible-ssh1x enable' lets clients connect with SSH protocol version 1.",
            ssh1[0], lines))
    cipher = first_top(blocks, r"^ssh server cipher\s+(.+)$")
    if cipher:
        weak = [c for c in cipher[1].group(1).lower().split() if re.match(r"^(?:des|3des|arcfour|blowfish)", c)]
        if weak:
            settings.weak_admin_crypto.append(_item(
                "admin SSH ciphers", f"The SSH server accepts weak ciphers: {', '.join(weak)}.", cipher[0], lines))
    hmac = first_top(blocks, r"^ssh server hmac\s+(.+)$")
    if hmac:
        weak = [h for h in hmac[1].group(1).lower().split() if h.startswith("md5") or h == "sha1_96"]
        if weak:
            settings.weak_admin_crypto.append(_item(
                "admin SSH MAC", f"The SSH server accepts weak MAC algorithms: {', '.join(weak)}.", hmac[0], lines))
    kex = first_top(blocks, r"^ssh server key-exchange\s+(.+)$")
    if kex:
        weak = [k for k in kex[1].group(1).lower().split() if k == "dh_group1_sha1"]
        if weak:
            settings.weak_admin_crypto.append(_item(
                "admin SSH key exchange", "The SSH server accepts 1024-bit Diffie-Hellman group 1 key exchange.",
                kex[0], lines))

    # FRR-AAA-002: HWTACACS in use without command accounting / authorization.
    tacacs = next(
        ((block.number, block.header) for block in blocks
         if block.header.lower().startswith("hwtacacs-server template")
         and block.has(r"^hwtacacs-server\s+authentication\s+\d")),
        None,
    )
    if tacacs:
        aaa = next((block for block in blocks if block.header.lower() == "aaa"), None)
        recording = aaa is not None and aaa.has(r"^cmd recording-scheme\s+\S+")
        authorization = aaa is not None and any(
            view.has(r"^authorization-cmd\s+\d+\s+hwtacacs") for view in sub_views(aaa, r"^authorization-scheme\s+\S+")
        )
        if not recording:
            settings.aaa_accounting.append(_item(
                "command accounting",
                "HWTACACS is configured but no 'cmd recording-scheme' in the aaa view records the commands "
                "administrators run.",
                tacacs[0], lines))
        if not authorization:
            settings.aaa_accounting.append(_item(
                "command authorization",
                "HWTACACS is configured but no authorization-scheme sets 'authorization-cmd <level> hwtacacs', so "
                "commands are not checked against the server.",
                tacacs[0], lines))


__all__ = ["read_huawei"]
