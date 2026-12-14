"""Switch/router hardening items for Arista EOS: fills HardeningSettings.vendor_items.

A control id present in ``vendor_items`` was assessed (an empty list means it
passed); an id left out was not assessed because EOS has no such feature or
the running-config cannot show it.  Not assessed on EOS, deliberately:

* FRR-L2-008 / 009 / 015 (DHCP snooping, DAI, IP source guard): EOS DHCP
  snooping on most platforms only inserts option 82 and does not drop server
  replies on untrusted ports, and DAI / IPSG exist only on some hardware, so
  the running-config cannot say whether the protection is even available;
* FRR-L2-011: EOS has no VTP, GVRP or MVRP;
* FRR-SERVICE-007 / 008: EOS has no source-route knob and none of the IOS
  legacy small services;
* FRR-MGMT-014, FRR-AUTH-014: no TCP keepalive or password-encryption
  service to configure -- EOS always hashes local secrets;
* FRR-LOG-006: EOS syslog messages always carry a timestamp and the hostname.

FRR-MGMT-013 is assessed and passes: EOS applies its system CoPP policy and
default control-plane ACL on every hardware platform without configuration.
"""

from __future__ import annotations

import re

from frr.domain.common_model import CommonFirewallModel, HardeningSettings
from frr.infrastructure.parsers.arista_eos.eos_cli import (
    api_protocols,
    direct_body,
    ebgp,
    eos_blocks,
    layer2_ports,
    management_states,
    read_eos_bgp,
    read_eos_ports,
    top_level,
)
from frr.infrastructure.parsers.network_hardening import _item, _sample


def read_arista(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    lines, blocks = eos_blocks(config_text)
    ports = read_eos_ports(blocks)
    settings = HardeningSettings(aaa_assessed=True)
    items = settings.vendor_items

    def first(pattern: str):
        found = top_level(blocks, pattern)
        return found[0] if found else None

    _layer2(items, ports, blocks, lines)
    _bgp(items, settings, blocks, lines)
    _igp(items, settings, ports, blocks, lines)
    _vrrp(settings, ports, lines)
    _interfaces(items, ports, blocks, lines)

    # Control plane: CoPP and the default control-plane ACL are built in.
    items["FRR-MGMT-013"] = []

    # Privileged-mode password.
    items["FRR-AUTH-013"] = []
    enable = first(r"^enable (?:password|secret)\s")
    if enable is not None:
        tokens = enable.header.split()
        kind = tokens[2].lower() if len(tokens) > 3 else None
        value = tokens[-1]
        if kind in {"5", "0"} or value.startswith("$1$") or (kind is None and not value.startswith("$")):
            items["FRR-AUTH-013"].append(_item(
                "enable password",
                "The enable password is stored as "
                + ("MD5-crypt ($1$)" if kind == "5" or value.startswith("$1$") else "a clear-text value")
                + "; EOS stores it as SHA-512 ('sha512 $6$...') when it is set on a current release.",
                enable.number, lines))

    _admin_crypto(settings, blocks, lines)

    # Command accounting / authorization once TACACS+ is in use.
    tacacs = first(r"^(tacacs-server host|aaa group server tacacs\+)")
    if tacacs is not None:
        if not first(r"^aaa accounting commands\b"):
            settings.aaa_accounting.append(_item(
                "command accounting",
                "TACACS+ is configured but no 'aaa accounting commands' records the commands administrators run.",
                tacacs.number, lines))
        if not first(r"^aaa authorization commands\b"):
            settings.aaa_accounting.append(_item(
                "command authorization",
                "TACACS+ is configured but no 'aaa authorization commands' checks each command against the server.",
                tacacs.number, lines))
    return settings


# --------------------------------------------------------------------------- #
# Layer 2


def _layer2(items, ports, blocks, lines) -> None:
    switch_ports = layer2_ports(ports, blocks)
    if not switch_ports:
        return
    live = [port for port in switch_ports if not port.shutdown]
    access = [
        port for port in live
        if port.effective_mode() == "access" and port.kind == "ethernet"
    ]
    trunks = [port for port in live if port.effective_mode() == "trunk"]

    items["FRR-L2-010"] = []
    unprotected = [
        port for port in access
        if not port.block.has(r"^storm-control\s+(broadcast|multicast|unknown-unicast|all)\b")
    ]
    if unprotected:
        items["FRR-L2-010"].append(_item(
            f"{len(unprotected)} access ports",
            f"{len(unprotected)} of the {len(access)} enabled access ports configure no 'storm-control' "
            f"(for example {_sample([p.name for p in unprotected], 3)}); EOS applies no storm control by default.",
            unprotected[0].number, lines))

    items["FRR-L2-012"] = [
        _item(
            port.name,
            f"Trunk {port.name} carries untagged traffic in VLAN 1 ("
            + ("'switchport trunk native vlan 1'" if port.native_vlan == 1 else
               "no 'switchport trunk native vlan', so the EOS default native VLAN 1")
            + ").",
            port.number, lines)
        for port in trunks
        if not port.native_tagged and (port.native_vlan or 1) == 1
    ]
    items["FRR-L2-013"] = [
        _item(
            port.name,
            f"Access port {port.name} is enabled in VLAN 1 ("
            + ("'switchport access vlan 1'" if port.access_vlan == 1 else
               "no 'switchport access vlan', so the EOS default VLAN 1")
            + ").",
            port.number, lines)
        for port in access
        if (port.access_vlan or 1) == 1
    ]
    items["FRR-L2-014"] = [
        _item(
            port.name,
            f"Trunk {port.name} has no 'switchport trunk allowed vlan' list"
            + (" ('all')" if port.allowed_vlans == "all" else "")
            + " and no 'switchport trunk group', so it carries every VLAN on the switch (EOS default).",
            port.number, lines)
        for port in trunks
        if port.allowed_vlans in {None, "all"} and not port.trunk_groups
    ]


# --------------------------------------------------------------------------- #
# BGP


def _bgp(items, settings: HardeningSettings, blocks, lines) -> None:
    local_as, _, peers = read_eos_bgp(blocks)
    if local_as is None:
        return
    bgp = first_block(blocks, r"^router bgp\s")
    missing_policy_denied = bool(bgp and bgp.has(r"^bgp missing-policy\b.*\bdirection\s+in\b.*\baction\s+deny"))
    live = [peer for peer in peers if not peer.shutdown]
    external = [peer for peer in live if ebgp(peer, local_as)]

    items["FRR-ROUTE-005"] = []
    for peer in external:
        if peer.accepted_limit:
            continue
        if peer.maximum_routes == 0:
            number = peer.maximum_routes_line[0] if peer.maximum_routes_line else peer.number
            items["FRR-ROUTE-005"].append(_item(
                _peer_subject(peer),
                f"eBGP neighbor {peer.name} (AS {peer.remote_as}) is set to 'maximum-routes 0', which removes the "
                "EOS default limit of 12000 routes, so the peer can fill the routing table.",
                number, lines))
        elif peer.warning_only:
            number = peer.maximum_routes_line[0] if peer.maximum_routes_line else peer.number
            items["FRR-ROUTE-005"].append(_item(
                _peer_subject(peer),
                f"eBGP neighbor {peer.name} (AS {peer.remote_as}) has 'maximum-routes ... warning-only': exceeding "
                "the limit only logs a message and the routes are still accepted.",
                number, lines))

    items["FRR-ROUTE-006"] = [] if missing_policy_denied else [
        _item(
            _peer_subject(peer),
            f"eBGP neighbor {peer.name} (AS {peer.remote_as}) has no inbound route-map or prefix-list (directly or "
            "through its peer group), and 'bgp missing-policy direction in action deny' is not set, so EOS accepts "
            "every route the peer sends.",
            peer.number, lines)
        for peer in external if not peer.inbound_filter
    ]

    for peer in live:
        if not peer.password:
            settings.routing_auth.append(_item(
                _peer_subject(peer),
                f"BGP neighbor {peer.name} has no TCP MD5 password (neither on the neighbor nor on its peer group), "
                "so the session can be spoofed or reset by a third party. If it runs inside an IPsec tunnel, record "
                "that as the compensating control.",
                peer.number, lines))


def _peer_subject(peer) -> str:
    return f"BGP neighbor {peer.name}" + (f" (VRF {peer.vrf})" if peer.vrf != "default" else "")


def first_block(blocks, pattern: str):
    found = top_level(blocks, pattern)
    return found[0] if found else None


# --------------------------------------------------------------------------- #
# IGPs


def _igp(items, settings: HardeningSettings, ports, blocks, lines) -> None:
    interface_lines = [text.lower() for port in ports if not port.shutdown for _, _, text in port.block.body]
    ospf_blocks = top_level(blocks, r"^router ospf\s+\S+")
    if ospf_blocks:
        items["FRR-ROUTE-007"] = []
    for block in ospf_blocks:
        name = block.header.split()[2]
        running = block.has(r"^network\s") or any(t.startswith("ip ospf area ") for t in interface_lines)
        if not running:
            continue
        if not block.has(r"^passive-interface default$"):
            items["FRR-ROUTE-007"].append(_item(
                f"OSPF {name}",
                f"'{block.header}' has no 'passive-interface default', so it sends hellos and accepts adjacencies "
                "on every interface it covers.",
                block.number, lines))
        authenticated = block.has(r"^area\s+\S+\s+authentication") or any(
            t.startswith(("ip ospf authentication", "ip ospf message-digest-key", "ip ospf authentication-key"))
            for t in interface_lines
        )
        if not authenticated:
            settings.routing_auth.append(_item(
                f"OSPF {name}",
                f"'{block.header}' runs with no area or interface authentication, so any host on its segments can "
                "form an adjacency and inject routes.",
                block.number, lines))
    for block in top_level(blocks, r"^router isis\s+\S+"):
        authenticated = block.has(r"^authentication mode\s") or any(
            t.startswith("isis authentication mode") for t in interface_lines
        )
        if not authenticated:
            settings.routing_auth.append(_item(
                f"IS-IS {block.header.split()[2]}",
                f"'{block.header}' configures no 'authentication mode' (instance or interface), so IS-IS PDUs are "
                "accepted from any neighbor.",
                block.number, lines))


def _vrrp(settings: HardeningSettings, ports, lines) -> None:
    for port in ports:
        if port.shutdown:
            continue
        groups: dict[str, tuple[int, bool]] = {}
        for number, _, text in port.block.body:
            low = text.lower()
            m = re.match(r"^vrrp\s+(\d+)\s+(\S+)", low)
            if not m:
                continue
            group = m.group(1)
            seen = groups.get(group, (number, False))
            authenticated = m.group(2) == "authentication" or low.startswith(f"vrrp {group} peer authentication")
            groups[group] = (seen[0], seen[1] or authenticated)
        for group, (number, authenticated) in groups.items():
            if not authenticated:
                settings.routing_auth.append(_item(
                    f"VRRP {group} on {port.name}",
                    f"VRRP {group} on {port.name} has no 'vrrp {group} peer authentication', so another host on the "
                    "segment can claim the virtual gateway address and take over the traffic.",
                    number, lines))


# --------------------------------------------------------------------------- #
# Interfaces


_NO_REDIRECT_KINDS = {"loopback", "management", "vxlan", "tunnel"}


def _interfaces(items, ports, blocks, lines) -> None:
    routing = bool(first_block(blocks, r"^ip routing$"))
    routed = [
        port for port in ports
        if port.address and not port.shutdown and port.kind not in _NO_REDIRECT_KINDS
    ]
    if routing:
        items["FRR-INTF-005"] = []
        if routed and not first_block(blocks, r"^no ip icmp redirect$"):
            items["FRR-INTF-005"] = [
                _item(port.name,
                      f"Layer-3 interface {port.name} sends ICMP redirects: 'no ip icmp redirect' is not configured "
                      "and EOS sends redirects by default (confirm with 'show running-config all | include icmp "
                      "redirect').",
                      port.number, lines)
                for port in routed
            ]
    items["FRR-INTF-006"] = []
    items["FRR-INTF-007"] = []
    for port in ports:
        if port.shutdown:
            continue
        directed = port.block.find(r"^ip directed-broadcast$")
        if directed:
            items["FRR-INTF-006"].append(_item(
                port.name, f"Interface {port.name} forwards directed broadcasts ('ip directed-broadcast').",
                directed[0], lines))
        proxy = port.block.find(r"^ip proxy-arp$")
        if proxy and port.address:
            items["FRR-INTF-007"].append(_item(
                port.name,
                f"Interface {port.name} has 'ip proxy-arp' enabled (EOS default is off).",
                proxy[0], lines))


# --------------------------------------------------------------------------- #
# Administrative crypto


_WEAK_CIPHER = re.compile(r"(?:-cbc|3des|arcfour|blowfish|cast128)\b", re.IGNORECASE)
_WEAK_KEX = re.compile(r"diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1", re.IGNORECASE)
_WEAK_MAC = re.compile(r"hmac-md5|hmac-sha1-96|umac-64", re.IGNORECASE)


def _admin_crypto(settings: HardeningSettings, blocks, lines) -> None:
    states = management_states(blocks)
    ssh = states["ssh"]
    if ssh.enabled and ssh.block is not None:
        for number, text in direct_body(ssh.block):
            low = text.lower()
            for keyword, pattern, label in (
                ("cipher", _WEAK_CIPHER, "cipher"),
                ("key-exchange", _WEAK_KEX, "key exchange"),
                ("mac", _WEAK_MAC, "MAC"),
            ):
                if low.startswith(keyword + " "):
                    weak = [token for token in text.split()[1:] if pattern.search(token)]
                    if weak:
                        settings.weak_admin_crypto.append(_item(
                            "admin SSH",
                            f"'management ssh' allows weak SSH {label} algorithm(s): {', '.join(weak)}.",
                            number, lines))
    if not states["api"].enabled:
        return
    https, _, _, profile = api_protocols(blocks)
    if not (https and profile):
        return
    security = first_block(blocks, r"^management security$")
    if security is None:
        return
    in_profile = False
    depth = 0
    for number, indent, text in security.body:
        if m := re.match(r"^ssl profile\s+(\S+)$", text, re.IGNORECASE):
            in_profile, depth = m.group(1) == profile, indent
            continue
        if in_profile and indent <= depth:
            in_profile = False
        if in_profile and (m := re.match(r"^tls versions\s+(.+)$", text, re.IGNORECASE)):
            weak = [v for v in m.group(1).split() if v in {"1.0", "1.1"}]
            if weak:
                settings.weak_admin_crypto.append(_item(
                    "admin HTTPS",
                    f"SSL profile {profile} used by the eAPI HTTPS listener allows TLS {', '.join(weak)}.",
                    number, lines))


__all__ = ["read_arista"]
