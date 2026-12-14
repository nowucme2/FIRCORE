"""Switch/router hardening items for Junos on EX/QFX switches and MX/ACX/PTX routers.

Fills ``HardeningSettings`` the way ``parsers.network_hardening`` does for
Cisco: a control id in ``vendor_items`` was assessed (an empty list = passed);
an id left out was not assessed, because Junos has no such feature or the
export cannot show it.

Junos defaults the rules depend on (each is stated in the finding detail):

* ICMP redirects are sent unless ``system no-redirects`` or a unit's
  ``family inet no-redirects`` says otherwise;
* proxy ARP and directed-broadcast forwarding (``targeted-broadcast``) are
  off unless configured on the unit;
* MVRP is off unless ``protocols mvrp`` is configured, and has no
  authentication of any kind;
* on ELS switches (EX2300/3400/4300/4400, QFX) storm control is on by
  default at 80% of bandwidth; on non-ELS EX it is off by default;
* source-routed packets are not forwarded unless ``chassis source-route``
  is configured;
* there is no VTP, no DTP, no ``enable`` password and no password-encryption
  service on Junos (FRR-AUTH-014, FRR-MGMT-014 are not assessed).
"""

from __future__ import annotations

from frr.domain.common_model import CommonFirewallModel, HardeningItem, HardeningSettings
from frr.infrastructure.parsers.juniper_junos.device import JunosDevice, bgp_neighbors, build_device


def _sample(names: list[str], limit: int = 5) -> str:
    shown = ", ".join(names[:limit])
    return f"{shown} and {len(names) - limit} more" if len(names) > limit else shown


def read_junos(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    lines = config_text.splitlines()
    device = build_device(config_text)
    settings = HardeningSettings(aaa_assessed=True)
    items = settings.vendor_items

    def item(subject: str, detail: str, number: int | None, needle: str | None = None) -> HardeningItem:
        # In the brace form a leaf can sit inside the block that names it
        # (``address A { vrrp-group ... }``): quote the block's own line.
        if needle and number and number <= len(lines) and not lines[number - 1].strip().startswith(("set ", needle)):
            for back in range(number - 1, max(number - 25, 0), -1):
                if lines[back - 1].strip().startswith(needle):
                    number = back
                    break
        return HardeningItem(
            subject=subject, detail=detail, line_number=number,
            line=lines[number - 1].strip() if number and number <= len(lines) else None,
        )

    if device.switching:
        _layer2(device, items, item)
    _routing(device, settings, item)
    _interfaces(device, items, item)
    _services(device, settings, item)
    return settings


# --------------------------------------------------------------------------- #
# Layer 2


def _layer2(device: JunosDevice, items, item) -> None:
    live = [port for port in device.ports if port.enabled]
    access = [port for port in live if port.mode == "access" and not port.physical.name.startswith("ae")]
    trunks = [port for port in live if port.mode == "trunk"]
    access_vlans = sorted({port.access_vlan or 1 for port in access})
    anchor = access[0].line if access else None
    every = device.vlans.get("*all*")

    def coverage(control: str, feature: str, attr: str, statement: str, extra: str) -> None:
        items[control] = []
        if not access:
            return
        if every is not None and getattr(every, attr):
            return
        covered = {vlan.vlan_id for vlan in device.vlans.values() if getattr(vlan, attr) and vlan.vlan_id is not None}
        missing = [vid for vid in access_vlans if vid not in covered]
        if not missing:
            return
        names = [f"{vid} ({'/'.join(device.vlan_names(vid))})" if device.vlan_names(vid) else str(vid) for vid in missing]
        if not covered:
            items[control].append(item(
                "not configured",
                f"{feature} is not configured on any VLAN. The switch has {len(access)} enabled access ports in "
                f"VLAN(s) {_sample(names)} (for example {_sample([p.name for p in access], 3)}){extra} "
                f"On Junos it is enabled per VLAN with '{statement}'.",
                anchor))
            return
        first_line = min((getattr(v, attr) for v in device.vlans.values() if getattr(v, attr)), default=anchor)
        items[control].append(item(
            "VLAN " + _sample([str(v) for v in missing]),
            f"{feature} is configured for VLAN(s) {_sample(sorted(str(v) for v in covered))} but not for access "
            f"VLAN(s) {_sample(names)}, which carry access ports.",
            first_line))

    snoop_statement = ("set vlans <name> forwarding-options dhcp-security" if device.els
                       else "set ethernet-switching-options secure-access-port vlan <name> examine-dhcp")
    coverage("FRR-L2-008", "DHCP snooping", "dhcp_security", snoop_statement,
             "; any of them can answer DHCP for its VLAN.")
    coverage("FRR-L2-009", "Dynamic ARP Inspection", "arp_inspection",
             "set vlans <name> forwarding-options dhcp-security arp-inspection" if device.els
             else "set ethernet-switching-options secure-access-port vlan <name> arp-inspection",
             "; ARP replies are forwarded unchecked.")
    coverage("FRR-L2-015", "IP Source Guard", "ip_source_guard",
             "set vlans <name> forwarding-options dhcp-security ip-source-guard" if device.els
             else "set ethernet-switching-options secure-access-port vlan <name> ip-source-guard",
             "; a host can send from any source address.")

    # Storm control.
    if device.els:
        # On by default at 80% on ELS switches; the export proves it only when
        # every access port binds a profile.  Otherwise not assessed.
        profiles = {s.tokens[2] for s in device.find("forwarding-options", "storm-control-profiles") if len(s.tokens) > 2}
        if access and all(port.unit.storm_control and port.unit.storm_control in profiles for port in access):
            items["FRR-L2-010"] = []
    else:
        items["FRR-L2-010"] = []
        configured = device.find("ethernet-switching-options", "storm-control")
        if access and not configured:
            items["FRR-L2-010"].append(item(
                f"{len(access)} access ports",
                f"No 'ethernet-switching-options storm-control' is configured, and storm control is off by default "
                f"on non-ELS EX switches, so none of the {len(access)} access ports limits broadcast or unknown-"
                f"unicast traffic (for example {_sample([p.name for p in access], 3)}).",
                anchor))

    # VLAN registration protocols: MVRP (and GVRP on old releases) carry no
    # authentication at all.
    items["FRR-L2-011"] = []
    for protocol in ("mvrp", "gvrp"):
        statement = device.first("protocols", protocol)
        if statement is None:
            continue
        if any(s.low[2:3] == ["disable"] and len(s.low) == 3 for s in device.find("protocols", protocol)):
            continue
        items["FRR-L2-011"].append(item(
            protocol.upper(),
            f"'protocols {protocol}' is configured. {protocol.upper()} has no authentication: any device on a "
            "participating trunk can register VLANs on this switch and have them propagated across the network.",
            statement.line))

    items["FRR-L2-012"] = [
        item(port.name,
             f"Trunk {port.name} carries untagged traffic in VLAN 1 ('native-vlan-id "
             f"{port.physical.native_vlan or port.unit.native_vlan}'). Without native-vlan-id a Junos trunk drops "
             "untagged frames.",
             port.physical.native_line or port.unit.native_line)
        for port in trunks if port.native_vlan == 1
    ]
    items["FRR-L2-013"] = [
        item(port.name,
             f"Access port {port.name} is in VLAN 1 ("
             + ("its 'vlan members' names the default VLAN" if port.unit.vlan_members
                else "no 'vlan members', so the 'default' VLAN") + ").",
             port.line)
        for port in access if (port.access_vlan or 1) == 1
    ]
    items["FRR-L2-014"] = [
        item(port.name,
             f"Trunk {port.name} has 'vlan members all', so it carries every VLAN on the switch, including VLANs "
             "created later.",
             port.unit.members_line or port.line)
        for port in trunks if port.vlans is None
    ]


# --------------------------------------------------------------------------- #
# Routing


def _routing(device: JunosDevice, settings: HardeningSettings, item) -> None:
    items = settings.vendor_items
    neighbors = bgp_neighbors(device)
    if neighbors:
        external = [n for n in neighbors if n.ebgp]
        items["FRR-ROUTE-005"] = [
            item(f"BGP neighbor {n.address}",
                 f"eBGP neighbor {n.address} (group {n.group}, AS {n.peer_as or 'unknown'}) has no 'prefix-limit' "
                 "or 'accepted-prefix-limit' on its address family.",
                 n.line)
            for n in external if not n.prefix_limit
        ]
        items["FRR-ROUTE-006"] = [
            item(f"BGP neighbor {n.address}",
                 f"eBGP neighbor {n.address} (group {n.group}, AS {n.peer_as or 'unknown'}) has no 'import' policy "
                 "at neighbor, group or protocol level; Junos then accepts every route the peer sends.",
                 n.line)
            for n in external if not n.import_policy
        ]
        for n in neighbors:
            if not n.authenticated:
                settings.routing_auth.append(item(
                    f"BGP neighbor {n.address}",
                    f"BGP neighbor {n.address} (group {n.group}) has no 'authentication-key' or "
                    "'authentication-key-chain' at neighbor, group or protocol level, so the session can be spoofed "
                    "or reset by a third party.",
                    n.line))

    # OSPF / OSPFv3 per interface; IS-IS; RIP.
    ospf: dict[tuple[str | None, str], dict[str, dict]] = {}
    area_auth: set[tuple[str | None, str, str]] = set()
    isis_lines: list[int | None] = []
    isis_auth = False
    rip_line = None
    rip_auth = False
    passive_all: dict[tuple[str | None, str], bool] = {}
    all_lines: dict[tuple[str | None, str], int | None] = {}
    for s in device.statements:
        t, low = s.tokens, s.low
        instance = None
        if low[0] == "routing-instances" and len(t) > 3:
            instance, t, low = t[1], t[2:], low[2:]
        if len(low) < 3 or low[0] != "protocols":
            continue
        proto = low[1]
        if proto in {"ospf", "ospf3"}:
            if low[2] == "area" and len(low) > 4:
                area = t[3]
                if low[4] in {"authentication-type"}:
                    area_auth.add((instance, proto, area))
                    continue
                if low[4] == "interface" and len(low) > 5:
                    name = t[5]
                    entry = ospf.setdefault((instance, proto), {}).setdefault(
                        name, {"line": s.line, "passive": False, "auth": False, "disabled": False, "area": area})
                    rest = low[6:]
                    if rest[:1] == ["passive"]:
                        entry["passive"] = True
                    elif rest[:1] == ["disable"]:
                        entry["disabled"] = True
                    elif rest and (rest[0].startswith("authentication") or rest[0] == "ipsec-sa"):
                        entry["auth"] = True
                    if name.lower() == "all":
                        all_lines[(instance, proto)] = s.line
                        if rest[:1] == ["passive"]:
                            passive_all[(instance, proto)] = True
        elif proto == "isis":
            isis_lines.append(s.line)
            if any(x in low for x in ("authentication-key", "hello-authentication-key", "authentication-key-chain",
                                      "hello-authentication-key-chain")):
                isis_auth = True
        elif proto == "rip":
            rip_line = rip_line or s.line
            if "authentication-key" in low or "authentication-type" in low or "authentication-selective-md5" in low:
                rip_auth = True

    items["FRR-ROUTE-007"] = []
    for (instance, proto), interfaces in ospf.items():
        label = ("OSPF" if proto == "ospf" else "OSPFv3") + (f" ({instance})" if instance else "")
        if (instance, proto) in all_lines and not passive_all.get((instance, proto)):
            items["FRR-ROUTE-007"].append(item(
                label,
                f"{label} runs on 'interface all' without 'passive', so it sends hellos on every interface of the "
                "device. List the transit interfaces, or make 'interface all' passive and name the transit ones.",
                all_lines[(instance, proto)]))
        unauthenticated = [
            name for name, entry in interfaces.items()
            if not entry["passive"] and not entry["disabled"] and not entry["auth"]
            and not name.lower().startswith("lo") and (instance, proto, entry["area"]) not in area_auth
            and not (name.lower() == "all" and passive_all.get((instance, proto)))
        ]
        if unauthenticated:
            first = interfaces[unauthenticated[0]]["line"]
            settings.routing_auth.append(item(
                label,
                f"{label} forms adjacencies on {_sample(unauthenticated)} with no "
                + ("'authentication'" if proto == "ospf" else "'ipsec-sa'")
                + ", so any host on those segments can form an adjacency and inject routes.",
                first))
    if isis_lines and not isis_auth:
        settings.routing_auth.append(item(
            "IS-IS", "IS-IS runs with no 'authentication-key' or 'hello-authentication-key' at any level.",
            isis_lines[0]))
    if rip_line and not rip_auth:
        settings.routing_auth.append(item("RIP", "RIP runs with no 'authentication-type' / 'authentication-key'.", rip_line))

    # VRRP: VRRPv3 (``protocols vrrp version-3``) has no authentication to set.
    if not any("version-3" in s.low for s in device.find("protocols", "vrrp")):
        for unit in device.units():
            for group, (line, authenticated) in unit.vrrp.items():
                if not authenticated:
                    settings.routing_auth.append(item(
                        f"{group} on {unit.name}",
                        f"{group} on {unit.name} has no 'authentication-type' / 'authentication-key', so another "
                        "host on the segment can claim the virtual gateway address.",
                        line, f"vrrp-group {group.split()[-1]}"))


# --------------------------------------------------------------------------- #
# Interfaces


def _interfaces(device: JunosDevice, items, item) -> None:
    routed = device.routed_units()
    global_no_redirects = device.has("system", "no-redirects")
    items["FRR-INTF-005"] = [] if global_no_redirects else [
        item(unit.name,
             f"Routed interface {unit.name} sends ICMP redirects: Junos sends them by default and neither "
             "'set system no-redirects' nor 'family inet no-redirects' on the unit is configured.",
             unit.addresses[0][1] if unit.addresses else unit.line,
             f"address {unit.addresses[0][0]}" if unit.addresses else None)
        for unit in routed if unit.addresses and not unit.no_redirects
    ]
    items["FRR-INTF-006"] = [
        item(unit.name, f"Interface {unit.name} forwards directed broadcasts ('targeted-broadcast').",
             unit.targeted_broadcast)
        for unit in routed if unit.targeted_broadcast
    ]
    items["FRR-INTF-007"] = [
        item(unit.name,
             f"Routed interface {unit.name} answers proxy ARP ('proxy-arp {unit.proxy_arp[0]}'); Junos has it off "
             "unless configured.",
             unit.proxy_arp[1])
        for unit in routed if unit.proxy_arp
    ]

    # Routing Engine protection: a firewall filter applied as input on lo0.
    lo0 = [f for u in device.units() if u.physical == "lo0" for f in u.filters if f[0] == "inet" and f[1] == "input"]
    routing = not device.switching
    if lo0:
        missing = [name for _, _, name, _ in lo0 if ("inet", name) not in device.filters]
        items["FRR-MGMT-013"] = [
            item("lo0 filter",
                 f"lo0 applies filter {', '.join(missing)}, which is not defined in this export, so the Routing "
                 "Engine is unprotected.", lo0[0][3])
        ] if missing and len(missing) == len(lo0) else []
    elif routing:
        lo0_line = next((u.line for u in device.units() if u.physical == "lo0"), None)
        items["FRR-MGMT-013"] = [item(
            "lo0 filter",
            "No firewall filter is applied as input on lo0 ('set interfaces lo0 unit 0 family inet filter input "
            "<filter>'), so nothing restricts which sources and protocols reach the Routing Engine. Junos's "
            "default DDoS-protection policers limit packet rates per protocol but do not filter by source.",
            lo0_line)]


# --------------------------------------------------------------------------- #
# Services, accounts, logging, management crypto, AAA


_WEAK_SSH = {
    "ciphers": ("3des-cbc", "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour128", "arcfour256", "des-cbc"),
    "macs": ("hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-md5-etm@openssh.com", "hmac-md5-96-etm@openssh.com"),
    "key-exchange": ("dh-group1-sha1",),
}


def _services(device: JunosDevice, settings: HardeningSettings, item) -> None:
    items = settings.vendor_items

    # Source routing: not forwarded unless ``chassis source-route`` is set.
    items["FRR-SERVICE-007"] = []
    enabled = device.first("chassis", "source-route")
    if enabled is not None:
        items["FRR-SERVICE-007"].append(item(
            "IP source routing", "'chassis source-route' is configured, so the device forwards source-routed "
            "packets.", enabled.line))

    items["FRR-SERVICE-008"] = []
    for keyword, label in (("finger", "finger"),):
        statement = device.first("system", "services", keyword)
        if statement is not None:
            items["FRR-SERVICE-008"].append(item(label, f"'system services {keyword}' is configured.", statement.line))

    # Root password: Junos's only device-wide privileged credential.
    root = device.first("system", "root-authentication", "encrypted-password")
    if root is not None:
        value = root.tokens[3] if len(root.tokens) > 3 else ""
        items["FRR-AUTH-013"] = []
        if value.startswith("$1$"):
            items["FRR-AUTH-013"].append(item(
                "root password", "The root password is stored as MD5-crypt ($1$). Junos writes SHA-512 ($6$) "
                "when the password is set with 'root-authentication plain-text-password' on a current release.",
                root.line))
        elif value and not value.startswith("$"):
            items["FRR-AUTH-013"].append(item(
                "root password", "The root password is stored as a legacy DES-crypt hash.", root.line))
    elif device.has("system", "root-authentication"):
        items["FRR-AUTH-013"] = []

    # Log records: Junos stamps every syslog record with the date, time and
    # host name; nothing in the configuration can remove them.
    if device.has("system", "syslog", "host"):
        items["FRR-LOG-006"] = []

    # SSH protocol version and algorithms.
    for s in device.find("system", "services", "ssh"):
        low = s.low
        if len(low) > 4 and low[3] == "protocol-version" and "v1" in low[4:]:
            settings.weak_admin_crypto.append(item(
                "admin SSH", "'system services ssh protocol-version' allows SSH protocol version 1.", s.line))
        elif len(low) > 4 and low[3] in _WEAK_SSH:
            weak = [v for v in low[4:] if v in _WEAK_SSH[low[3]]]
            if weak:
                settings.weak_admin_crypto.append(item(
                    f"admin SSH {low[3]}", f"The SSH server offers weak {low[3]}: {', '.join(weak)}.", s.line))

    # TACACS+ command accounting.
    tacacs = device.first("system", "tacplus-server")
    if tacacs is not None:
        accounting = device.find("system", "accounting")
        events = {v for s in accounting if len(s.low) > 3 and s.low[2] == "events" for v in s.low[3:]}
        destination = any(len(s.low) > 3 and s.low[2] == "destination" for s in accounting)
        if "interactive-commands" not in events or not destination:
            settings.aaa_accounting.append(item(
                "command accounting",
                "TACACS+ is configured but 'system accounting' does not send 'interactive-commands' events to an "
                "accounting destination, so the commands administrators run are not recorded centrally.",
                tacacs.line))


__all__ = ["read_junos"]
