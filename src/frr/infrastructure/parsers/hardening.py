"""Device-protection and management-plane settings, read per vendor.

The CIS benchmarks and the DISA firewall SRG ask about settings the vendor
parsers never needed: whether the internet-facing interface verifies source
addresses, whether it is under DoS protection, which TLS versions the admin
GUI accepts, whether routing adjacencies are authenticated, whether TACACS+
records the commands an administrator runs. Each is read here from the raw
export, with the line it came from, into ``HardeningSettings`` -- so the checks
stay vendor-neutral and every finding can quote its line.

Only what a vendor's export actually states is read. A vendor this module does
not read leaves the ``*_assessed`` flags false and the lists empty, and the
checks say nothing rather than guess.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
    HardeningItem,
    HardeningSettings,
    ParsedFirewallInventory,
)


def attach_hardening(inventory: ParsedFirewallInventory, config_text: str) -> ParsedFirewallInventory:
    reader = _READERS.get(inventory.vendor)
    if reader is None or not inventory.contexts:
        return inventory
    settings = reader(config_text, inventory.contexts)
    for context in inventory.contexts:
        context.hardening = settings
    return inventory


# --------------------------------------------------------------------------- #
# Shared helpers


def _default_route_interfaces(contexts: list[CommonFirewallModel]) -> set[str]:
    """Interfaces the default route leaves by.

    A route that names only a next hop -- PAN-OS writes most default routes
    that way -- is placed on the interface whose subnet holds the next hop.
    """
    import ipaddress

    egress: set[str] = set()
    for context in contexts:
        subnets = []
        for interface in context.interfaces:
            for prefix in interface.network_prefixes:
                try:
                    subnets.append((ipaddress.ip_network(prefix, strict=False), interface.name))
                except ValueError:
                    continue
        for route in context.routes:
            destination = str(route.destination or "").strip().lower()
            if not destination.startswith(("0.0.0.0/0", "0.0.0.0 0.0.0.0", "default")):
                continue
            if route.interface:
                egress.add(str(route.interface).strip().strip('"').lower())
                continue
            try:
                hop = ipaddress.ip_address(str(route.gateway or "").split()[0])
            except (ValueError, IndexError):
                continue
            egress.update(name.lower() for network, name in subnets if hop in network)
    return egress


def _is_public(address: str | None) -> bool:
    """Does the interface address sit on the public internet?

    Being typed WAN or carrying the default route is not enough: on an
    internal segmentation firewall `wan2` or `outside` leads to a private core,
    and treating it as the internet reported thousands of ordinary rules as
    accepting spoofed traffic. A public address is the signal that holds.
    """
    import ipaddress

    text = str(address or "").strip().split()
    if not text:
        return False
    try:
        ip = ipaddress.ip_interface(text[0]).ip
    except ValueError:
        return False
    return ip.is_global


def _item(subject: str, detail: str, number: int | None, lines: list[str]) -> HardeningItem:
    return HardeningItem(
        subject=subject,
        detail=detail,
        line_number=number,
        line=lines[number - 1].strip() if number and number <= len(lines) else None,
    )


# --------------------------------------------------------------------------- #
# FortiOS


@dataclass
class _Block:
    """One ``edit`` entry, or a ``config`` section, with its line numbers."""

    name: str
    start: int
    settings: dict[str, tuple[str, int]] = field(default_factory=dict)
    children: dict[str, list["_Block"]] = field(default_factory=dict)
    header_lines: dict[str, int] = field(default_factory=dict)


def _fortios_sections(lines: list[str], header: str) -> list[_Block]:
    """Every top-level-or-nested ``config <header>`` section in the export.

    A VDOM export repeats a section once per VDOM, so all occurrences are
    returned. Each is a ``_Block`` whose ``children[""]`` holds its edits.
    """
    sections: list[_Block] = []
    target = f"config {header}".lower()
    for index, raw in enumerate(lines):
        if raw.strip().lower() == target:
            section, _ = _fortios_parse(lines, index + 1, header, index + 1)
            sections.append(section)
    return sections


def _fortios_parse(lines: list[str], index: int, name: str, start: int) -> tuple[_Block, int]:
    """Parse from ``index`` until the matching ``end`` (or ``next``)."""
    block = _Block(name=name, start=start)
    while index < len(lines):
        text = lines[index].strip()
        lowered = text.lower()
        number = index + 1
        if lowered in {"end", "next"}:
            return block, index + 1
        if lowered.startswith("edit "):
            child, index = _fortios_parse(lines, index + 1, text[5:].strip().strip('"'), number)
            block.children.setdefault("", []).append(child)
            continue
        if lowered.startswith("config "):
            sub = lowered[7:].strip()
            block.header_lines[sub] = number
            child, index = _fortios_parse(lines, index + 1, sub, number)
            block.children.setdefault(sub, []).append(child)
            continue
        if lowered.startswith(("set ", "unset ")):
            parts = text.split(None, 2)
            if len(parts) >= 2:
                block.settings[parts[1].lower()] = (parts[2] if len(parts) > 2 else "", number)
        index += 1
    return block, index


def _unquote_all(value: str) -> list[str]:
    return [token.strip('"') for token in re.findall(r'"[^"]*"|\S+', value)]


_WEAK_TLS = {"sslv3", "tlsv1-0", "tlsv1-1", "tlsv1.0", "tlsv1.1", "tls1-0", "tls1-1"}


def _read_fortios(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    lines = config_text.splitlines()
    settings = HardeningSettings(spoofing_assessed=True, dos_assessed=True)
    egress = _default_route_interfaces(contexts)

    # Internet-facing interfaces: role WAN, or carrying the default route --
    # but never a tunnel: an IPsec or SSL-VPN interface with the default
    # route leaves over another site, and `src-check disable` is normal there.
    interfaces: dict[str, _Block] = {}
    internet: list[_Block] = []
    for section in _fortios_sections(lines, "system interface"):
        for block in section.children.get("", []):
            interfaces[block.name] = block
            kind = block.settings.get("type", ("physical", 0))[0].lower()
            if kind in {"tunnel", "loopback", "ssl"}:
                continue
            role = block.settings.get("role", ("", 0))[0].lower()
            mode = block.settings.get("mode", ("static", 0))[0].lower()
            addressed = _is_public(block.settings.get("ip", ("", 0))[0]) or mode in {"dhcp", "pppoe"}
            if (role == "wan" or block.name.lower() in egress) and addressed:
                internet.append(block)
    zone_members: dict[str, list[str]] = {}
    for section in _fortios_sections(lines, "system zone"):
        for zone in section.children.get("", []):
            members = _unquote_all(zone.settings.get("interface", ("", 0))[0])
            zone_members[zone.name] = members
            if zone.settings.get("intrazone", ("deny", 0))[0].lower() == "allow":
                settings.intrazone.append(
                    _item(
                        zone.name,
                        f"Zone '{zone.name}' is set to 'intrazone allow': traffic between its "
                        f"{len(members)} member interface(s) passes without a policy.",
                        zone.settings["intrazone"][1],
                        lines,
                    )
                )
    names = {block.name for block in internet}
    settings.internet_zones = sorted(
        names | {zone for zone, members in zone_members.items() if names & set(members)}
    )

    for block in internet:
        value, number = block.settings.get("src-check", ("enable", 0))
        if value.lower() == "disable":
            settings.spoofing.append(
                _item(
                    block.name,
                    f"Internet-facing interface '{block.name}' has 'src-check disable': reverse-path "
                    "(anti-spoofing) checking is off, so packets with forged source addresses are accepted.",
                    number,
                    lines,
                )
            )

    for section in _fortios_sections(lines, "system global"):
        versions, number = section.settings.get("admin-https-ssl-versions", ("", 0))
        weak = [version for version in _unquote_all(versions) if version.lower() in _WEAK_TLS]
        if weak:
            settings.weak_admin_crypto.append(
                _item("admin HTTPS", f"The administration GUI accepts {', '.join(weak)}.", number, lines)
            )
        value, number = section.settings.get("strong-crypto", ("enable", 0))
        if value.lower() == "disable":
            settings.weak_admin_crypto.append(
                _item(
                    "strong-crypto",
                    "'strong-crypto disable' lets management HTTPS and SSH negotiate weak ciphers.",
                    number,
                    lines,
                )
            )
        value, number = section.settings.get("admin-ssh-v1", ("disable", 0))
        if value.lower() == "enable":
            settings.weak_admin_crypto.append(
                _item("admin SSH", "SSH protocol version 1 is enabled for administration.", number, lines)
            )

    # DoS: an enabled DoS policy naming the interface (or `any`) protects it.
    protected: set[str] = set()
    for header in ("firewall DoS-policy", "firewall dos-policy"):
        for section in _fortios_sections(lines, header):
            for policy in section.children.get("", []):
                if policy.settings.get("status", ("enable", 0))[0].lower() == "disable":
                    continue
                protected |= {name.lower() for name in _unquote_all(policy.settings.get("interface", ("", 0))[0])}
    if "any" not in protected:
        for block in internet:
            if block.name.lower() not in protected:
                settings.dos.append(
                    _item(
                        block.name,
                        f"No enabled DoS policy covers internet-facing interface '{block.name}', so SYN, "
                        "UDP and ICMP floods and port scans reach it without a threshold.",
                        block.start,
                        lines,
                    )
                )

    for section in _fortios_sections(lines, "router ospf"):
        areas = section.children.get("area", [])
        networks = section.children.get("network", [])
        area_edits = [area for group in areas for area in group.children.get("", [])]
        network_edits = [net for group in networks for net in group.children.get("", [])]
        if not network_edits:
            continue
        interface_edits = [
            item for group in section.children.get("ospf-interface", []) for item in group.children.get("", [])
        ]
        authenticated = any(
            item.settings.get("authentication", ("none", 0))[0].lower() not in {"none", ""}
            for item in [*area_edits, *interface_edits]
        )
        if not authenticated:
            settings.routing_auth.append(
                _item(
                    "OSPF",
                    f"OSPF runs on {len(network_edits)} network(s) with no area or interface "
                    "authentication, so any host on those segments can form an adjacency and inject routes.",
                    section.start,
                    lines,
                )
            )
    for section in _fortios_sections(lines, "router bgp"):
        for group in section.children.get("neighbor", []):
            for neighbor in group.children.get("", []):
                if "password" not in neighbor.settings:
                    settings.routing_auth.append(
                        _item(
                            f"BGP neighbor {neighbor.name}",
                            f"BGP neighbor {neighbor.name} has no TCP MD5 password, so the session "
                            "can be spoofed or reset by a third party. If it runs inside an IPsec tunnel, the "
                            "tunnel authenticates the peer; record that as the compensating control.",
                            neighbor.start,
                            lines,
                        )
                    )
    return settings


# --------------------------------------------------------------------------- #
# Cisco ASA / FTD (ASA syntax)

_ASA_INTERFACE = re.compile(r"^interface\s+(\S+)", re.IGNORECASE)
#: Interface names an operator gives the internet side. Security level 0 is
#: not used: Firepower sets it on every interface, internal ones included.
_ASA_UNTRUSTED_NAME = re.compile(r"(^|[-_.])(outside|internet|wan|isp\d*|untrust\w*)($|[-_.\d])", re.IGNORECASE)


def _read_asa(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    lines = config_text.splitlines()
    settings = HardeningSettings(spoofing_assessed=True, dos_assessed=True, aaa_assessed=True)
    lowered = [line.strip().lower() for line in lines]

    # nameif -> (security level, nameif line)
    nameifs: dict[str, tuple[int | None, int]] = {}
    addressed: set[str] = set()
    current_nameif: str | None = None
    pending_address: str | None = None
    for number, text in enumerate(lowered, start=1):
        if _ASA_INTERFACE.match(text):
            current_nameif, pending_address = None, None
            continue
        if lines[number - 1][:1] not in {" ", "\t"}:
            current_nameif, pending_address = None, None
            continue
        if text.startswith("ip address "):
            value = text.split()[2] if len(text.split()) > 2 else ""
            public = _is_public(value) or value in {"dhcp", "pppoe"}
            if current_nameif and public:
                addressed.add(current_nameif)
            elif public:
                pending_address = value
        if text.startswith("nameif "):
            current_nameif = text.split()[1]
            nameifs[current_nameif] = (None, number)
            if pending_address:
                addressed.add(current_nameif)
        elif text.startswith("security-level ") and current_nameif:
            level = text.split()[1]
            nameifs[current_nameif] = (int(level) if level.isdigit() else None, nameifs[current_nameif][1])
    egress = set()
    for text in lowered:
        match = re.match(r"^route\s+(\S+)\s+0\.0\.0\.0\s+0\.0\.0\.0\s", text)
        if match:
            egress.add(match.group(1))
    internet = [
        name for name in nameifs
        if (name in egress or _ASA_UNTRUSTED_NAME.search(name)) and name in addressed
    ]
    settings.internet_zones = sorted(internet)

    verified = {
        match.group(1)
        for text in lowered
        if (match := re.match(r"^ip verify reverse-path interface\s+(\S+)", text))
    }
    for name in internet:
        if name not in verified:
            settings.spoofing.append(
                _item(
                    name,
                    f"Internet-facing interface '{name}' has no 'ip verify reverse-path interface {name}', "
                    "so packets with forged source addresses are not dropped (Unicast RPF is off).",
                    nameifs[name][1],
                    lines,
                )
            )

    for number, text in enumerate(lowered, start=1):
        if text == "ssh version 1":
            settings.weak_admin_crypto.append(
                _item("admin SSH", "SSH protocol version 1 is enabled for administration.", number, lines)
            )
        match = re.match(r"^ssl server-version\s+(\S+)", text)
        if match and match.group(1) in {"sslv3", "tlsv1", "tlsv1.1", "any"}:
            settings.weak_admin_crypto.append(
                _item(
                    "admin HTTPS",
                    f"'ssl server-version {match.group(1)}' lets ASDM / HTTPS management negotiate "
                    "below TLS 1.2.",
                    number,
                    lines,
                )
            )

    if internet and not any(text.startswith("threat-detection statistics tcp-intercept") for text in lowered):
        first = nameifs[internet[0]][1]
        settings.dos.append(
            _item(
                "threat-detection",
                "No 'threat-detection statistics tcp-intercept': SYN-flood (TCP intercept) statistics and "
                "rate thresholds are not enabled for the internet-facing interface(s) "
                f"{', '.join(internet)}.",
                first,
                lines,
            )
        )

    # Routing authentication.
    ospf_start = next((n for n, t in enumerate(lowered, start=1) if t.startswith("router ospf ")), None)
    if ospf_start and any(t.startswith("network ") for t in lowered[ospf_start:ospf_start + 40]):
        authenticated = any(
            re.match(r"^area\s+\S+\s+authentication", t) or t.startswith(("ospf authentication", "ospf message-digest-key"))
            for t in lowered
        )
        if not authenticated:
            settings.routing_auth.append(
                _item(
                    "OSPF",
                    "OSPF is enabled with no area or interface authentication, so any host on those "
                    "segments can form an adjacency and inject routes.",
                    ospf_start,
                    lines,
                )
            )
    neighbors: dict[str, int] = {}
    with_password: set[str] = set()
    for number, text in enumerate(lowered, start=1):
        match = re.match(r"^neighbor\s+(\S+)\s+remote-as\s", text)
        if match:
            neighbors.setdefault(match.group(1), number)
        match = re.match(r"^neighbor\s+(\S+)\s+password\s", text)
        if match:
            with_password.add(match.group(1))
    for neighbor, number in neighbors.items():
        if neighbor not in with_password:
            settings.routing_auth.append(
                _item(
                    f"BGP neighbor {neighbor}",
                    f"BGP neighbor {neighbor} has no TCP MD5 password, so the session can be spoofed "
                    "or reset by a third party. If it runs inside an IPsec tunnel, the tunnel authenticates "
                    "the peer; record that as the compensating control.",
                    number,
                    lines,
                )
            )

    # Command accounting and authorization -- only meaningful once TACACS+ is
    # in use; without it FRR-AAA-001 already reports the missing server.
    tacacs = next(
        (n for n, t in enumerate(lowered, start=1) if re.match(r"^aaa-server\s+\S+\s+protocol\s+tacacs\+", t)),
        None,
    )
    if tacacs:
        if not any(t.startswith("aaa accounting command") for t in lowered):
            settings.aaa_accounting.append(
                _item(
                    "command accounting",
                    "TACACS+ is configured but 'aaa accounting command' is not, so the commands an "
                    "administrator runs are not recorded on the AAA server.",
                    tacacs,
                    lines,
                )
            )
        if not any(t.startswith("aaa authorization command") for t in lowered):
            settings.aaa_accounting.append(
                _item(
                    "command authorization",
                    "TACACS+ is configured but 'aaa authorization command' is not, so every "
                    "authenticated administrator can run every command their privilege level allows "
                    "without a per-command check.",
                    tacacs,
                    lines,
                )
            )
    return settings


# --------------------------------------------------------------------------- #
# PAN-OS

_PAN_ZONE = re.compile(r'^\s*<entry name="([^"]+)"')


def _read_panos(config_text: str, contexts: list[CommonFirewallModel]) -> HardeningSettings:
    """PAN-OS: zones holding the default-route interface, and zone protection.

    Read line by line because the zone's line number is what a reader opens;
    the zone list sits under ``<zone>`` in each vsys.
    """
    lines = config_text.splitlines()
    settings = HardeningSettings(dos_assessed=True)
    egress = _default_route_interfaces(contexts)
    zones: list[tuple[str, int, set[str], bool, bool]] = []  # name, line, members, protected, tunnel-only
    depth_in_zone = False
    current: list | None = None
    zone_depth = 0
    for number, raw in enumerate(lines, start=1):
        text = raw.strip()
        if text == "<zone>":
            depth_in_zone, zone_depth = True, len(raw) - len(raw.lstrip())
            continue
        if depth_in_zone and text == "</zone>" and len(raw) - len(raw.lstrip()) == zone_depth:
            if current:
                zones.append(tuple(current))
            depth_in_zone, current = False, None
            continue
        if not depth_in_zone:
            continue
        indent = len(raw) - len(raw.lstrip())
        match = _PAN_ZONE.match(raw)
        if match and indent == zone_depth + 2:
            if current:
                zones.append(tuple(current))
            current = [match.group(1), number, set(), False, False]
            continue
        if current is None:
            continue
        member = re.match(r"^<member>([^<]+)</member>$", text)
        if member:
            current[2].add(member.group(1).lower())
        if text.startswith("<zone-protection-profile>"):
            current[3] = True
    objects = {obj.name.lower(): obj.value for context in contexts for obj in context.address_objects}
    public_interfaces = set()
    for context in contexts:
        for interface in context.interfaces:
            for value in [interface.ip_address, *interface.network_prefixes]:
                resolved = objects.get(str(value or "").lower(), value)
                if _is_public(resolved):
                    public_interfaces.add(interface.name.lower())
    for name, address in re.findall(r'<entry name="([^"]+)">\s*<layer3>\s*<ip>\s*<entry name="([^"]+)"', config_text):
        if _is_public(objects.get(address.lower(), address)):
            public_interfaces.add(name.lower())
    internet = [
        zone for zone in zones
        if zone[2] & egress & public_interfaces and not all(m.startswith("tunnel") for m in zone[2])
    ]
    settings.internet_zones = sorted(zone[0] for zone in internet)
    for name, number, members, protected, _ in internet:
        if not protected:
            settings.dos.append(
                _item(
                    name,
                    f"Zone '{name}' holds the default-route interface ({', '.join(sorted(members & egress))}) "
                    "and has no zone protection profile, so floods, reconnaissance scans and "
                    "packet-based attacks (including spoofed sources) are not filtered.",
                    number,
                    lines,
                )
            )
    return settings


_READERS = {
    FirewallVendor.FORTINET: _read_fortios,
    FirewallVendor.CISCO_ASA: _read_asa,
    FirewallVendor.PALO_ALTO: _read_panos,
}
