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
    FTD_OS_NAME,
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
    children: dict[str, list[_Block]] = field(default_factory=dict)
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
    _fortios_vendor_items(lines, contexts, settings)
    return settings


#: Weak floors for `ssl-min-proto-ver` (SSL-VPN).
_FORTIOS_WEAK_SSLVPN = {"tls1-0", "tls1-1", "sslv3"}
#: FortiGate-VM: no USB port, so USB auto-install does not apply.
_FORTIOS_VM = re.compile(r"FGVM|FortiGate-VM|FGT-?VM|FOSVM", re.IGNORECASE)


def _fortios_vendor_items(lines: list[str], contexts: list[CommonFirewallModel], settings: HardeningSettings) -> None:
    """Tier 2 FortiGate items: SSL-VPN TLS floor, HA monitoring, log transport, USB auto-install."""
    items = settings.vendor_items

    # FRR-VPN-004: SSL-VPN in use (a listening interface, not disabled) that accepts TLS < 1.2.
    items["FRR-VPN-004"] = []
    for section in _fortios_sections(lines, "vpn ssl settings"):
        if section.settings.get("status", ("enable", 0))[0].lower() == "disable":
            continue
        listening = _unquote_all(section.settings.get("source-interface", ("", 0))[0])
        if not listening:
            continue
        floor, number = section.settings.get("ssl-min-proto-ver", ("", 0))
        if floor.lower() in _FORTIOS_WEAK_SSLVPN:
            items["FRR-VPN-004"].append(
                _item(
                    "SSL-VPN",
                    f"SSL-VPN listens on {', '.join(listening)} and accepts '{floor}' "
                    "(below TLS 1.2), so remote-access sessions can be negotiated with deprecated protocols.",
                    number,
                    lines,
                )
            )

    # FRR-RESILIENCE-002: an HA cluster that monitors no interface.
    items["FRR-RESILIENCE-002"] = []
    for section in _fortios_sections(lines, "system ha"):
        mode = section.settings.get("mode", ("standalone", 0))[0].lower()
        if mode not in {"a-p", "a-a"}:
            continue
        if not _unquote_all(section.settings.get("monitor", ("", 0))[0]):
            items["FRR-RESILIENCE-002"].append(
                _item(
                    "HA monitor",
                    f"The HA cluster runs '{mode}' with no 'set monitor' interfaces, so losing a data "
                    "link on the primary does not trigger failover: traffic stops while the cluster stays healthy.",
                    section.settings.get("mode", ("", section.start))[1] or section.start,
                    lines,
                )
            )

    # FRR-LOG-005: logs leave the device unencrypted.
    items["FRR-LOG-005"] = []
    for header in ("log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting"):
        for section in _fortios_sections(lines, header):
            if section.settings.get("status", ("disable", 0))[0].lower() != "enable":
                continue
            server = section.settings.get("server", ("", 0))[0].strip('"')
            if not server:
                continue
            mode = section.settings.get("mode", ("udp", 0))[0].lower()
            cipher = section.settings.get("enc-algorithm", ("disable", 0))[0].lower()
            if mode == "reliable" and cipher in {"high", "high-medium"}:
                continue
            transport = "over UDP" if mode == "udp" else f"in '{mode}' mode"
            items["FRR-LOG-005"].append(
                _item(
                    f"syslog {server}",
                    f"Logs are sent to {server} {transport} without TLS (enc-algorithm {cipher}), so they "
                    "can be read or altered on the way to the log server.",
                    section.settings.get("server", ("", section.start))[1] or section.start,
                    lines,
                )
            )
    for section in _fortios_sections(lines, "log fortianalyzer setting"):
        if section.settings.get("status", ("disable", 0))[0].lower() != "enable":
            continue
        cipher, number = section.settings.get("enc-algorithm", ("high", 0))
        if cipher.lower() in {"low", "disable"}:
            items["FRR-LOG-005"].append(
                _item(
                    "FortiAnalyzer",
                    f"Logs to FortiAnalyzer use 'enc-algorithm {cipher}', so the log channel is weakly "
                    "encrypted or not encrypted.",
                    number,
                    lines,
                )
            )

    # FRR-SERVICE-004: USB auto-install (default on). Not on a VM, which has no USB port.
    header = lines[0] if lines else ""
    if any(_FORTIOS_VM.search(text or "") for text in [header, *(c.device_type for c in contexts)]):
        return
    items["FRR-SERVICE-004"] = []
    sections = _fortios_sections(lines, "system auto-install")
    if not sections:
        if _fortios_sections(lines, "system global"):
            items["FRR-SERVICE-004"].append(
                _item(
                    "USB auto-install",
                    "The export has no 'config system auto-install'. FortiOS enables USB auto-install of "
                    "configuration and firmware by default, so anyone with physical access can load their own "
                    "configuration or image from a USB key at boot.",
                    None,
                    lines,
                )
            )
        return
    for section in sections:
        enabled = [
            (key, section.settings.get(key, ("enable", section.start))[1] or section.start)
            for key in ("auto-install-config", "auto-install-image")
            if section.settings.get(key, ("enable", 0))[0].lower() != "disable"
        ]
        if enabled:
            items["FRR-SERVICE-004"].append(
                _item(
                    "USB auto-install",
                    f"{' and '.join(key for key, _ in enabled)} enabled: a USB key inserted at boot can "
                    "replace the configuration or firmware without logging in.",
                    enabled[0][1],
                    lines,
                )
            )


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
    # A shut-down interface passes no traffic; `outside` left shut on an FTD
    # whose real uplink is a sub-interface was reported as unprotected.
    shut: set[str] = set()
    block_shut = False
    for number, text in enumerate(lowered, start=1):
        if _ASA_INTERFACE.match(text):
            current_nameif, pending_address, block_shut = None, None, False
            continue
        if lines[number - 1][:1] not in {" ", "\t"}:
            current_nameif, pending_address, block_shut = None, None, False
            continue
        if text == "shutdown":
            block_shut = True
            if current_nameif:
                shut.add(current_nameif)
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
            if block_shut:
                shut.add(current_nameif)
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
        if (name in egress or _ASA_UNTRUSTED_NAME.search(name)) and name in addressed and name not in shut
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
        dos_item = _item(
            "threat-detection",
            "No 'threat-detection statistics tcp-intercept': SYN-flood (TCP intercept) statistics and "
            "rate thresholds are not enabled for the internet-facing interface(s) "
            f"{', '.join(internet)}.",
            first,
            lines,
        )
        # The id keeps "threat-detection"; the title names the interface.
        dos_item.label = ", ".join(internet)
        settings.dos.append(dos_item)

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
    if not any(context.os_name == FTD_OS_NAME for context in contexts):
        _asa_vendor_items(lines, lowered, internet, nameifs, settings)
    return settings


def _asa_vendor_items(
    lines: list[str],
    lowered: list[str],
    internet: list[str],
    nameifs: dict[str, tuple[int | None, int]],
    settings: HardeningSettings,
) -> None:
    """Tier 2 ASA items. Not read for Firepower: FMC sets these platform-wide, outside the export."""
    items = settings.vendor_items
    present = set(lowered)

    items["FRR-AUTH-011"] = []
    if "no service password-recovery" not in present:
        items["FRR-AUTH-011"].append(
            _item(
                "password recovery",
                "'no service password-recovery' is not configured, so anyone at the console during boot "
                "can reset the passwords and read the configuration.",
                None,
                lines,
            )
        )

    items["FRR-AUTH-012"] = []
    if "password encryption aes" not in present:
        items["FRR-AUTH-012"].append(
            _item(
                "master passphrase",
                "'password encryption aes' is not configured, so stored secrets (VPN pre-shared keys, "
                "AAA server keys) are kept with reversible type-7-style obfuscation instead of AES.",
                None,
                lines,
            )
        )

    items["FRR-SERVICE-005"] = []
    for number, text in enumerate(lowered, start=1):
        if text == "no dns-guard":
            items["FRR-SERVICE-005"].append(
                _item(
                    "DNS guard",
                    "'no dns-guard' turns off DNS response checking, so unsolicited or repeated DNS "
                    "responses are passed (DNS cache poisoning and amplification).",
                    number,
                    lines,
                )
            )

    noproxyarp = {match.group(1) for text in lowered if (match := re.match(r"^sysopt noproxyarp\s+(\S+)", text))}
    items["FRR-INTF-004"] = [
        _item(
            name,
            f"Internet-facing interface '{name}' answers proxy ARP (no 'sysopt noproxyarp {name}'), so the "
            "firewall replies for addresses behind it on the outside segment.",
            nameifs[name][1],
            lines,
        )
        for name in internet
        if name not in noproxyarp
    ]

    items["FRR-MGMT-010"] = []
    for name in internet:
        statements = [
            (number, text)
            for number, text in enumerate(lowered, start=1)
            if text.startswith("icmp ") and text.split()[-1] == name
        ]
        if any(re.match(rf"^icmp deny any(\s+\S+)?\s+{re.escape(name)}$", text) for _, text in statements):
            continue
        permit = next((number for number, text in statements if text.startswith("icmp permit any")), None)
        detail = (
            f"'icmp permit any' on internet-facing interface '{name}' with no closing 'icmp deny any {name}'"
            if permit
            else f"No 'icmp' statement restricts internet-facing interface '{name}'"
        )
        items["FRR-MGMT-010"].append(
            _item(
                name,
                f"{detail}: the firewall itself answers ICMP from the internet (echo, mask and timestamp "
                "requests), which helps reconnaissance.",
                permit or nameifs[name][1],
                lines,
            )
        )

    items["FRR-LOG-006"] = []
    logging_on = next((n for n, t in enumerate(lowered, start=1) if t == "logging enable"), None)
    if logging_on:
        if "logging timestamp" not in present:
            items["FRR-LOG-006"].append(
                _item("timestamp", "'logging timestamp' is not set, so syslog messages carry no time of event.",
                      logging_on, lines)
            )
        if not any(text.startswith("logging device-id ") for text in lowered):
            items["FRR-LOG-006"].append(
                _item("device-id", "'logging device-id' is not set, so a log server receiving from several "
                      "firewalls cannot tell which one sent a message.", logging_on, lines)
            )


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
    _panos_vendor_items(lines, config_text, settings)
    return settings


def _panos_vendor_items(lines: list[str], config_text: str, settings: HardeningSettings) -> None:
    """Tier 2 PAN-OS items: management permitted IPs, content-update schedules.

    A Panorama-managed firewall may receive both from a template, which the
    local export does not show, so they are not asserted there.
    """
    if "<panorama>" in config_text and "<permitted-ip>" not in config_text:
        return
    items = settings.vendor_items
    system_line = next(
        (number for number, raw in enumerate(lines, start=1) if raw.strip() == "<deviceconfig>"), None
    )
    if system_line is None:
        return
    items["FRR-MGMT-011"] = []
    if "<permitted-ip>" not in config_text:
        items["FRR-MGMT-011"].append(
            _item(
                "permitted-ip",
                "The management interface has no permitted IP list (deviceconfig > system > permitted-ip), "
                "so the web UI, SSH and API answer any address that can reach it.",
                system_line,
                lines,
            )
        )
    items["FRR-SERVICE-006"] = []
    schedule = re.search(r"<update-schedule>(.*?)</update-schedule>", config_text, re.DOTALL)
    body = schedule.group(1) if schedule else ""
    missing = [
        label
        for tag, label in (("threats", "threat (applications and threats)"), ("anti-virus", "antivirus"), ("wildfire", "WildFire"))
        if not re.search(rf"<{tag}>\s*<recurring>", body)
    ]
    if missing:
        number = next(
            (n for n, raw in enumerate(lines, start=1) if raw.strip() == "<update-schedule>"), system_line
        )
        items["FRR-SERVICE-006"].append(
            _item(
                "content updates",
                f"No recurring update schedule for {', '.join(missing)} content, so signatures go stale "
                "unless someone installs them by hand.",
                number,
                lines,
            )
        )


from frr.infrastructure.parsers.arista_eos.hardening import read_arista  # noqa: E402
from frr.infrastructure.parsers.aruba.hardening import read_aruba  # noqa: E402
from frr.infrastructure.parsers.huawei_vrp.hardening import read_huawei  # noqa: E402
from frr.infrastructure.parsers.juniper_junos.hardening import read_junos  # noqa: E402
from frr.infrastructure.parsers.network_hardening import read_ios  # noqa: E402

_READERS = {
    FirewallVendor.CISCO_IOS: read_ios,
    FirewallVendor.ARISTA_EOS: read_arista,
    FirewallVendor.HUAWEI_VRP: read_huawei,
    FirewallVendor.ARUBA: read_aruba,
    FirewallVendor.JUNIPER_JUNOS: read_junos,
    FirewallVendor.FORTINET: _read_fortios,
    FirewallVendor.CISCO_ASA: _read_asa,
    FirewallVendor.PALO_ALTO: _read_panos,
}
