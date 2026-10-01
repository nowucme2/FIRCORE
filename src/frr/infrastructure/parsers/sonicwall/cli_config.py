"""SonicOSX 7 CLI export -- the indented block form of ``show current-config``.

SonicWall support was built for the ``.exp`` backup, which is base64 over a
URL-encoded ``key=value`` list.  An NSv 270 running SonicOSX 7.3.1 exports
something else entirely: a plain-text CLI configuration where every object is a
header line and an indented body.

    access-rule ipv4 from WAN to WAN action allow service name "SSH Management" ...
        name "Default Access Rule"
        source address any
        service name "SSH Management"
        destination address group "All X1 Management IP"
        enable
        logging

The file parsed before this module existed, which was the problem.  The older
reader looked at the ``access-rule`` header line alone and took the token after
each keyword, so ``destination address group "All X0 Management IP"`` became a
destination of ``address`` and ``service group Ping`` a service of ``group``;
the source came out as the zone; every rule read as not logging although all 66
carry ``logging``; and the 63 address objects, 94 address groups, 205 service
objects, 42 service groups, 13 NAT policies, 6 zones and 4 routes the file
declares were not read at all.  A review of that model is not wrong in a way a
reader can see -- it is a plausible report about a device that does not exist.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from frr.domain.common_model import (
    AaaSettings,
    AddressObject,
    CommonFirewallModel,
    FirewallVendor,
    Interface,
    LocalUser,
    LoggingSettings,
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    PasswordPolicy,
    Route,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
)


@dataclass
class _Block:
    """One configuration line, with whatever is indented under it."""

    header: str
    children: list[_Block] = field(default_factory=list)

    @property
    def keyword(self) -> str:
        return self.header.split()[0] if self.header.split() else ""

    def child(self, *prefixes: str) -> _Block | None:
        for block in self.children:
            if block.header.split() and block.header.split()[0] in prefixes:
                return block
        return None

    def value(self, key: str) -> str | None:
        """The remainder of the first direct child that starts with ``key``.

        A child written ``no <key> ...`` states the opposite and is never a
        value, so it is skipped rather than read as one -- ``no management
        snmp`` was being counted as SNMP management being on.
        """
        for block in self.children:
            if block.header == key:
                return ""
            if block.header.startswith(f"{key} "):
                return block.header[len(key) + 1 :].strip()
        return None

    def values(self, key: str) -> list[str]:
        out = []
        for block in self.children:
            if block.header == key:
                out.append("")
            elif block.header.startswith(f"{key} "):
                out.append(block.header[len(key) + 1 :].strip())
        return out

    def flag(self, key: str) -> bool:
        """``True`` only where the setting is stated positively."""
        return any(block.header == key or block.header.startswith(f"{key} ") for block in self.children)


def _parse(lines: list[str], index: int, indent: int) -> tuple[list[_Block], int]:
    blocks: list[_Block] = []
    while index < len(lines):
        raw = lines[index]
        if not raw.strip():
            index += 1
            continue
        width = len(raw) - len(raw.lstrip())
        if width < indent:
            break
        text = raw.strip()
        if text == "exit":
            index += 1
            continue
        following = index + 1
        while following < len(lines) and not lines[following].strip():
            following += 1
        deeper = (
            following < len(lines)
            and (len(lines[following]) - len(lines[following].lstrip())) > width
        )
        if deeper:
            children, index = _parse(lines, following, width + 1)
            blocks.append(_Block(text, children))
        else:
            blocks.append(_Block(text))
            index += 1
    return blocks, index


def parse_blocks(config_text: str) -> list[_Block]:
    blocks, _ = _parse(config_text.splitlines(), 0, 0)
    return blocks


def looks_like_cli(config_text: str) -> bool:
    """True for the SonicOSX CLI export, which the ``.exp`` reader cannot read."""
    head = config_text[:4000].lower()
    if re.search(r'^firmware-version\s+"sonicos', head, re.MULTILINE):
        return True
    return bool(re.search(r"^access-rule\s+ipv[46]\s+from\s+", config_text, re.MULTILINE))


_QUOTED = re.compile(r'"([^"]*)"')


def _unquote(text: str) -> str:
    match = _QUOTED.search(text)
    return match.group(1) if match else text.strip()


#: ``source address group "LAN Subnets"`` -> ``LAN Subnets``; ``service any``
#: -> ``any``.  The qualifier states where the value is defined, not what it is.
_QUALIFIERS = ("name", "group", "object", "domain")


def _endpoint(value: str | None) -> str:
    if value is None:
        return "any"
    text = value.strip()
    for qualifier in _QUALIFIERS:
        if text.lower().startswith(f"{qualifier} "):
            return _unquote(text[len(qualifier) + 1 :])
    return _unquote(text) or "any"


def _rule_endpoint(block: _Block, *keys: str) -> str:
    for key in keys:
        value = block.value(key)
        if value is not None:
            return _endpoint(value)
    return "any"


#: SonicWall types its own zones.  ``untrusted`` is what it calls the WAN side,
#: and the exposure engine reads these words, so a rule leaving the estate is
#: rated as leaving the estate rather than as internal.
_ZONE_TYPES = {
    "untrusted": "WAN",
    "public": "DMZ",
    "encrypted": "VPN",
    "sslvpn": "VPN",
    "wireless": "WIFI",
    "trusted": "LAN",
    "management": "MGMT",
}

_ACTIONS = {"allow": "allow", "permit": "allow", "accept": "allow"}

#: ``TCP 80 80`` inside a service object: protocol then the port range.
_PROTOCOLS = {
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp",
    "icmpv6": "icmpv6",
    "igmp": "igmp",
    "gre": "gre",
    "esp": "esp",
    "ah": "ah",
    "ospf": "ospf",
    "ipcomp": "ipcomp",
    "6over4": "6over4",
}


def _address_value(block: _Block) -> str | None:
    host = block.value("host")
    if host:
        return host.strip()
    network = block.value("network")
    if network:
        parts = network.split()
        return f"{parts[0]} {parts[1]}" if len(parts) >= 2 else parts[0]
    spread = block.value("range")
    if spread:
        parts = spread.split()
        return f"{parts[0]}-{parts[1]}" if len(parts) >= 2 else parts[0]
    domain = block.value("domain") or block.value("fqdn")
    if domain:
        return domain.strip().strip('"')
    mac = block.value("mac")
    if mac:
        return mac.split()[0]
    return None


def _service_value(block: _Block) -> tuple[str, str | None]:
    for child in block.children:
        tokens = child.header.split()
        if not tokens:
            continue
        protocol = _PROTOCOLS.get(tokens[0].lower())
        if not protocol:
            continue
        ports = [token for token in tokens[1:] if token.isdigit()]
        if len(ports) >= 2 and ports[0] != ports[1]:
            return protocol, f"{ports[0]}-{ports[1]}"
        if ports:
            return protocol, ports[0]
        return protocol, None
    return "unknown", None


def _policies(blocks: list[_Block]) -> list[SecurityPolicy]:
    policies: list[SecurityPolicy] = []
    sequence = 0
    for block in blocks:
        if block.keyword != "access-rule" or not block.children:
            continue
        sequence += 1
        source_zone = (block.value("from") or "").strip()
        destination_zone = (block.value("to") or "").strip()
        action = (block.value("action") or "deny").split()[0].lower()
        name = _unquote(block.value("name") or "") if block.value("name") else ""
        if not name:
            name = f"{source_zone or 'any'}->{destination_zone or 'any'} rule {sequence}"
        service = _rule_endpoint(block, "service")
        policies.append(
            SecurityPolicy(
                id=f"sonicwall-rule-{sequence}",
                name=name,
                source_zones=[source_zone] if source_zone else [],
                destination_zones=[destination_zone] if destination_zone else [],
                sources=[_rule_endpoint(block, "source address")],
                destinations=[_rule_endpoint(block, "destination address")],
                services=[service],
                action=_ACTIONS.get(action, "deny"),
                # Every rule states this, positively or as ``no logging``.
                logging_enabled=block.flag("logging"),
                disabled=not block.flag("enable"),
                sequence=sequence,
                rulebase_name=f"{source_zone or 'any'}->{destination_zone or 'any'}",
                rulebase_derived=True,
                matched_identities=[
                    value
                    for value in (block.value("users included"),)
                    if value and value.strip().lower() not in {"all", "none"}
                ],
                raw=block.header,
            )
        )
    return policies


def _object_groups(blocks: list[_Block]) -> list[ObjectGroup]:
    groups: list[ObjectGroup] = []
    for block in blocks:
        if block.keyword == "address-group":
            members = [
                _unquote(child.header)
                for child in block.children
                if child.keyword in {"address-object", "address-group"}
            ]
            groups.append(ObjectGroup(name=_unquote(block.header), members=members, kind="address"))
        elif block.keyword == "service-group":
            members = [
                _unquote(child.header)
                for child in block.children
                if child.keyword in {"service-object", "service-group"}
            ]
            groups.append(ObjectGroup(name=_unquote(block.header), members=members, kind="service"))
    return groups


def _interfaces(blocks: list[_Block]) -> list[Interface]:
    interfaces: dict[str, Interface] = {}
    for block in blocks:
        if block.keyword != "interface" or not block.children:
            continue
        tokens = block.header.split()
        name = tokens[-1]
        assignment = block.child("ip-assignment")
        zone = None
        address = None
        if assignment is not None:
            # ``ip-assignment LAN static`` names the zone, and the address sits
            # under it as separate ``ip`` and ``netmask`` lines.
            parts = assignment.header.split()
            zone = parts[1] if len(parts) > 2 else None
            ip_value = (assignment.value("ip") or "").split()
            netmask = (assignment.value("netmask") or "").split()
            if ip_value:
                address = _interface_address(ip_value[0], netmask[0] if netmask else None)
        services = sorted(
            {
                value.split()[0].lower()
                for value in block.values("management")
                if value and not value.split()[0].endswith("-source")
            }
            - {"fqdn-assignment", "web"}
        )
        existing = interfaces.get(name)
        # ``no ip-assignment`` on a port nobody has wired up is an unused port,
        # not an interface missing its address: X2..X7 on this appliance.
        assigned = assignment is not None or bool(address) or bool(services)
        interfaces[name] = Interface(
            name=name,
            zone=zone or (existing.zone if existing else None),
            ip_address=address or (existing.ip_address if existing else None),
            network_prefixes=[address] if address else (existing.network_prefixes if existing else []),
            management_services=sorted(set(services) | set(existing.management_services if existing else [])),
            interface_type="physical",
            configured=assigned or bool(existing and existing.configured),
            enabled=assigned or bool(existing and existing.enabled),
        )
    return list(interfaces.values())


def _zones(blocks: list[_Block]) -> list[NetworkZone]:
    zones: list[NetworkZone] = []
    for block in blocks:
        if block.keyword != "zone" or not block.children:
            continue
        name = _unquote(block.header.split(maxsplit=1)[1]) if len(block.header.split()) > 1 else ""
        if not name:
            continue
        security = (block.value("security-type") or "").strip().lower()
        zones.append(
            NetworkZone(
                name=name,
                zone_type=_ZONE_TYPES.get(security, security.upper() or None),
                admin_services=sorted(
                    {
                        value.split()[0]
                        for value in block.values("auto-generate-access-rules")
                        if value
                    }
                ),
            )
        )
    return zones


def _translated(block: _Block, key: str) -> str | None:
    value = _rule_endpoint(block, key)
    return None if value.lower() in {"original", "any"} else value


def _nat_policies(blocks: list[_Block]) -> list[NatPolicy]:
    policies: list[NatPolicy] = []
    for index, block in enumerate(
        [block for block in blocks if block.keyword == "nat-policy" and block.children], start=1
    ):
        policies.append(
            NatPolicy(
                id=f"sonicwall-nat-{index}",
                name=_unquote(block.value("name") or "") or f"NAT policy {index}",
                source=_rule_endpoint(block, "source"),
                destination=_rule_endpoint(block, "destination"),
                # SonicOS writes ``original`` where a policy leaves the address
                # alone.  Most of the rows on a default appliance translate
                # nothing at all -- they exist to allow management traffic --
                # and recording ``original`` as a translated address made every
                # one of them a translation competing for the same endpoint.
                translated_source=_translated(block, "translated-source"),
                translated_destination=_translated(block, "translated-destination"),
            )
        )
    return policies


def _interface_address(address: str, netmask: str | None) -> str:
    """``192.168.168.168`` + ``255.255.255.0`` -> ``192.168.168.168/24``.

    The host part is kept: an interface finding names the address the device
    answers on, and the prefix is what places a rule on this segment.
    """
    if not netmask:
        return address
    try:
        return str(ipaddress.ip_interface(f"{address}/{netmask}"))
    except ValueError:
        return f"{address} {netmask}"


def _cidr(value: str) -> str:
    """``192.168.168.0 255.255.255.0`` -> ``192.168.168.0/24``.

    Longest-prefix lookup is how a route is matched to a rule, and a route
    recorded in mask form matches nothing.
    """
    parts = value.split()
    if len(parts) == 2:
        try:
            return str(ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False))
        except ValueError:
            return value
    return value


def _routes(blocks: list[_Block], addresses: dict[str, str]) -> list[Route]:
    routes: list[Route] = []
    for block in blocks:
        if block.keyword != "route-policy" or not block.children:
            continue
        destination = _rule_endpoint(block, "destination")
        # A route names an address object; the object holds the prefix, and a
        # route recorded by name matches no longest-prefix lookup.
        resolved = addresses.get(destination, destination)
        gateway = _endpoint(block.value("gateway"))
        routes.append(
            Route(
                destination="0.0.0.0/0" if resolved.lower() == "any" else _cidr(resolved),
                gateway=addresses.get(gateway, gateway) or None,
                interface=(block.value("interface") or "").strip() or None,
                metric=int(block.value("metric"))
                if (block.value("metric") or "").strip().isdigit()
                else None,
            )
        )
    return routes


def _password_policy(administration: _Block | None) -> PasswordPolicy:
    if administration is None:
        return PasswordPolicy()
    complexity = {
        value.split()[0]: value.split()[1]
        for value in administration.values("password complexity")
        if len(value.split()) >= 2 and value.split()[1].isdigit()
    }
    length = administration.value("password minimum-length")
    lockout = administration.value("user-lockout failures-rate")
    return PasswordPolicy(
        exported=True,
        minimum_length=int(length) if length and length.strip().isdigit() else None,
        minimum_uppercase=int(complexity["upper-case"]) if "upper-case" in complexity else None,
        minimum_lowercase=int(complexity["lower-case"]) if "lower-case" in complexity else None,
        minimum_numbers=int(complexity["digital"]) if "digital" in complexity else None,
        minimum_special=int(complexity["symbolic"]) if "symbolic" in complexity else None,
        lockout_threshold=int(lockout) if lockout and lockout.strip().isdigit() else None,
    )


def _management_services(interfaces: list[Interface], administration: _Block | None) -> list[str]:
    services = {service for interface in interfaces for service in interface.management_services}
    if administration is not None and administration.flag("web-management allow-http"):
        services.add("http")
    return sorted(services)


_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def _aaa(blocks: list[_Block], admin_name: str | None) -> AaaSettings:
    """RADIUS, LDAP and TACACS+ servers from the blocks named for them.

    No SonicOSX export in hand configures an external server, so the exact
    statement that carries the address is not confirmed.  The reading is kept
    deliberately narrow for that reason: a top-level block whose header names
    the protocol, and an address literal stated inside it on a line that is
    not negated.  That cannot mistake an unrelated address for a server, and a
    device with no such block keeps reporting FRR-AAA-001.
    """
    found: dict[str, set[str]] = {"radius": set(), "ldap": set(), "tacacs": set()}

    def addresses(block: _Block) -> set[str]:
        values = set() if block.header.startswith("no ") else set(_IPV4.findall(block.header))
        for child in block.children:
            values |= addresses(child)
        return values

    for block in blocks:
        words = block.header.lower().replace("+", "").split()[:2]
        for protocol in found:
            if any(word == protocol or word.startswith(f"{protocol}-") for word in words):
                found[protocol] |= addresses(block)
    return AaaSettings(
        radius_servers=sorted(found["radius"]),
        ldap_servers=sorted(found["ldap"]),
        tacacs_servers=sorted(found["tacacs"]),
        authentication_methods=["local"] if admin_name else [],
    )


def build_model(config_text: str, raw_hash: str) -> CommonFirewallModel:
    blocks = parse_blocks(config_text)
    by_keyword = {block.keyword: block for block in blocks if block.children}

    addresses: list[AddressObject] = []
    for block in blocks:
        if block.keyword != "address-object" or not block.children:
            continue
        name = _unquote(block.value("name") or "") or _unquote(block.header)
        value = _address_value(block)
        if name and value:
            addresses.append(AddressObject(name=name, value=value))

    services: list[ServiceObject] = []
    for block in blocks:
        if block.keyword != "service-object" or not block.children:
            continue
        name = _unquote(block.value("name") or "") or _unquote(block.header)
        protocol, port = _service_value(block)
        if name:
            services.append(ServiceObject(name=name, protocol=protocol, port=port))

    interfaces = _interfaces(blocks)
    zones = _zones(blocks)
    administration = by_keyword.get("administration")
    system = by_keyword.get("time")
    snmp_block = by_keyword.get("snmp")

    admin_name = (administration.value("admin name") if administration else None) or None
    idle = administration.value("idle-logout-time") if administration else None

    header = {
        key: _unquote(value)
        for key, value in re.findall(r'^(firmware-version|model|serial-number)\s+(.+)$', config_text, re.MULTILINE)
    }
    firmware = header.get("firmware-version", "")
    os_name, _, os_version = firmware.partition(" ")

    return CommonFirewallModel(
        vendor=FirewallVendor.SONICWALL,
        raw_config_hash=raw_hash,
        device_name=(administration.value("firewall-name") if administration else None) or None,
        device_type=f"SonicWall {header.get('model', '').strip()}".strip(),
        os_name=os_name or "SonicOS",
        os_version=os_version.strip() or None,
        context_name=(administration.value("firewall-name") if administration else None) or None,
        context_type="device",
        interfaces=interfaces,
        zones=sorted({zone.name for zone in zones}),
        zone_details=zones,
        address_objects=addresses,
        object_groups=_object_groups(blocks),
        service_objects=services,
        security_policies=_policies(blocks),
        nat_policies=_nat_policies(blocks),
        routes=_routes(blocks, {address.name: address.value for address in addresses}),
        local_users=(
            [LocalUser(name=admin_name, authentication="local", password_set=True, privilege="admin")]
            if admin_name
            else []
        ),
        management_services=_management_services(interfaces, administration),
        management_access=ManagementAccess(),
        system_settings=SystemSettings(
            hostname=(administration.value("firewall-name") if administration else None) or None,
            admin_timeout_minutes=int(idle) if idle and idle.strip().isdigit() else None,
            password_policy_settings=_password_policy(administration),
        ),
        snmp=SnmpSettings(
            # ``no enable`` is how the block states that SNMP is off, and the
            # older reader counted the word `snmp` on a negated line as the
            # service being on.
            enabled=bool(snmp_block and snmp_block.flag("enable")),
            versions=["v3"] if snmp_block and snmp_block.flag("snmp3 engine-id") else [],
            communities=[
                value
                for value in ((snmp_block.value("get-community-name") if snmp_block else None),)
                if value
            ],
            views=[value.split()[0] for value in (snmp_block.values("view") if snmp_block else [])],
        ),
        ntp=NtpSettings(
            enabled=bool(system and system.flag("use-ntp")),
            servers=[
                _unquote(value) for value in (system.values("ntp-server") if system else []) if value
            ],
            # The platform's own NTP sources are used unless the device is told
            # to use only custom ones, and the export states neither server
            # authentication nor the built-in server addresses.
            server_authentication_exported=False,
        ),
        aaa=_aaa(blocks, admin_name),
        logging=LoggingSettings(
            # SonicOSX writes syslog *servers* as their own blocks; a `log
            # syslog` block alone states the format, not a destination.
            enabled=any(block.header.startswith("log syslog-server") for block in blocks),
            destinations=[
                block.header.split(maxsplit=1)[1]
                for block in blocks
                if block.header.startswith("log syslog-server") and len(block.header.split()) > 1
            ],
        ),
    )
