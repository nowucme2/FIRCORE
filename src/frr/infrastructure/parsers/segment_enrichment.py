import ipaddress
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable

from frr.domain.common_model import (
    AddressObject,
    CommonFirewallModel,
    FirewallVendor,
    Interface,
    NatPolicy,
    ObjectGroup,
    ParsedFirewallInventory,
)


def enrich_segments(inventory: ParsedFirewallInventory, text: str) -> ParsedFirewallInventory:
    for model in inventory.contexts:
        _object_groups(model, text, inventory.vendor)
        _nat_policies(model, text, inventory.vendor)
        if inventory.vendor in {
            FirewallVendor.CISCO_ASA,
            FirewallVendor.CISCO_IOS,
            FirewallVendor.FORTINET,
        }:
            continue
        if inventory.vendor == FirewallVendor.PALO_ALTO:
            _set_style(model, text, "palo")
        elif inventory.vendor == FirewallVendor.JUNIPER_SRX:
            _set_style(model, text, "juniper")
        elif inventory.vendor in {FirewallVendor.CHECK_POINT, FirewallVendor.CISCO_FIREPOWER, FirewallVendor.SONICWALL}:
            _line_interfaces(model, text)
        elif inventory.vendor == FirewallVendor.SOPHOS:
            _xml_interfaces(model, text)
        elif inventory.vendor in {FirewallVendor.PFSENSE, FirewallVendor.OPNSENSE}:
            _line_interfaces(model, text)
            _pf_xml(model, text)
            _pf_bindings(model)
        _policy_scope(model)
    return inventory


def _set_style(model: CommonFirewallModel, text: str, vendor: str) -> None:
    found: dict[str, Interface] = {}
    for line in text.splitlines():
        if vendor == "palo":
            match = re.search(r"\bunits?\s+(\S+)", line, re.I)
            if not match:
                continue
            name = match.group(1)
            parent = name.rsplit(".", 1)[0] if "." in name else None
            tail = line
        else:
            match = re.search(r"set interfaces (\S+) unit (\d+) (.*)", line, re.I)
            if not match:
                continue
            parent, unit, tail = match.groups()
            name = f"{parent}.{unit}"
        item = found.setdefault(name, Interface(name=name, parent_interface=parent, interface_type="vlan"))
        vlan = re.search(r"\b(?:tag|vlan-id)\s+(\d+)", tail, re.I)
        address = re.search(r"\b(?:ip|address)\s+(\d+\.\d+\.\d+\.\d+/\d+)", tail, re.I)
        if vlan:
            item.vlan_id = int(vlan.group(1))
        if address:
            item.ip_address = address.group(1)
            item.network_prefixes = _prefixes(item.ip_address)
    for line in text.splitlines():
        if vendor == "palo":
            zone = re.search(r"\bzone\s+(\S+).*?\blayer3\s+(\S+)", line, re.I)
        else:
            zone = re.search(r"set security zones security-zone (\S+) interfaces (\S+)", line, re.I)
        if zone and zone.group(2) in found:
            found[zone.group(2)].zone = zone.group(1)
    _merge(model, found.values())


def _line_interfaces(model: CommonFirewallModel, text: str) -> None:
    found: dict[str, Interface] = {}
    current: Interface | None = None
    for raw in text.splitlines():
        line = raw.strip()
        header = re.match(r"(?:set\s+)?interface\s+(\S+)(?:\s+vlan\s+(\d+))?", line, re.I)
        if header:
            name = header.group(1)
            current = found.setdefault(name, Interface(name=name))
            if header.group(2):
                current.vlan_id = int(header.group(2))
            if "." in name:
                current.parent_interface = name.rsplit(".", 1)[0]
                current.interface_type = "vlan"
            continue
        if current is None:
            continue
        vlan = re.match(r"(?:vlan(?:-id)?|tag)\s+(\d+)", line, re.I)
        zone = re.match(r"(?:security-zone|zone|nameif)\s+(\S+)", line, re.I)
        address = re.match(r"(?:ip-address|ip address|ipv4-address)\s+(\d+\.\d+\.\d+\.\d+)(?:/(\d+)|\s+(\d+\.\d+\.\d+\.\d+))?", line, re.I)
        if vlan:
            current.vlan_id = int(vlan.group(1))
            current.interface_type = "vlan"
        elif zone:
            current.zone = zone.group(1)
        elif address:
            ip, prefix, mask = address.groups()
            current.ip_address = f"{ip}/{prefix}" if prefix else str(ipaddress.ip_interface(f"{ip}/{mask}")) if mask else ip
            current.network_prefixes = _prefixes(current.ip_address)
    _merge(model, found.values())


def _xml_interfaces(model: CommonFirewallModel, text: str) -> None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    found = []
    for node in root.iter():
        values = {_tag(child.tag): (child.text or "").strip() for child in node}
        vlan = values.get("vlanid") or values.get("vlan") or values.get("tag")
        name = values.get("name") or values.get("interfacename")
        if not vlan or not vlan.isdigit() or not name:
            continue
        address = values.get("ipaddress") or values.get("ipv4address")
        found.append(Interface(name=name, zone=values.get("networkzone") or values.get("zone"), ip_address=address, parent_interface=values.get("parentinterface") or values.get("interface"), interface_type="vlan", vlan_id=int(vlan), network_prefixes=_prefixes(address)))
    _merge(model, found)


def _pf_xml(model: CommonFirewallModel, text: str) -> None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    found = []
    for node in root.findall(".//vlans/vlan"):
        parent, vlan = node.findtext("if"), node.findtext("tag")
        if parent and vlan and vlan.isdigit():
            found.append(Interface(name=f"{parent}.{vlan}", parent_interface=parent, interface_type="vlan", vlan_id=int(vlan)))
    _merge(model, found)


def _policy_scope(model: CommonFirewallModel) -> None:
    for sequence, policy in enumerate(model.security_policies, 1):
        raw = policy.raw or ""
        source = re.search(r"\b(?:from-zone|source-zone|from)\s+[\"']?([^\s\"']+)", raw, re.I)
        destination = re.search(r"\b(?:to-zone|destination-zone|to)\s+[\"']?([^\s\"']+)", raw, re.I)
        if source and not policy.source_zones:
            policy.source_zones = [source.group(1)]
        if destination and not policy.destination_zones:
            policy.destination_zones = [destination.group(1)]
        policy.sequence = policy.sequence or sequence
        if not policy.rulebase_name:
            source_name = ",".join(policy.source_zones) or "any"
            destination_name = ",".join(policy.destination_zones) or "any"
            policy.rulebase_name = f"{source_name}->{destination_name}"
            policy.rulebase_derived = True


def _pf_bindings(model: CommonFirewallModel) -> None:
    for policy in model.security_policies:
        raw = policy.raw or ""
        interface = re.search(r"\bon\s+(\S+)", raw, re.I)
        direction = re.search(r"\b(in|out)\b", raw, re.I)
        if interface:
            policy.attached_interface = interface.group(1)
        if direction:
            policy.direction = direction.group(1).lower()


def _merge(model: CommonFirewallModel, additions: Iterable[Interface]) -> None:
    existing = {item.name: item for item in model.interfaces}
    for addition in additions:
        item = existing.get(addition.name)
        if item is None:
            model.interfaces.append(addition)
            existing[addition.name] = addition
            continue
        for field in ("zone", "ip_address", "parent_interface", "interface_type", "vlan_id", "vrf"):
            value = getattr(addition, field)
            if value is not None:
                setattr(item, field, value)
        # Segment scanning derives a prefix from a bare address, which yields a
        # /32 host route.  Overwriting a parsed 172.21.1.0/24 with 172.21.1.1/32
        # made every connected network unresolvable, so reachable policies were
        # reported as having no route.  Enrichment may add or improve prefixes,
        # never downgrade one to a host route.
        if addition.network_prefixes and not (
            item.network_prefixes and _all_host_routes(addition.network_prefixes)
        ):
            item.network_prefixes = addition.network_prefixes
    model.zones = sorted({*model.zones, *(item.zone for item in model.interfaces if item.zone)})


def _all_host_routes(prefixes: list[str]) -> bool:
    for prefix in prefixes:
        try:
            network = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            return False
        if network.prefixlen != network.max_prefixlen:
            return False
    return bool(prefixes)


def _prefixes(address: str | None) -> list[str]:
    if not address:
        return []
    try:
        return [str(ipaddress.ip_interface(address).network)]
    except ValueError:
        return []


def _tag(value: str) -> str:
    return value.rsplit("}", 1)[-1].lower().replace("_", "").replace("-", "")



def _object_groups(model: CommonFirewallModel, text: str, vendor: FirewallVendor) -> None:
    # Keyed by the name the configuration itself writes.  Folding the key to
    # lower case silently merged objects a case-sensitive platform keeps apart:
    # 67 address objects on one real FortiGate export and 69 on another
    # vanished between the parser and the model, so the published object count
    # could not match the device's own.
    groups: dict[tuple[str, str | None], ObjectGroup] = {
        (item.name, item.kind): item for item in model.object_groups
    }
    addresses: dict[str, AddressObject] = {item.name: item for item in model.address_objects}
    current_group: ObjectGroup | None = None
    current_protocol = "tcp"
    current_address: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        # ASA also groups protocols and ICMP types, and an ACL may name either
        # in place of a service. Recognising only network/service groups left
        # those references unresolvable.
        group_header = re.match(
            r"object-group\s+(?:network|service|protocol|icmp-type)\s+(\S+)(?:\s+(tcp|udp|tcp-udp))?",
            line,
            re.I,
        )
        address_header = re.match(r"object network (\S+)", line, re.I)
        if group_header:
            name = group_header.group(1).strip('"')
            kind = "address" if group_header.group(0).split()[1].lower() == "network" else "service"
            current_group = groups.setdefault((name, kind), ObjectGroup(name=name, kind=kind))
            # ``object-group service NAME tcp`` states the protocol once in the
            # header and its members then carry ports alone.  Every member was
            # recorded as tcp, so a UDP group's ports were published as TCP.
            current_protocol = (group_header.group(2) or "tcp").lower()
            current_address = None
            continue
        if address_header:
            current_address = address_header.group(1).strip('"')
            current_group = None
            continue
        if current_address:
            host = re.match(r"host\s+(\S+)", line, re.I)
            subnet = re.match(r"subnet\s+(\S+)\s+(\S+)", line, re.I)
            # ``range A B`` and ``fqdn [v4|v6] NAME`` were not read, so the
            # object kept the parser's placeholder.  Every such object then
            # carried the same value: 329 range objects on one FTD export all
            # "matched" one another, which made unrelated rules look like
            # shadows and sent the ordering analysis pairwise over them.
            address_range = re.match(r"range\s+(\S+)\s+(\S+)", line, re.I)
            fqdn = re.match(r"fqdn\s+(?:v4\s+|v6\s+)?(\S+)", line, re.I)
            if host:
                addresses[current_address] = AddressObject(name=current_address, value=host.group(1))
            elif subnet:
                addresses[current_address] = AddressObject(name=current_address, value=_network(subnet.group(1), subnet.group(2)))
            elif address_range:
                addresses[current_address] = AddressObject(
                    name=current_address, value=f"{address_range.group(1)}-{address_range.group(2)}"
                )
            elif fqdn:
                addresses[current_address] = AddressObject(name=current_address, value=fqdn.group(1).lower())
        if current_group:
            member = re.match(r"(?:group-object|network-object object)\s+(\S+)", line, re.I)
            host = re.match(r"network-object host\s+(\S+)", line, re.I)
            # ``network-object 10.211.1.152 255.255.255.255`` writes the
            # address inline instead of naming an object, and it was the one
            # member form not read: the group parsed with no members at all,
            # so every rule naming it lost that side of the match and was
            # published as permitting `any`.  On the DC01 ASA 66 members in 28
            # groups vanished this way, and one of them turned a trust rule
            # between two hosts into "allows any to any on any".
            literal = re.match(
                r"network-object\s+(\d+\.\d+\.\d+\.\d+|[0-9a-f:]+::?[0-9a-f:]*)"
                r"(?:\s+(\S+)|/(\d+))?\s*$",
                line,
                re.I,
            )
            # ESP, GRE, AH and the other IP protocols are written the same way
            # as tcp/udp/icmp, and ICMP members name a type rather than a
            # port.  Reading only tcp/udp/icmp/ip with an optional ``eq`` left
            # ``service-object esp`` and ``service-object icmp echo`` with
            # nothing to record, so their groups parsed empty.
            service = re.match(r"service-object\s+([a-z0-9-]+)\s*(.*)$", line, re.I)
            # ``service-object object NAME`` names a service object the way
            # ``network-object object`` names an address one, and ``port-object
            # range`` states a span rather than a single port.  Neither was
            # read, so 399 members across the real ASA exports were dropped and
            # the groups holding only those parsed empty -- which reads as an
            # unrestricted service on every rule that names them.
            named_service = re.match(r"service-object\s+object\s+(\S+)", line, re.I)
            port = re.match(r"port-object\s+eq\s+(\S+)", line, re.I)
            port_range = re.match(r"port-object\s+range\s+(\S+)\s+(\S+)", line, re.I)
            value = (
                member.group(1)
                if member
                else host.group(1)
                if host
                else named_service.group(1)
                if named_service
                else _service_member(service.group(1), service.group(2))
                if service
                else f"{current_protocol}/{port.group(1)}"
                if port
                else f"{current_protocol}/{port_range.group(1)}-{port_range.group(2)}"
                if port_range
                else None
            )
            if value is None and literal:
                address, mask, prefix = literal.group(1), literal.group(2), literal.group(3)
                if mask:
                    value = _network(address, mask)
                elif prefix:
                    value = _network(address, prefix)
                else:
                    value = address
            if value and value not in current_group.members:
                current_group.members.append(value)
    for line in text.splitlines():
        match = re.search(r"(address-group|service-group)\s+(\S+)\s+(?:static|members?)\s+(.+)$", line, re.I)
        if match:
            kind = "address" if match.group(1).lower() == "address-group" else "service"
            _merge_group(groups, match.group(2), _quoted_values(match.group(3)), kind)
        match = re.search(r"address-set\s+(\S+)\s+address\s+(\S+)", line, re.I)
        if match:
            _merge_group(groups, match.group(1), [match.group(2)], "address")
    if vendor == FirewallVendor.FORTINET:
        for section, kind in (
            ("config firewall addrgrp", "address"),
            ("config firewall service group", "service"),
        ):
            block = _section(text, section)
            for name, body in re.findall(r"edit\s+\"?([^\"\n]+)\"?\s*(.*?)\bnext\b", block, re.I | re.S):
                member = re.search(r"set members?\s+(.+)", body, re.I)
                if member:
                    _merge_group(groups, name.strip(), _quoted_values(member.group(1)), kind)
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        root = None
    if root is not None:
        for node in root.iter():
            values = {_tag(child.tag): (child.text or "").strip() for child in node}
            name = values.get("name")
            members = values.get("members") or values.get("member")
            if name and members:
                _merge_group(groups, name, _quoted_values(members))
    model.object_groups = list(groups.values())
    model.address_objects = list(addresses.values())


def _merge_group(
    groups: dict[tuple[str, str | None], ObjectGroup],
    name: str,
    members: list[str],
    kind: str | None = None,
) -> None:
    clean = name.strip('"')
    group = groups.setdefault((clean, kind), ObjectGroup(name=clean, kind=kind))
    group.members = list(dict.fromkeys([*group.members, *(item.strip('"') for item in members if item)]))


def _quoted_values(value: str) -> list[str]:
    cleaned = value.replace("[", " ").replace("]", " ")
    return re.findall(r'"([^"]+)"|([^\s]+)', cleaned) and [first or second for first, second in re.findall(r'"([^"]+)"|([^\s]+)', cleaned)]


def _section(text: str, name: str) -> str:
    match = re.search(rf"{re.escape(name)}\s+(.*?)\bend\b", text, re.I | re.S)
    return match.group(1) if match else ""


def _service_member(protocol: str, rest: str) -> str:
    """``tcp destination eq 443`` -> ``tcp/443``, ``icmp echo`` -> ``icmp/echo``.

    The qualifier an ASA writes between the protocol and the port names the
    direction (``destination``/``source``), not a value, so it is stepped over
    rather than read as the port -- which is what made every qualified member
    read as ``tcp/destination``.
    """
    protocol = protocol.lower()
    equals = re.search(r"\beq\s+(\S+)", rest, re.I)
    if equals:
        return f"{protocol}/{equals.group(1)}"
    spans = re.search(r"\brange\s+(\S+)\s+(\S+)", rest, re.I)
    if spans:
        return f"{protocol}/{spans.group(1)}-{spans.group(2)}"
    values = [token for token in rest.split() if token.lower() not in {"destination", "source"}]
    return f"{protocol}/{values[0]}" if values else protocol


def _network(address: str, mask: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{address}/{mask}", strict=False))
    except ValueError:
        return f"{address} {mask}"



def _nat_policies(model: CommonFirewallModel, text: str, vendor: FirewallVendor) -> None:
    policies: dict[str, NatPolicy] = {item.id: item for item in model.nat_policies}
    current_object: str | None = None
    addresses = {item.name.lower(): item.value for item in model.address_objects}
    for index, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        header = re.match(r"object network (\S+)", line, re.I)
        if header:
            current_object = header.group(1).strip('"')
            continue
        object_nat = re.match(r"nat\s+\([^)]+\)\s+static\s+(\S+)", line, re.I)
        # The ASA and IOS parsers read object NAT themselves.  Recording it a
        # second time here gave every static object NAT two entries, which the
        # NAT controls read as two translations of one address -- "ambiguous".
        if vendor in {FirewallVendor.CISCO_ASA, FirewallVendor.CISCO_IOS}:
            object_nat = None
        if current_object and object_nat and current_object.lower() in addresses:
            mapped = object_nat.group(1).strip('"')
            policies[f"asa-object-nat-{index}"] = NatPolicy(
                id=f"asa-object-nat-{index}", name=f"Object NAT {current_object}",
                destination=mapped, translated_destination=addresses[current_object.lower()],
            )
        generic = re.match(r"(?:dnat|destination-nat)\s+(\S+)\s+(\S+)\s+(\S+)", line, re.I)
        if generic:
            name, original, translated = generic.groups()
            policies[f"dnat-{index}"] = NatPolicy(id=f"dnat-{index}", name=name, destination=original, translated_destination=translated)
    if vendor == FirewallVendor.FORTINET:
        for name, body in re.findall(r"edit\s+\"?([^\"\n]+)\"?\s*(.*?)\bnext\b", _section(text, "config firewall vip"), re.I | re.S):
            external = re.search(r"set extip\s+\"?(\S+?)\"?\s*$", body, re.I | re.M)
            mapped = re.search(r"set mappedip\s+(.+)$", body, re.I | re.M)
            if external and mapped:
                translated = _quoted_values(mapped.group(1))[0]
                key = f"fortinet-vip-{name.strip()}"
                policies[key] = NatPolicy(id=key, name=name.strip(), destination=external.group(1), translated_destination=translated)
    keyed: dict[str, dict[str, str]] = {}
    for line in text.splitlines():
        palo = re.search(r"rulebase nat rules (\S+) (.*)", line, re.I)
        if palo:
            name, tail = palo.groups()
            record = keyed.setdefault(name, {})
            destination = re.search(r"(?:destination|destination-address)\s+\[?\s*(\S+)", tail, re.I)
            translated = re.search(r"destination-translation translated-address\s+(\S+)", tail, re.I)
            if destination and "destination-translation" not in tail[:destination.start()]:
                record["destination"] = destination.group(1).strip("[]")
            if translated:
                record["translated"] = translated.group(1)
        juniper = re.search(r"security nat static rule (\S+) (?:match destination-address|then static-nat prefix) (\S+)", line, re.I)
        if juniper:
            name, value = juniper.groups()
            record = keyed.setdefault(name, {})
            record["translated" if "then static-nat" in line.lower() else "destination"] = value
    for name, values in keyed.items():
        if values.get("destination") and values.get("translated"):
            key = f"set-nat-{name}"
            policies[key] = NatPolicy(id=key, name=name, destination=values["destination"], translated_destination=values["translated"])
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        root = None
    if root is not None:
        for index, node in enumerate(root.iter(), 1):
            values = {_tag(child.tag): (child.text or "").strip() for child in node}
            original = values.get("originaldestination") or values.get("externalip") or values.get("destination")
            translated = values.get("translateddestination") or values.get("mappedip")
            if original and translated:
                key = f"xml-nat-{index}"
                policies[key] = NatPolicy(id=key, name=values.get("name") or key, destination=original, translated_destination=translated)
    model.nat_policies = list(policies.values())
