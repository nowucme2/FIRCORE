"""Parser for Huawei VRP ``display current-configuration`` exports (2026-12-10).

Covers S-series switches (S5735, S6730 ... on V200R0xx), AR routers and the
VRP8 NE/CE families, which share the view syntax; USG firewalls run VRP too
and are read as far as their ``firewall zone`` and ``security-policy`` blocks
go.

Where the result depends on a VRP default the export does not print, the
default is stated in a comment next to the code that relies on it.
"""

from __future__ import annotations

import ipaddress
import re

from frr.domain.common_model import (
    CommonFirewallModel,
    FirewallVendor,
    HighAvailability,
    Interface,
    LocalUser,
    Route,
    SecurityPolicy,
)
from frr.infrastructure.parsers.base import VendorParser, config_hash
from frr.infrastructure.parsers.huawei_vrp.vrp_text import (
    MANAGEMENT_ACL_REFERENCES,
    TRAFFIC_FILTER,
    Acl,
    Block,
    banner_lines,
    first_top,
    member_parents,
    port_number,
    prefix_length_to_mask,
    read_acls,
    read_blocks,
    read_ports,
    sub_views,
    top_level,
    wildcard_to_text,
)

#: Commands only Huawei VRP prints, each anchored to the start of a line.
#: References that use an ACL to select traffic for something other than
#: filtering it: NAT, routing policy, IPsec.  ``group(1)`` names the list.
_NON_FILTER_REFERENCES = (
    re.compile(r"^nat\s+(?:outbound|inbound)\s+(?:acl\s+)?(?:name\s+)?(\S+)", re.IGNORECASE),
    re.compile(r"^(?:peer\s+\S+\s+)?filter-policy\s+(?:acl-name\s+)?(\S+)\s+(?:import|export)\b", re.IGNORECASE),
    re.compile(r"^security acl\s+(?:name\s+)?(\S+)", re.IGNORECASE),
    re.compile(r"^if-match\s+acl\s+(?:name\s+)?(\S+)", re.IGNORECASE),
    re.compile(r"^policy-based-route\b.*\bacl\s+(\S+)", re.IGNORECASE),
)

_STRONG_MARKERS = (
    re.compile(r"^!Software Version V\d{3}R\d{3}", re.MULTILINE),
    re.compile(r"^user-interface\s+(?:vty|con|console)\s+\d", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^\s*port trunk allow-pass vlan\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^\s*port link-type\s+(?:access|trunk|hybrid)\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^stelnet\s+(?:ipv4\s+)?server\s+enable\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^\s*local-user\s+\S+\s+password\s+(?:irreversible-cipher|cipher|simple)\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^vlan batch\s+\d", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^interface Vlanif\d+", re.MULTILINE),
    re.compile(r"^ip route-static\s+\d", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^\s*traffic-filter\s+(?:inbound|outbound)\s+acl\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^info-center\s+(?:loghost|timestamp|source)\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^snmp-agent\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^ntp-service\s+unicast-server\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^acl number\s+\d+", re.MULTILINE | re.IGNORECASE),
)
_SYSNAME = re.compile(r"^sysname\s+\S+", re.MULTILINE | re.IGNORECASE)
_SEPARATOR = re.compile(r"^#\s*$", re.MULTILINE)
_RETURN = re.compile(r"^return\s*$", re.MULTILINE)
#: H3C / HPE Comware writes nearly the same syntax; these are Comware only.
_COMWARE = (
    re.compile(r"^\s*version\s+\d+\.\d+\.\d+,\s+Release\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^\s*port trunk permit vlan\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^local-user\s+\S+\s+class\s+(?:manage|network)\b", re.MULTILINE | re.IGNORECASE),
    re.compile(r"^\s*irf\s+(?:mac-address|domain)\b", re.MULTILINE | re.IGNORECASE),
)

_VERSION = re.compile(r"^!Software Version\s+(V\d{3}R\d{3}(?:C\d{2})?(?:SPC\d{3})?(?:[A-Z0-9]*))", re.MULTILINE)

_LEVELS = {
    "emergencies": 0, "alert": 1, "alerts": 1, "critical": 2, "error": 3, "errors": 3, "warning": 4,
    "warnings": 4, "notification": 5, "notifications": 5, "informational": 6, "debugging": 7,
}
_CHANNELS = {"0": "console", "1": "monitor", "2": "loghost", "3": "trapbuffer", "4": "logbuffer", "5": "snmpagent", "9": "logfile"}

#: USG predefined services, as a security-policy rule names them.
_USG_SERVICES = {
    "http": "tcp/80", "https": "tcp/443", "ssh": "tcp/22", "telnet": "tcp/23", "ftp": "tcp/21",
    "smtp": "tcp/25", "pop3": "tcp/110", "imap": "tcp/143", "dns": "udp/53", "ntp": "udp/123",
    "snmp": "udp/161", "tftp": "udp/69", "syslog": "udp/514", "rdp": "tcp/3389", "icmp": "icmp",
    "ping": "icmp", "smb": "tcp/445", "ldap": "tcp/389", "radius": "udp/1812", "any": "any",
}

#: Ciphertext VRP produces with its one-way algorithms (``$1a$`` ... ``$1e$``).
_IRREVERSIBLE = re.compile(r"^\$1[a-e]\$", re.IGNORECASE)


def secret_kind(keyword: str, value: str) -> str:
    """Classify a stored VRP secret.

    ``simple`` is clear text.  ``irreversible-cipher`` is a salted one-way
    hash.  ``cipher`` is reversible encryption with a key built into the
    software (``%^%#...%^%#`` / ``%@%@...%@%@``) -- except that some releases
    print a one-way hash after ``cipher``, which the ``$1a$`` form gives away.
    """
    keyword = keyword.lower()
    if keyword == "simple":
        return "plaintext"
    if keyword == "irreversible-cipher" or _IRREVERSIBLE.match(value or ""):
        return "irreversible-cipher"
    return "reversible"


def is_huawei_vrp(config_text: str) -> int:
    """Number of Huawei-only markers found, or 0 when the file is not VRP."""
    if any(marker.search(config_text) for marker in _COMWARE):
        return 0
    if not _SYSNAME.search(config_text):
        return 0
    if not (_SEPARATOR.search(config_text) or _RETURN.search(config_text)):
        return 0
    strong = sum(1 for marker in _STRONG_MARKERS if marker.search(config_text))
    if strong < 2 and not _VERSION.search(config_text):
        return 0
    return strong


class HuaweiVrpParser(VendorParser):
    vendor = FirewallVendor.HUAWEI_VRP
    plugin_name = "huawei_vrp"
    capabilities = {"security_policies": True, "interfaces": True, "management": True, "switching": True}

    def can_parse(self, config_text: str) -> bool:
        return is_huawei_vrp(config_text) > 0

    def match_strength(self, config_text: str) -> int:
        # The Cisco IOS parser claims anything with ``line vty`` or
        # ``spanning-tree`` and scores a handful of indicators; VRP evidence is
        # unambiguous once present, so it outranks every generic claim.
        markers = is_huawei_vrp(config_text)
        return 60 + markers if markers else 0

    # ------------------------------------------------------------------ count

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        lines = config_text.splitlines()
        blocks = read_blocks(lines)
        acls = read_acls(blocks)
        plan, _ = self._acl_plan(blocks, acls)
        entries = sum(len(rules) for _, rules in plan)
        entries += sum(len(rules) for rules in self._usg_rule_blocks(blocks).values())
        return entries or None

    # ------------------------------------------------------------------ parse

    def parse(self, config_text: str) -> CommonFirewallModel:
        lines = config_text.splitlines()
        blocks = read_blocks(lines)
        hostname = self._value(blocks, r"^sysname\s+(.+)$")
        version = _VERSION.search(config_text)
        model = CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=config_hash(config_text),
            device_name=hostname,
            os_name="Huawei VRP",
            os_version=version.group(1) if version else None,
        )
        model.system_settings.hostname = hostname
        self._interfaces(model, blocks)
        self._layer2(model, blocks)
        self._zones(model, blocks)
        self._policies(model, blocks)
        self._routes(model, blocks)
        self._ospf(model, blocks)
        self._aaa(model, blocks)
        self._management(model, blocks)
        self._snmp(model, blocks)
        self._ntp(model, blocks)
        self._logging(model, blocks)
        self._banners(model, lines)
        if top_level(blocks, r"^hrp\s+enable\b"):
            model.high_availability = HighAvailability(enabled=True, mode="HRP")
        elif any(port.block.has(r"^vrrp\s+vrid\s+\d+\s+virtual-ip\b") for port in read_ports(blocks)):
            model.high_availability = HighAvailability(enabled=True, mode="VRRP")
        model.device_type = self._device_type(model, blocks)
        return model

    @staticmethod
    def _value(blocks: list[Block], pattern: str) -> str | None:
        found = first_top(blocks, pattern)
        return found[1].group(1).strip() if found else None

    def _device_type(self, model: CommonFirewallModel, blocks: list[Block]) -> str:
        if top_level(blocks, r"^firewall zone\b") or top_level(blocks, r"^security-policy\b"):
            return "Huawei USG Firewall (VRP)"
        switching = any(interface.interface_type == "switchport" for interface in model.interfaces)
        return "Huawei VRP Switch" if switching else "Huawei VRP Router"

    # ------------------------------------------------------------------ interfaces

    def _interfaces(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        ports = read_ports(blocks)
        parents = member_parents(ports)
        edge_default = bool(top_level(blocks, r"^stp edged-port default\b"))
        bpdu_protection = bool(top_level(blocks, r"^stp bpdu-protection\b"))
        for port in ports:
            low = port.name.lower()
            body = [text.lower() for _, _, text in port.block.body]
            # NULL0 is the discard interface every VRP device prints, and an
            # empty ``interface Vlanif1`` is the default VLAN interface the
            # factory configuration creates; neither is a port anyone assigned.
            if low.startswith("null"):
                continue
            if low == "vlanif1" and not body:
                continue
            substantive = [
                text for text in body
                if not re.match(r"^(?:undo\s+)?shutdown$|^description\b|^undo negotiation auto$|^negotiation auto$", text)
            ]
            interface = Interface(name=port.name, enabled=not port.shutdown)
            interface.configured = bool(substantive)
            interface.vrf = port.vrf
            if port.addresses:
                address, length = port.addresses[0].split("/")
                interface.ip_address = f"{address} {prefix_length_to_mask(int(length))}"
                interface.network_prefixes = [
                    str(ipaddress.ip_interface(value).network) for value in port.addresses
                ]
            kind = port.kind
            interface.interface_type = {"vlanif": "vlan", "logical": "logical", "management": "management"}.get(kind, "physical")
            if kind == "vlanif":
                # An SVI routes for its VLAN; the VLAN id is not set so the
                # VLAN-binding control does not treat it as a firewall VLAN
                # sub-interface (the Cisco IOS parser does the same).
                interface.configured = True
            if "." in port.name and kind == "physical":
                interface.parent_interface = port.name.split(".", 1)[0]
            parent = parents.get(port.name)
            source = parent if parent is not None and parent.mode else port
            if parent is not None:
                interface.parent_interface = parent.name
                interface.configured = True
            mode = source.mode
            if mode:
                interface.interface_type = "switchport"
                interface.switchport_mode = mode
                interface.vlan_id = source.access_vlan if mode == "access" else None
                # An explicitly typed port does not negotiate its link type;
                # VRP's LNP only runs on ports left at negotiation-auto/desirable.
                interface.negotiation_disabled = source.link_type is not None
                lowered = [text.lower() for _, _, text in source.block.body] + body
                edge = "stp edged-port enable" in lowered or (edge_default and "stp edged-port disable" not in lowered)
                interface.portfast_enabled = edge
                # ``stp bpdu-protection`` in the system view shuts any edge
                # port that receives a BPDU; newer releases also accept it on
                # the port itself.
                interface.bpdu_guard_enabled = "stp bpdu-protection" in lowered or (edge and bpdu_protection)
                interface.root_guard_enabled = "stp root-protection" in lowered
                interface.port_security_enabled = any(
                    text.startswith(("port-security enable", "mac-limit maximum")) for text in lowered
                )
            interface.management_services = self._interface_services(body)
            model.interfaces.append(interface)

    @staticmethod
    def _interface_services(body: list[str]) -> list[str]:
        """USG ``service-manage`` grants, the only per-interface management binding VRP has."""
        if "service-manage enable" not in body:
            return []
        services = set()
        for text in body:
            match = re.match(r"service-manage\s+(http|https|ssh|telnet|snmp|ping)\s+permit$", text)
            if match and match.group(1) != "ping":
                services.add(match.group(1))
        return sorted(services)

    def _layer2(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        switching = any(interface.interface_type == "switchport" for interface in model.interfaces)
        layer2 = model.layer2
        # STP runs by default on every S-series switch (``stp enable``).
        layer2.spanning_tree_capable = switching
        layer2.bpdu_guard_default = bool(top_level(blocks, r"^stp bpdu-protection\b"))
        layer2.bpdu_filter_default = bool(top_level(blocks, r"^stp bpdu-filter default\b"))
        layer2.portfast_default = bool(top_level(blocks, r"^stp edged-port default\b"))
        # VRP has no device-wide loop-guard default: ``stp loop-protection``
        # is set per port (normally the root and alternate ports).  The device
        # counts as protected once any port runs it, the same reading root
        # guard gets.
        layer2.loop_guard_default = any(
            block.has(r"^stp loop-protection\b") for block in blocks if block.header.lower().startswith("interface ")
        )

    def _zones(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        interfaces = {interface.name.lower(): interface for interface in model.interfaces}
        for block in blocks:
            match = re.match(r"^firewall zone\s+(?:name\s+)?(\S+)", block.header, re.IGNORECASE)
            if not match:
                continue
            zone = match.group(1)
            model.zones.append(zone)
            for _, match in block.find_all(r"^add interface\s+(\S+)"):
                interface = interfaces.get(match.group(1).lower())
                if interface is not None:
                    interface.zone = zone

    # ------------------------------------------------------------------ policies

    def _acl_plan(
        self, blocks: list[Block], acls: list[Acl], interface_names: dict[str, str] | None = None
    ) -> tuple[list[tuple[Acl, list[tuple]]], dict[str, set[str]]]:
        """Decide what each access list is, and which of its rules are security policies.

        Returns ``[(acl, [(rule, action, binding), ...]), ...]`` for the lists
        that belong in the rulebase, and ``{acl: purposes}`` for the lists that
        only restrict management (``admin`` / ``snmp`` / ``ntp``).  Both the
        inventory and ``count_raw_policy_entries`` use this, so the integrity
        guard compares like with like.

        * ``traffic-filter ... acl X`` (interface, VLAN or global): a filter;
          the rule's own permit/deny is the action, and traffic no rule
          matches is permitted by VRP.
        * MQC -- ``traffic classifier`` ``if-match acl X`` paired with a
          ``traffic behavior`` that says ``deny`` or ``permit`` in an applied
          ``traffic policy``: the ACL's permit rules select traffic and the
          behavior decides; its deny rules only leave traffic unclassified,
          so they are not policies.
        * NAT, routing policy, IPsec and MQC lists whose behavior is not a
          permit/deny (redirect, remark, CAR) select traffic for something
          else and are left out of the rulebase.
        * A list referenced by nothing is kept with ``enforced=False``.
        """
        interface_names = interface_names or {}
        purposes: dict[str, set[str]] = {}
        filtered: dict[str, tuple[str, str]] = {}
        other: set[str] = set()
        mqc_filters = self._mqc_filters(blocks, interface_names)

        def scan(text: str, where: str | None) -> None:
            for purpose, pattern in MANAGEMENT_ACL_REFERENCES:
                match = pattern.match(text)
                if match:
                    purposes.setdefault(match.group(1).lower(), set()).add(purpose)
            match = TRAFFIC_FILTER.match(text)
            if match:
                vlan, direction, name = match.groups()
                if where is None:
                    where = interface_names.get(f"vlanif{vlan}", f"VLAN {vlan}") if vlan else "global"
                filtered.setdefault(name.lower(), (where, "in" if direction.lower() == "inbound" else "out"))
            for pattern in _NON_FILTER_REFERENCES:
                match = pattern.match(text)
                if match:
                    other.add(match.group(1).lower())

        for block in blocks:
            interface = re.match(r"^interface\s+(\S+)", block.header, re.IGNORECASE)
            scan(block.header, None)
            for _, _, text in block.body:
                scan(text, interface.group(1) if interface else None)

        plan: list[tuple[Acl, list[tuple]]] = []
        management: dict[str, set[str]] = {}
        for acl in acls:
            key = acl.name.lower()
            if key in filtered:
                plan.append((acl, [(rule, rule.action, filtered[key]) for rule in acl.rules]))
            elif key in mqc_filters:
                action, binding = mqc_filters[key]
                plan.append((acl, [(rule, action, binding) for rule in acl.rules if rule.action == "allow"]))
            elif key in purposes:
                management[key] = purposes[key]
            elif key in other:
                continue
            else:
                plan.append((acl, [(rule, rule.action, None) for rule in acl.rules]))
        return plan, management

    @staticmethod
    def _mqc_filters(blocks: list[Block], interface_names: dict[str, str]) -> dict[str, tuple[str, tuple[str, str]]]:
        """ACL -> (action, (where, direction)) for MQC policies that permit or deny what the ACL selects."""
        classifiers: dict[str, list[str]] = {}
        behaviors: dict[str, str] = {}
        policies: dict[str, list[tuple[str, str]]] = {}
        for block in blocks:
            header = block.header
            if m := re.match(r"^traffic classifier\s+(\S+)", header, re.IGNORECASE):
                classifiers[m.group(1)] = [
                    match.group(1).lower() for _, match in block.find_all(r"^if-match\s+acl\s+(?:name\s+)?(\S+)")
                ]
            elif m := re.match(r"^traffic behavior\s+(\S+)", header, re.IGNORECASE):
                if block.has(r"^deny\s*$"):
                    behaviors[m.group(1)] = "deny"
                elif block.has(r"^permit\s*$"):
                    behaviors[m.group(1)] = "allow"
            elif m := re.match(r"^traffic policy\s+(\S+)", header, re.IGNORECASE):
                policies[m.group(1)] = [
                    (match.group(1), match.group(2))
                    for _, match in block.find_all(r"^classifier\s+(\S+)\s+behavior\s+(\S+)")
                ]
        applied: dict[str, tuple[str, str]] = {}
        for block in blocks:
            interface = re.match(r"^interface\s+(\S+)", block.header, re.IGNORECASE)
            vlan = re.match(r"^vlan\s+(\d+)$", block.header, re.IGNORECASE)
            texts = [block.header] if not (interface or vlan) else [text for _, _, text in block.body]
            for text in texts:
                m = re.match(
                    r"^traffic-policy\s+(\S+)\s+(?:(global)\s+|vlan\s+(\d+)\s+)?(inbound|outbound)\b", text, re.IGNORECASE
                )
                if not m:
                    continue
                if interface:
                    where = interface.group(1)
                elif vlan or m.group(3):
                    number = vlan.group(1) if vlan else m.group(3)
                    where = interface_names.get(f"vlanif{number}", f"VLAN {number}")
                else:
                    where = "global"
                applied.setdefault(m.group(1), (where, "in" if m.group(4).lower() == "inbound" else "out"))
        result: dict[str, tuple[str, tuple[str, str]]] = {}
        for name, binding in applied.items():
            for classifier, behavior in policies.get(name, []):
                action = behaviors.get(behavior)
                if action is None:
                    continue
                for acl in classifiers.get(classifier, []):
                    result.setdefault(acl, (action, binding))
        return result

    def _policies(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        acls = read_acls(blocks)
        names = {interface.name.lower(): interface.name for interface in model.interfaces}
        plan, management = self._acl_plan(blocks, acls, names)
        allowed_sources: set[str] = set()
        for acl in acls:
            purposes = management.get(acl.name.lower())
            if not purposes:
                continue
            if "snmp" in purposes:
                model.snmp.access_lists.append(acl.name)
            if "admin" in purposes:
                for rule in acl.rules:
                    if rule.action == "allow":
                        allowed_sources.update(rule.sources)
        for acl, entries in plan:
            for position, (rule, action, binding) in enumerate(entries, start=1):
                model.security_policies.append(
                    SecurityPolicy(
                        id=f"{acl.name}:{rule.number}",
                        name=f"ACL {acl.name} rule {rule.number}",
                        sources=rule.sources,
                        destinations=rule.destinations,
                        services=rule.services,
                        source_ports=rule.source_ports,
                        action=action,
                        logging_enabled=rule.logging,
                        raw=rule.text,
                        rulebase_name=acl.name,
                        sequence=rule.number,
                        evaluation_order=position,
                        schedule=rule.time_range,
                        description=acl.description,
                        enforced=binding is not None,
                        attached_interface=binding[0] if binding else None,
                        direction=binding[1] if binding else None,
                    )
                )
        model.management_access.allowed_sources = sorted(allowed_sources)
        model.management_access.subnet_sources = sorted(
            source for source in allowed_sources if "/" in source and not source.endswith("/32")
        )
        model.security_policies.extend(self._usg_policies(blocks))

    def _usg_rule_blocks(self, blocks: list[Block]) -> dict[str, list[Block]]:
        found: dict[str, list[Block]] = {}
        for block in blocks:
            if block.header.lower() == "security-policy":
                found["security-policy"] = sub_views(block, r"^rule name\s+\S+")
        return found

    def _usg_policies(self, blocks: list[Block]) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        for rulebase, rules in self._usg_rule_blocks(blocks).items():
            for position, rule in enumerate(rules, start=1):
                name = rule.header.split(None, 2)[2].strip().strip('"')
                policy = SecurityPolicy(
                    id=f"security-policy:{name}", name=name, action="deny", rulebase_name=rulebase,
                    sequence=position, evaluation_order=position, raw=rule.header,
                )
                sources: list[str] = []
                destinations: list[str] = []
                services: list[str] = []
                for _, _, text in rule.body:
                    low = text.lower()
                    if m := re.match(r"source-zone\s+(\S+)", low):
                        policy.source_zones.append(m.group(1))
                    elif m := re.match(r"destination-zone\s+(\S+)", low):
                        policy.destination_zones.append(m.group(1))
                    elif m := re.match(r"(source|destination)-address\s+(.+)", text, re.IGNORECASE):
                        value = self._usg_address(m.group(2))
                        (sources if m.group(1).lower() == "source" else destinations).append(value)
                    elif m := re.match(r"service\s+protocol\s+(tcp|udp)\b.*destination-port\s+(\d+)(?:\s+to\s+(\d+))?", low):
                        services.append(f"{m.group(1)}/{m.group(2)}" + (f"-{m.group(3)}" if m.group(3) else ""))
                    elif m := re.match(r"service\s+(\S+)$", low):
                        services.append(_USG_SERVICES.get(m.group(1), m.group(1)))
                    elif m := re.match(r"action\s+(permit|deny)", low):
                        policy.action = "allow" if m.group(1) == "permit" else "deny"
                    elif low in {"policy logging", "session logging"}:
                        policy.logging_enabled = True
                    elif low == "disable":
                        policy.disabled = True
                    elif m := re.match(r"description\s+(.+)", text, re.IGNORECASE):
                        policy.description = m.group(1).strip()
                policy.sources = sources or ["any"]
                policy.destinations = destinations or ["any"]
                policy.services = services or ["any"]
                policies.append(policy)
        return policies

    @staticmethod
    def _usg_address(text: str) -> str:
        tokens = text.split()
        if tokens and tokens[0].lower() in {"address-set", "domain-set"} and len(tokens) > 1:
            return tokens[1].strip('"')
        if len(tokens) >= 3 and tokens[1].lower() == "mask":
            mask = tokens[2]
            length = mask if mask.isdigit() else str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
            return wildcard_to_text(tokens[0], length)
        if len(tokens) >= 2 and tokens[1].isdigit():
            return wildcard_to_text(tokens[0], tokens[1])
        if len(tokens) >= 3 and tokens[1].lower() == "range":
            return f"{tokens[0]}-{tokens[2]}"
        return tokens[0] if tokens else "any"

    # ------------------------------------------------------------------ routing

    _ROUTE = re.compile(
        r"^ip route-static\s+(?:vpn-instance\s+(\S+)\s+)?(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+|\d{1,2})\s+(.*)$",
        re.IGNORECASE,
    )

    def _routes(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        for _, match in top_level(blocks, self._ROUTE.pattern):
            destination, mask, rest = match.group(2), match.group(3), match.group(4).split()
            length = int(mask) if mask.isdigit() else ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
            gateway = interface = None
            for token in rest:
                if token.lower() in {"preference", "tag", "description", "track", "bfd", "permanent", "inherit-cost", "no-advertise"}:
                    break
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", token) and gateway is None:
                    gateway = token
                elif re.match(r"^[A-Za-z]", token) and interface is None and token.lower() != "vpn-instance":
                    interface = token
            model.routes.append(Route(destination=f"{destination}/{length}", gateway=gateway, interface=interface))

    def _ospf(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        for number, match in top_level(blocks, r"^ospf\s+(\d+)\b"):
            model.ospf.enabled = True
            model.ospf.instances.append(f"OSPF {match.group(1)}")
            block = next(block for block in blocks if block.number == number)
            limit = block.find(r"^lsdb-overflow-limit\s+(\d+)")
            if limit:
                value = int(re.search(r"(\d+)", limit[1]).group(1))
                model.ospf.lsa_limit = value
                model.ospf.lsa_limit_declared = value

    # ------------------------------------------------------------------ accounts and AAA

    def _aaa(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        users: dict[str, LocalUser] = {}
        for block in blocks:
            if block.header.lower() != "aaa":
                continue
            for _, _, text in block.body:
                match = re.match(r"^local-user\s+(\S+)\s+(.*)$", text, re.IGNORECASE)
                if not match or match.group(1).lower() in {"password", "wrong-password"}:
                    continue
                name, rest = match.group(1), match.group(2)
                user = users.setdefault(name, LocalUser(name=name))
                if m := re.match(r"password\s+(irreversible-cipher|cipher|simple)\s+(\S+)", rest, re.IGNORECASE):
                    user.password_set = True
                    user.password_hash_type = secret_kind(m.group(1), m.group(2))
                elif m := re.match(r"(?:privilege\s+)?level\s+(\d+)", rest, re.IGNORECASE):
                    user.privilege = m.group(1)
            for scheme in sub_views(block, r"^authentication-scheme\s+\S+"):
                mode = scheme.find(r"^authentication-mode\s+(.+)$")
                if mode:
                    model.aaa.authentication_methods.append(
                        f"{scheme.header.split()[1]}: {mode[1].split(None, 1)[1]}"
                    )
            self._password_policy(model, block)
        model.local_users = list(users.values())
        for block in blocks:
            header = block.header.lower()
            if header.startswith("hwtacacs-server template"):
                for _, match in block.find_all(r"^hwtacacs-server\s+authentication\s+(\d+\.\d+\.\d+\.\d+)"):
                    model.aaa.tacacs_servers.append(match.group(1))
            elif header.startswith("radius-server template"):
                for _, match in block.find_all(r"^radius-server\s+authentication\s+(\d+\.\d+\.\d+\.\d+)"):
                    model.aaa.radius_servers.append(match.group(1))
        model.aaa.tacacs_servers = sorted(set(model.aaa.tacacs_servers))
        model.aaa.radius_servers = sorted(set(model.aaa.radius_servers))

    @staticmethod
    def _password_policy(model: CommonFirewallModel, aaa: Block) -> None:
        policy = model.system_settings.password_policy_settings
        stated: list[str] = []
        for view in sub_views(aaa, r"^local-aaa-user password policy administrator$"):
            # The view alone switches the policy on with release-specific
            # defaults; only the values it states are recorded, so the policy
            # checks say "configured, value not stated" for the rest.
            policy.exported = True
            stated.append(view.header)
            for _, _, text in view.body:
                stated.append(text)
                if m := re.match(r"password history record number\s+(\d+)", text, re.IGNORECASE):
                    policy.history_count = int(m.group(1))
                elif m := re.match(r"password expire\s+(\d+)", text, re.IGNORECASE):
                    days = int(m.group(1))
                    # ``password expire 0`` turns expiry off.
                    policy.expiry_days = days or None
                    model.system_settings.password_expiry_days = days or None
                elif m := re.match(r"password alert before-expire\s+(\d+)", text, re.IGNORECASE):
                    policy.expiry_warning_days = int(m.group(1))
                    model.system_settings.password_expiry_warning_days = int(m.group(1))
        for _, _, text in aaa.body:
            if m := re.match(r"local-aaa-user wrong-password retry-interval\s+\d+\s+retry-time\s+(\d+)", text, re.IGNORECASE):
                policy.exported = True
                policy.lockout_threshold = int(m.group(1))
                stated.append(text)
        if stated:
            model.system_settings.password_policy = "; ".join(stated)

    # ------------------------------------------------------------------ management plane

    def _management(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        services: set[str] = set()
        vty = [block for block in blocks if re.match(r"^user-interface\s+vty\b", block.header, re.IGNORECASE)]
        ssh_only = bool(vty) and all(block.has(r"^protocol inbound ssh$") for block in vty)
        if top_level(blocks, r"^stelnet\s+(?:ipv4\s+)?server\s+enable\b") or top_level(blocks, r"^sftp\s+(?:ipv4\s+)?server\s+enable\b"):
            services.add("ssh")
        # Telnet is counted only when the export enables it.  Releases differ
        # on the hidden default (enabled up to V200R012, disabled from
        # V200R020), so an export that says nothing is not evidence either way.
        if top_level(blocks, r"^telnet\s+(?:ipv4\s+)?server\s+enable\b") and not ssh_only:
            services.add("telnet")
        if top_level(blocks, r"^http\s+server\s+enable\b"):
            services.add("http")
        if top_level(blocks, r"^http\s+secure-server\s+enable\b"):
            services.add("https")
        if top_level(blocks, r"^ftp\s+(?:ipv4\s+)?server\s+enable\b"):
            services.add("ftp")
        if any(
            re.match(r"^snmp-agent\b", block.header, re.IGNORECASE) for block in blocks
        ) and not top_level(blocks, r"^undo snmp-agent\s*$"):
            services.add("snmp")
        for interface in model.interfaces:
            services.update(interface.management_services)
        model.management_services = sorted(services)

        minutes: list[int] = []
        without: list[str] = []
        for block in blocks:
            match = re.match(r"^user-interface\s+((?:con|console|vty|aux)\s+\d+(?:\s+\d+)?)", block.header, re.IGNORECASE)
            if not match:
                continue
            timeout = block.find(r"^idle-timeout\s+(\d+)(?:\s+(\d+))?")
            if timeout is None:
                minutes.append(10)  # VRP default: idle-timeout 10 0
                continue
            values = re.match(r"idle-timeout\s+(\d+)(?:\s+(\d+))?", timeout[1], re.IGNORECASE)
            total = int(values.group(1)) * 60 + int(values.group(2) or 0)
            if total == 0:
                without.append(f"user-interface {match.group(1)}")
            else:
                minutes.append(-(-total // 60))
        if minutes:
            model.system_settings.admin_timeout_minutes = max(minutes)
        model.system_settings.admin_lines_without_timeout = without
        # Name resolution is off until ``dns resolve`` is configured.
        model.logging.dns_lookup_enabled = bool(top_level(blocks, r"^dns resolve\b"))

    def _snmp(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        snmp = model.snmp
        statements = [(block.number, block.header) for block in blocks if block.header.lower().startswith("snmp-agent")]
        if not statements or top_level(blocks, r"^undo snmp-agent\s*$"):
            return
        snmp.enabled = True
        versions: set[str] = set()
        v3_used = False
        for _, text in statements:
            low = text.lower()
            if m := re.match(r"snmp-agent sys-info version\s+(.+)$", low):
                stated = m.group(1).split()
                versions |= {"v1", "v2c", "v3"} if "all" in stated else {v for v in stated if v in {"v1", "v2c", "v3"}}
            elif m := re.match(r"undo snmp-agent sys-info version\s+(.+)$", low):
                versions -= set(m.group(1).split())
            elif m := re.match(r"snmp-agent community\s+(read|write)\s+(?:(cipher|simple)\s+)?(\S+)", text, re.IGNORECASE):
                access, form, value = m.group(1).lower(), (m.group(2) or "").lower(), m.group(3)
                snmp.communities.append(value if form != "cipher" else f"{access} community (encrypted)")
            elif m := re.match(r"snmp-agent mib-view\s+(?:included|excluded)\s+(\S+)", text, re.IGNORECASE):
                if m.group(1) not in snmp.views:
                    snmp.views.append(m.group(1))
            elif re.match(r"snmp-agent (?:usm-user|group) v3\b", low):
                v3_used = True
            elif m := re.match(
                r"snmp-agent target-host\s+(?:trap|inform)\b.*?address\s+udp-domain\s+(\S+).*?\bparams\s+securityname\s+(?:cipher\s+)?\S+\s+(v1|v2c|v3)(?:\s+(authentication|privacy|noauthnopriv))?",
                low,
            ):
                host, version, level = m.group(1), m.group(2), m.group(3)
                if version == "v3":
                    v3_used = True
                    if level != "privacy":
                        snmp.v3_targets_without_privacy.append(
                            f"{host} ({'auth' if level == 'authentication' else 'noauth'})"
                        )
                elif "cipher" in low.split("securityname", 1)[1].split()[:1]:
                    snmp.communities.append(f"trap community to {host} (encrypted)")
        # With no ``sys-info version`` line VRP answers SNMPv3 only on the
        # V200R0xx releases this reader targets; the default is asserted only
        # when the export also configures a v3 user or group.
        if not versions and v3_used:
            versions = {"v3"}
        snmp.versions = sorted(versions)
        snmp.v3_targets_without_privacy = sorted(set(snmp.v3_targets_without_privacy))

    def _ntp(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        ntp = model.ntp
        keys = set()
        for _, match in top_level(blocks, r"^ntp-service authentication-keyid\s+(\d+)\s+authentication-mode\b"):
            keys.add(match.group(1))
        for _, match in top_level(blocks, r"^ntp-service\s+unicast-(?:server|peer)\s+(?:ipv6\s+)?(\S+)(.*)$"):
            server, rest = match.group(1), match.group(2)
            ntp.servers.append(server)
            key = re.search(r"authentication-keyid\s+(\d+)", rest, re.IGNORECASE)
            if key and (not keys or key.group(1) in keys):
                ntp.authenticated_servers.append(server)
        ntp.servers = sorted(set(ntp.servers))
        ntp.authenticated_servers = sorted(set(ntp.authenticated_servers))
        ntp.enabled = bool(ntp.servers)
        ntp.authentication_enabled = bool(top_level(blocks, r"^ntp-service authentication enable\b"))
        ntp.server_authentication_exported = True

    def _logging(self, model: CommonFirewallModel, blocks: list[Block]) -> None:
        logging = model.logging
        # The information center is on by default (``info-center enable``).
        logging.enabled = not top_level(blocks, r"^undo info-center enable\b")
        logging.destinations = [
            block.header for block in blocks
            if re.match(r"^info-center loghost\s+(?:ipv6\s+)?\d", block.header, re.IGNORECASE)
        ]
        severities: dict[str, int] = {}
        for _, match in top_level(blocks, r"^info-center source\s+\S+\s+channel\s+(\S+)\s+log\s+(?:state\s+\S+\s+)?level\s+(\S+)"):
            channel = _CHANNELS.get(match.group(1), match.group(1).lower())
            level = _LEVELS.get(match.group(2).lower())
            if level is not None:
                severities[channel] = level
        for _, match in top_level(blocks, r"^info-center loghost\s+(\S+).*\blevel\s+(\S+)"):
            level = _LEVELS.get(match.group(2).lower())
            if level is not None:
                severities[f"loghost {match.group(1)}"] = level
        model.syslog.severities = severities

    def _banners(self, model: CommonFirewallModel, lines: list[str]) -> None:
        settings = model.system_settings
        continuation = banner_lines(lines)
        for number, raw in enumerate(lines, start=1):
            text = raw.strip()
            match = re.match(r'^header\s+(login|shell)\s+(information|file)\s+(.*)$', text, re.IGNORECASE)
            if not match or number in continuation:
                continue
            body = match.group(3)
            if match.group(2).lower() == "information":
                following = []
                cursor = number + 1
                while cursor in continuation:
                    following.append(lines[cursor - 1].strip())
                    cursor += 1
                delimiter = body[:1]
                body = " ".join([body, *following]).strip().strip(delimiter).strip()
            else:
                body = f"header {match.group(1)} file {body}"
            if not body:
                continue
            if match.group(1).lower() == "login":
                settings.pre_login_banner, settings.pre_login_banner_enabled = body, True
            else:
                settings.post_login_banner, settings.post_login_banner_enabled = body, True


__all__ = ["HuaweiVrpParser", "is_huawei_vrp", "secret_kind", "port_number"]
