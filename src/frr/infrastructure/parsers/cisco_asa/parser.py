import ipaddress
import re

from frr.domain.common_model import (
    FTD_OS_NAME,
    CommonFirewallModel,
    FirewallVendor,
    LocalUser,
    NatPolicy,
    OspfSettings,
    ParsedFirewallInventory,
    SecurityPolicy,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.cisco_asa import device_settings
from frr.infrastructure.parsers.generic import HeuristicParser


class CiscoAsaParser(HeuristicParser):
    plugin_name = "cisco_asa"
    capabilities = {"security_policies": True, "interfaces": True, "management": True}

    def __init__(self) -> None:
        super().__init__(FirewallVendor.CISCO_ASA, ("access-list", "nameif", "asa version"))

    #: An ACE line and the list it belongs to. ``remark`` is a comment carried
    #: in the same command and is not a rule, so counting it would report a
    #: shortfall on a complete parse.
    _ACE_LINE = re.compile(r"^access-list\s+(\S+)\s+(?!remark\b)\S", re.IGNORECASE)

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        """Count the access-list entries that filter transit traffic.

        A list applied only with ``access-class`` or ``snmp-server ... access``
        restricts administration, not traffic, and the parser deliberately
        moves it to management access rather than the rulebase. Counting those
        entries would report a shortfall on a complete parse -- 31 against 7 on
        one real switch whose remaining lists are all management restrictions.
        """
        lines = [line.strip() for line in config_text.splitlines()]
        management_only = self._management_only_acls(lines) | self._vpn_selector_only_acls(lines)
        entries = 0
        for line in lines:
            found = self._ACE_LINE.match(line)
            if found and found.group(1).lower() not in management_only:
                entries += 1
        return entries or None

    def _management_only_acls(self, lines: list[str]) -> set[str]:
        management: set[str] = set()
        traffic: set[str] = set()
        for line in lines:
            for pattern in self._MANAGEMENT_ACL_REFERENCES:
                found = pattern.match(line)
                if found:
                    management.add(found.group(1).lower())
            found = self._TRAFFIC_ACL_REFERENCE.match(line)
            if found:
                traffic.add(found.group(1).lower())
        return management - traffic

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        contexts = self._split_contexts(config_text)
        if not contexts:
            model = super().parse(config_text)
            model.os_name = "Cisco ASA"
            model.os_version = self._version(config_text)
            model.device_type = "Cisco ASA Firewall"
            ftd_version = self._ftd_version(config_text)
            if ftd_version or self._is_ftd(config_text):
                model.os_name = FTD_OS_NAME
                model.os_version = ftd_version
                model.device_type = FTD_OS_NAME
            self._apply_device_settings(model, config_text)
            self._enrich_asa_bindings(model, config_text)
            self._reclassify_management_acls(model, config_text)
            self._drop_vpn_selector_acls(model, config_text)
            self._apply_layer2_defaults(model, config_text)
            model.nat_policies = self._parse_nat_policies(config_text)
            self._parse_accounts_and_routing(model, config_text)
            return ParsedFirewallInventory(
                vendor=self.vendor,
                raw_config_hash=model.raw_config_hash,
                device_name=model.device_name,
                device_type=model.device_type,
                os_name=model.os_name,
                os_version=model.os_version,
                contexts=[model],
            )

        raw_hash = config_hash(config_text)
        hostname = self._hostname(config_text)
        version = self._version(config_text)
        parsed: list[CommonFirewallModel] = []
        for name, body in contexts:
            model = super().parse(body)
            model.raw_config_hash = raw_hash
            model.device_name = name
            model.device_type = "Cisco ASA Security Context"
            model.os_name = "Cisco ASA"
            model.os_version = version
            model.context_name = name
            model.context_type = "security-context"
            model.parent_device_name = hostname
            model.is_virtual = True
            model.system_settings.hostname = name
            model.nat_policies = self._parse_nat_policies(body)
            self._apply_device_settings(model, body)
            self._enrich_asa_bindings(model, body)
            self._drop_vpn_selector_acls(model, body)
            self._parse_accounts_and_routing(model, body)
            parsed.append(model)
        return ParsedFirewallInventory(
            vendor=self.vendor,
            raw_config_hash=raw_hash,
            device_name=hostname,
            device_type="Cisco ASA Firewall",
            os_name="Cisco ASA",
            os_version=version,
            contexts=parsed,
        )

    #: True on the ASA and FTD, False on the IOS family that subclasses this
    #: parser: the two differ in what some shared commands mean.
    _ASA_PLATFORM = True

    def _apply_device_settings(self, model: CommonFirewallModel, config_text: str) -> None:
        """Replace the settings the keyword reader gets wrong on Cisco syntax.

        See ``device_settings`` for what each reader fixes.  Run before the
        management-ACL reclassification, which adds sources of its own.
        """
        minutes, logout = device_settings.admin_timeout(config_text)
        model.system_settings.admin_timeout_minutes = minutes
        if logout is not None:
            model.system_settings.admin_session_logout_enabled = logout
        if self._ASA_PLATFORM:
            generic, sources = device_settings.asa_management_sources(config_text)
            kept = [source for source in model.management_access.allowed_sources if source not in generic]
            model.management_access.allowed_sources = sorted({*kept, *sources})
            model.management_access.subnet_sources = sorted(
                source for source in sources if "/" in source and not source.endswith(("/32", "/128", "/0"))
            )
            model.snmp.v3_targets_without_privacy = device_settings.asa_snmp_v3_targets_without_privacy(config_text)
        model.syslog.severities = device_settings.syslog_severities(config_text, require_enable=self._ASA_PLATFORM)
        model.vpn_configuration = device_settings.vpn_tunnels(config_text)
        model.vpn_crypto = device_settings.vpn_crypto(config_text, asa_platform=self._ASA_PLATFORM)
        model.schedules = device_settings.time_ranges(config_text)

    def _management_services_in(self, statement: str) -> set[str]:
        """``http <net> <mask> <if>`` and ``http server enable`` are ASDM.

        ASDM is served over HTTPS only; the ASA has no clear-text HTTP
        management listener (``http redirect`` only redirects to HTTPS).
        Recording the command's own word reported every ASA administered with
        ASDM as running clear-text HTTP management.  IOS writes its HTTP
        server as ``ip http ...``, which the shared reader handles.
        """
        found = super()._management_services_in(statement)
        if self._ASA_PLATFORM and statement.split()[:1] == ["http"]:
            return {"https"}
        return found

    #: Commands that apply an access list to the management plane rather than
    #: to traffic passing through the device.
    _MANAGEMENT_ACL_REFERENCES = (
        re.compile(r"^access-class\s+(\S+)\s+(?:in|out)\b", re.IGNORECASE),
        re.compile(r"^snmp-server\s+community\s+\S+\s+(?:ro|rw)?\s*(\S+)\s*$", re.IGNORECASE),
        re.compile(r"^snmp-server\s+group\s+.*\baccess\s+(\S+)", re.IGNORECASE),
        re.compile(r"^ntp\s+access-group\s+\S+\s+(\S+)", re.IGNORECASE),
        re.compile(r"^line\s+vty\b.*\baccess-class\s+(\S+)", re.IGNORECASE),
    )
    _TRAFFIC_ACL_REFERENCE = re.compile(r"^ip\s+access-group\s+(\S+)\s+(?:in|out)\b", re.IGNORECASE)

    def _parse_nat_policies(self, config_text: str) -> list[NatPolicy]:
        """Read object NAT and twice NAT.

        The ASA parser had no NAT code at all, so a translation that publishes
        an internal host was invisible and every NAT-aware control was inert on
        this vendor. ASA writes NAT two ways: indented inside an ``object
        network`` block, where the object itself is the real address, and as a
        top-level ``nat (real,mapped) source ...`` statement.
        """
        policies: list[NatPolicy] = []
        current_object: str | None = None
        object_address: str | None = None
        for raw in config_text.splitlines():
            line = raw.strip()
            lowered = line.lower()
            object_match = re.match(r"object\s+network\s+(\S+)", line, re.IGNORECASE)
            if object_match:
                current_object = object_match.group(1)
                object_address = None
                continue
            if current_object and raw.startswith((" ", "\t")):
                host = re.match(r"host\s+(\S+)", line, re.IGNORECASE)
                subnet = re.match(r"subnet\s+(\S+)\s+(\S+)", line, re.IGNORECASE)
                if host:
                    object_address = host.group(1)
                elif subnet:
                    object_address = f"{subnet.group(1)} {subnet.group(2)}"
            if line and not raw.startswith((" ", "\t")) and not lowered.startswith("nat "):
                current_object = None
                object_address = None
            if not lowered.startswith("nat "):
                continue
            interfaces = re.match(r"nat\s+\(([^,]+),([^)]+)\)", line, re.IGNORECASE)
            real_if = interfaces.group(1).strip() if interfaces else None
            mapped_if = interfaces.group(2).strip() if interfaces else None
            body = line[interfaces.end() :].strip() if interfaces else line[4:].strip()
            tokens = body.split()
            index = len(policies) + 1
            name = f"{real_if or 'any'} to {mapped_if or 'any'}"
            entry = NatPolicy(
                id=f"nat-{index}",
                name=name,
                source=None,
                destination=None,
                translated_source=None,
                translated_destination=None,
            )
            lowered_tokens = [token.lower() for token in tokens]
            if "source" in lowered_tokens:
                # Twice NAT: source <static|dynamic> REAL MAPPED
                #            [destination static MAPPED REAL]
                position = lowered_tokens.index("source")
                values = tokens[position + 2 : position + 4]
                if values:
                    entry.source = values[0]
                    entry.translated_source = values[1] if len(values) > 1 else None
                if "destination" in lowered_tokens:
                    # ``destination static MAPPED REAL``: the packet arrives
                    # addressed to MAPPED and is translated to REAL, so MAPPED is
                    # the original destination, not the translation.
                    position = lowered_tokens.index("destination")
                    values = tokens[position + 2 : position + 4]
                    if values:
                        entry.destination = values[0]
                        entry.translated_destination = values[1] if len(values) > 1 else None
                entry.name = f"{entry.source or 'any'} -> {entry.translated_source or 'any'} ({name})"
            elif lowered_tokens and lowered_tokens[0] in {"static", "dynamic"}:
                # Object NAT. The enclosing object holds the real address and
                # the statement gives the mapped one.
                mapped = tokens[1] if len(tokens) > 1 else None
                real = object_address or current_object
                if lowered_tokens[0] == "static":
                    # Static object NAT publishes the host: traffic arrives at
                    # the mapped address and is translated to the real one.
                    # Recorded as destination NAT to match how a FortiGate VIP
                    # and a PAN-OS destination-translation are modelled, so the
                    # same checks see the same shape across vendors.
                    entry.destination = mapped
                    entry.translated_destination = real
                else:
                    # Dynamic object NAT is outbound source translation only.
                    entry.source = real
                    entry.translated_source = mapped
                entry.name = f"{current_object or 'object'} -> {mapped or 'any'} ({name})"
            else:
                continue
            policies.append(entry)
        return policies

    def _apply_layer2_defaults(self, model: CommonFirewallModel, config_text: str) -> None:
        """Resolve global spanning-tree defaults onto the ports they cover.

        ``spanning-tree portfast edge bpduguard default`` enables BPDU Guard on
        every edge port without repeating the command per interface.  Counting
        only per-port commands would have reported 34 correctly protected ports
        on one switch as unprotected.
        """
        global_bpduguard = False
        global_portfast = False
        for raw in config_text.splitlines():
            line = raw.strip().lower()
            if re.match(r"spanning-tree\s+portfast\s+(?:edge\s+)?bpduguard\s+default$", line):
                global_bpduguard = True
            elif re.match(r"spanning-tree\s+portfast\s+(?:edge\s+)?default$", line):
                global_portfast = True
        if not (global_bpduguard or global_portfast):
            return
        for interface in model.interfaces:
            if interface.interface_type != "switchport":
                continue
            is_edge = interface.switchport_mode != "trunk"
            if global_portfast and is_edge:
                interface.portfast_enabled = True
            if global_bpduguard and interface.portfast_enabled:
                interface.bpdu_guard_enabled = True

    _VPN_SELECTOR_REFERENCE = re.compile(r"^crypto\s+map\s+\S+\s+\d+\s+match\s+address\s+(\S+)", re.IGNORECASE)
    _TRAFFIC_BINDING = re.compile(
        r"^(?:ip(?:v6)?\s+)?(?:access-group|traffic-filter)\s+(\S+)\s+(?:in|out|global)\b", re.IGNORECASE
    )

    def _vpn_selector_only_acls(self, lines: list[str]) -> set[str]:
        """Lists named by ``crypto map ... match address`` and bound to no traffic path."""
        selectors: set[str] = set()
        bound: set[str] = set()
        for line in lines:
            if found := self._VPN_SELECTOR_REFERENCE.match(line):
                selectors.add(found.group(1).lower())
            elif found := self._TRAFFIC_BINDING.match(line):
                bound.add(found.group(1).lower())
        # Only where the device applies a real rulebase: an export whose sole
        # list is a crypto selector keeps the result it always had.
        if not bound:
            return set()
        return selectors - bound

    def _drop_vpn_selector_acls(self, model: CommonFirewallModel, config_text: str) -> None:
        """Remove access lists that only select VPN traffic from the rulebase.

        ``crypto map M 1 match address ACL`` names the traffic that enters the
        tunnel; the list permits nothing through the firewall. Scored as a rule,
        the site-to-site list on a perimeter FTD (``|s2sAcl|<uuid>``) was
        reported as an allow rule with any service, no logging, no description
        and as the end of a rulebase without a deny-all.
        """
        selector_only = self._vpn_selector_only_acls([raw.strip() for raw in config_text.splitlines()])
        if selector_only:
            model.security_policies = [
                policy for policy in model.security_policies
                if (policy.rulebase_name or "").lower() not in selector_only
            ]

    def _reclassify_management_acls(self, model: CommonFirewallModel, config_text: str) -> None:
        """Move management-plane access lists out of the security rulebase.

        A numbered list applied with ``access-class``, ``snmp-server ... access``
        or ``ntp access-group`` restricts who may administer the device.  It
        never filters transit traffic, so assessing it as a firewall rule
        reported every entry as an allow rule with a broad destination and no
        logging: 81 findings on a switch whose five lists are all management
        restrictions.  The permitted sources are recorded as management access
        instead, which is what they actually express.
        """
        management: set[str] = set()
        traffic: set[str] = set()
        for raw in config_text.splitlines():
            line = raw.strip()
            for pattern in self._MANAGEMENT_ACL_REFERENCES:
                found = pattern.match(line)
                if found:
                    management.add(found.group(1).lower())
            found = self._TRAFFIC_ACL_REFERENCE.match(line)
            if found:
                traffic.add(found.group(1).lower())

        management_only = management - traffic
        if not management_only:
            return

        retained: list[SecurityPolicy] = []
        sources: set[str] = set(model.management_access.allowed_sources)
        for policy in model.security_policies:
            name = (policy.rulebase_name or "").lower()
            if name in management_only:
                if policy.action == "allow":
                    sources.update(policy.sources)
                continue
            retained.append(policy)
        model.security_policies = retained
        model.management_access.allowed_sources = sorted(sources)

    def _enrich_asa_bindings(self, model: CommonFirewallModel, config_text: str) -> None:
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        interfaces = {interface.name: interface for interface in model.interfaces}
        current = None
        for line in lines:
            interface_match = re.match(r"interface\s+(\S+)", line, re.IGNORECASE)
            if interface_match:
                current = interfaces.get(interface_match.group(1))
                if current:
                    current.parent_interface = (
                        current.name.split(".", 1)[0] if "." in current.name else None
                    )
                    current.interface_type = (
                        "subinterface" if current.parent_interface else "physical"
                    )
                continue
            if not current:
                continue
            # A ``switchport`` port operates at layer 2.  It has no address and
            # no security zone by design, so recording the mode stops those
            # being reported as missing configuration on switch exports.
            if re.match(r"switchport(\s|$)", line, re.IGNORECASE):
                current.interface_type = "switchport"
                switchport_vlan = re.match(
                    r"switchport\s+access\s+vlan\s+(\d+)", line, re.IGNORECASE
                )
                if switchport_vlan:
                    current.vlan_id = int(switchport_vlan.group(1))
                mode = re.match(r"switchport\s+mode\s+(\S+)", line, re.IGNORECASE)
                if mode:
                    current.switchport_mode = mode.group(1).lower()
                if re.match(r"switchport\s+nonegotiate\b", line, re.IGNORECASE):
                    current.negotiation_disabled = True
                if re.match(r"switchport\s+port-security\b", line, re.IGNORECASE):
                    current.port_security_enabled = True
                continue
            if re.match(r"spanning-tree\s+portfast\b", line, re.IGNORECASE):
                current.portfast_enabled = True
                continue
            if re.match(r"spanning-tree\s+bpduguard\s+enable\b", line, re.IGNORECASE):
                current.bpdu_guard_enabled = True
                continue
            vlan_match = re.match(r"vlan\s+(\d+)", line, re.IGNORECASE)
            if vlan_match:
                current.vlan_id = int(vlan_match.group(1))
                if current.interface_type != "switchport":
                    current.interface_type = "subinterface"
                continue
            ip_match = re.match(
                r"ip address\s+(\S+)\s+(\S+)", line, re.IGNORECASE
            )
            if ip_match:
                try:
                    network = ipaddress.ip_interface(
                        f"{ip_match.group(1)}/{ip_match.group(2)}"
                    ).network
                    current.network_prefixes = [str(network)]
                except ValueError:
                    pass

        zone_to_interface = {
            interface.zone.lower(): interface.name
            for interface in model.interfaces
            if interface.zone
        }
        for line in lines:
            management = re.match(r"(http|ssh|telnet)\s+.+\s+(\S+)$", line, re.IGNORECASE)
            if not management:
                continue
            service, logical_interface = management.groups()
            if self._ASA_PLATFORM and service.lower() == "http":
                service = "https"  # ASDM; see _management_services_in
            interface_name = zone_to_interface.get(logical_interface.lower())
            if interface_name and interface_name in interfaces:
                current_services = interfaces[interface_name].management_services
                interfaces[interface_name].management_services = sorted(
                    set([*current_services, service.lower()])
                )

        bindings: dict[str, tuple[str, str, str]] = {}
        # An access list the device never binds is not a traffic filter.  The
        # routing ACLs a route-map names in `match ip address` parse as
        # policies but select routes, so controls about traffic handling must
        # be able to tell the two apart.
        bound_acls: set[str] = set()
        # IOS, IOS-XE and NX-OS subclass this parser and bind a list with the
        # interface-level `ip access-group NAME in`, the VTY `access-class
        # NAME in` or the IPv6 `ipv6 traffic-filter NAME in` -- never with the
        # ASA's `access-group NAME in interface IF`.  Reading only the ASA form
        # marks every list on a switch unbound, which would silently drop every
        # control that asks whether a rule is enforced.
        for line in lines:
            other_bind = re.match(
                r"(?:ip(?:v6)?\s+)?(?:access-group|access-class|traffic-filter)\s+"
                r"(\S+)\s+(?:in|out)\b",
                line.strip(),
                re.IGNORECASE,
            )
            if other_bind:
                bound_acls.add(other_bind.group(1).lower())
        for line in lines:
            # `access-group NAME global` applies the list to every interface.
            # It is how a Firepower-managed chassis binds its generated list,
            # so a parser that reads only the per-interface form concludes the
            # device filters nothing.
            global_bind = re.match(r"access-group\s+(\S+)\s+global", line, re.IGNORECASE)
            if global_bind:
                bound_acls.add(global_bind.group(1).lower())
                continue
            match = re.match(
                r"access-group\s+(\S+)\s+(in|out)\s+interface\s+(\S+)",
                line,
                re.IGNORECASE,
            )
            if not match:
                continue
            acl_name, direction, logical_interface = match.groups()
            bound_acls.add(acl_name.lower())
            attached_interface = zone_to_interface.get(
                logical_interface.lower(), logical_interface
            )
            bindings[acl_name.lower()] = (
                attached_interface,
                direction.lower(),
                logical_interface,
            )

        # A manager names the rule it generated in a remark above the entries,
        # and names the policy holding it the same way.  Without this the
        # finding is titled after the entry's line number, which identifies
        # nothing in the console the reader has to open to act on it.
        rule_names: dict[str, str] = {}
        #: Every manager rule name, including the ``L5 RULE:`` form an FTD
        #: writes. Used only to label the entry (see below), never to rename it.
        rule_labels: dict[str, str] = {}
        for line in lines:
            remark = re.match(
                r"access-list\s+\S+\s+remark\s+rule-id\s+(\S+?):\s*"
                r"(?:L[47]\s+)?RULE:\s*(.+)$",
                line,
                re.IGNORECASE,
            )
            if remark:
                rule_names.setdefault(remark.group(1), remark.group(2).strip())
            label = re.match(
                r"access-list\s+\S+\s+remark\s+rule-id\s+(\S+?):\s*L\d+\s+RULE:\s*(.+)$",
                line,
                re.IGNORECASE,
            )
            if label:
                rule_labels.setdefault(label.group(1), label.group(2).strip())

        sequence_by_acl: dict[str, int] = {}
        policies_by_raw = {policy.raw: policy for policy in model.security_policies}
        retained = []
        # A remark documents the entries below it, up to the next remark.
        last_remark: dict[str, str] = {}
        for line in lines:
            remark_line = re.match(r"access-list\s+(\S+)\s+remark\s+(.+)$", line, re.IGNORECASE)
            if remark_line:
                last_remark[remark_line.group(1).lower()] = remark_line.group(2).strip()
                continue
            match = re.match(r"access-list\s+(\S+)\s+(.+)", line, re.IGNORECASE)
            if not match or " remark " in f" {line.lower()} ":
                continue
            policy = policies_by_raw.get(line)
            if policy is None:
                continue
            acl_name = match.group(1)
            sequence_by_acl[acl_name.lower()] = sequence_by_acl.get(acl_name.lower(), 0) + 1
            explicit = re.search(
                r"^access-list\s+\S+\s+line\s+(\d+)", line, re.IGNORECASE
            )
            sequence = int(explicit.group(1)) if explicit else sequence_by_acl[acl_name.lower()]
            policy.id = f"{acl_name}:{sequence}"
            policy.rulebase_name = acl_name
            policy.sequence = sequence
            policy.enforced = acl_name.lower() in bound_acls
            policy.description = last_remark.get(acl_name.lower())
            # Only Cisco Security Manager and Firepower Management Center write
            # `rule-id` into an ACE.  Its presence means the entry was generated
            # from a rule held in that manager: many entries carry one id, and
            # the rule's logging setting lives in the manager, not here.
            rule_id = re.search(r"\brule-id\s+(\S+)", line, re.IGNORECASE)
            if rule_id:
                identifier = rule_id.group(1)
                policy.rule_uid = f"{acl_name}:rule-id {identifier}"
                # The manager holds the logging setting and does not write it
                # into the export -- except here.  For the deny and trust
                # rules it generates, Firepower emits `event-log flow-start`,
                # `flow-end` or `both`, which states the setting outright: on
                # the DC01 export 26 of the 48 deny entries carry it, covering
                # 23 of the 38 deny rules.  Reporting those as unverifiable
                # asks a client to go and check something their own file
                # already answers.  Its absence is still not read as proof of
                # the opposite, so the remaining rules stay unverifiable.
                policy.logging_observable = "event-log" in line.lower()
                named = rule_names.get(identifier)
                if named:
                    policy.name = named
                else:
                    # The Action tracker lists the manager's rule-id, so the
                    # report must show it too or the two cannot be matched.
                    # The entry keeps its own line-number name: entries of one
                    # rule stay distinct, so how findings group is unchanged.
                    label = rule_labels.get(identifier)
                    policy.name = (
                        f"{policy.name} - {label} (rule-id {identifier})"
                        if label else f"{policy.name} (rule-id {identifier})"
                    )
            binding = bindings.get(acl_name.lower())
            if binding:
                policy.attached_interface, policy.direction, logical_interface = binding
                if policy.direction == "in":
                    policy.source_zones = [logical_interface]
                else:
                    policy.destination_zones = [logical_interface]
            retained.append(policy)
        model.security_policies = retained

    #: ``username NAME`` on its own, or with a privilege level but no secret,
    #: defines an account that can log in without proving anything.
    _USERNAME = re.compile(
        r"^username\s+(\S+)(?P<rest>.*)$", re.IGNORECASE
    )
    _CREDENTIAL = re.compile(
        r"\b(?:password|secret|view|pkcs12|attributes)\b", re.IGNORECASE
    )
    _NOPASSWORD = re.compile(r"\bnopassword\b", re.IGNORECASE)
    _PRIVILEGE = re.compile(r"\bprivilege\s+(\d+)", re.IGNORECASE)

    def _parse_accounts_and_routing(self, model: CommonFirewallModel, config_text: str) -> None:
        model.local_users = self._parse_local_users(config_text)
        model.ospf = self._parse_ospf(config_text)
        model.system_settings.password_expiry_days = self._password_lifetime(config_text)

    _PASSWORD_LIFETIME = re.compile(r"^\s*password-policy\s+lifetime\s+(\d+)\s*$", re.IGNORECASE | re.MULTILINE)

    def _password_lifetime(self, config_text: str) -> int | None:
        """``password-policy lifetime <days>``; 0 is the ASA's "never expires".

        It was never read, so every ASA with a lifetime was reported as
        enforcing no expiry at all -- and the report quoted the
        ``password-policy lifetime 60`` line as proof of "unlimited".
        """
        match = self._PASSWORD_LIFETIME.search(config_text)
        if not match:
            return None
        days = int(match.group(1))
        return days or None

    def _parse_local_users(self, config_text: str) -> list[LocalUser]:
        users: dict[str, LocalUser] = {}
        for raw in config_text.splitlines():
            match = self._USERNAME.match(raw.strip())
            if not match:
                continue
            name = match.group(1)
            rest = match.group("rest")
            privilege = self._PRIVILEGE.search(rest)
            has_credential = bool(self._CREDENTIAL.search(rest)) and not self._NOPASSWORD.search(rest)
            existing = users.get(name)
            # IOS spreads one account over several lines (`username x privilege
            # 15` then `username x secret 9 $9$...`), so a credential seen on
            # any of them belongs to the account.
            users[name] = LocalUser(
                name=name,
                authentication="local",
                password_set=has_credential or bool(existing and existing.password_set),
                privilege=privilege.group(1) if privilege else (existing.privilege if existing else None),
            )
        return list(users.values())

    _OSPF_PROCESS = re.compile(r"^router\s+(ospf|ospfv3)\s*(\S*)", re.IGNORECASE)
    _MAX_LSA = re.compile(r"^\s*max-lsa\s+(\d+)", re.IGNORECASE)

    def _parse_ospf(self, config_text: str) -> OspfSettings:
        instances: list[str] = []
        limit: int | None = None
        in_process = False
        for raw in config_text.splitlines():
            process = self._OSPF_PROCESS.match(raw.strip())
            if process:
                in_process = True
                instances.append(" ".join(part for part in process.groups() if part))
                continue
            if in_process and raw[:1].strip():
                in_process = False
            if not in_process:
                continue
            found = self._MAX_LSA.match(raw)
            if found:
                value = int(found.group(1))
                limit = value if limit is None else min(limit, value)
        if not instances:
            return OspfSettings()
        return OspfSettings(enabled=True, instances=instances, lsa_limit=limit)

    def _split_contexts(self, config_text: str) -> list[tuple[str, str]]:
        lines = config_text.splitlines()
        contexts: list[tuple[str, str]] = []
        current_name: str | None = None
        current: list[str] = []
        for line in lines:
            stripped = line.strip()
            match = re.match(r"context\s+(\S+)", stripped, re.IGNORECASE)
            if match:
                if current_name and current:
                    contexts.append((current_name, "\n".join(current)))
                current_name = match.group(1)
                current = []
                continue
            if current_name:
                if stripped.lower().startswith("context "):
                    continue
                current.append(line)
        if current_name and current:
            contexts.append((current_name, "\n".join(current)))
        return contexts

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"^hostname\s+(.+)$", config_text, re.MULTILINE | re.IGNORECASE)
        return match.group(1).strip() if match else None

    def _version(self, config_text: str) -> str | None:
        match = re.search(r"ASA Version\s+([\w.()]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None

    #: An FTD running-config (``system support diagnostic-cli`` then ``show
    #: running-config``) is ASA syntax but states ``NGFW Version 7.4.2.1`` where
    #: an ASA states ``ASA Version``; a captured session may also carry the
    #: ``show version`` banner ``Cisco Firepower 2110 Threat Defense v7.4.2.1``.
    _FTD_VERSION = (
        re.compile(r"^NGFW Version\s+(\d[\w.()-]*)", re.IGNORECASE | re.MULTILINE),
        re.compile(r"Threat Defense\b[^\n]*?\sv(\d+\.\d[\w.]*)", re.IGNORECASE),
        # ``show version``: ``Model : Cisco Firepower 2110 Threat Defense (77)
        # Version 7.4.2.1 (Build 172)``.
        re.compile(r"Threat Defense\b[^\n]*?\sVersion\s+(\d+\.\d[\w.]*)", re.IGNORECASE),
    )

    #: An FTD running-config whose version line was cut from the capture still
    #: shows what manages it: the ``show version`` banner, the remarks
    #: Firepower Management Center writes above each generated entry
    #: (``rule-id 268434432: ACCESS POLICY: ...``), and the ``trust`` verb,
    #: which only FTD has.  A Cisco Security Manager list is also named
    #: ``CSM_FW_ACL_`` on a plain ASA, so the list name alone is not used.
    _FTD_MARKERS = (
        re.compile(r"Firepower Threat Defense|Secure Firewall Threat Defense", re.IGNORECASE),
        re.compile(r"^access-list\s+\S+\s+remark\s+rule-id\s+\d+:\s*ACCESS POLICY:", re.IGNORECASE | re.MULTILINE),
        re.compile(r"^access-list\s+\S+\s+advanced\s+trust\b", re.IGNORECASE | re.MULTILINE),
        re.compile(r"^access-control-policy\b", re.IGNORECASE | re.MULTILINE),
    )

    def _is_ftd(self, config_text: str) -> bool:
        if re.search(r"^ASA Version\s", config_text, re.IGNORECASE | re.MULTILINE):
            return False
        return any(pattern.search(config_text) for pattern in self._FTD_MARKERS)

    def _ftd_version(self, config_text: str) -> str | None:
        for pattern in self._FTD_VERSION:
            match = pattern.search(config_text)
            if match:
                return match.group(1)
        return None
