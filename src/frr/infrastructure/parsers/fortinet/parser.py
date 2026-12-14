import ipaddress
import re

from frr.domain.common_model import (
    AaaSettings,
    AddressObject,
    Certificate,
    CommonFirewallModel,
    FirewallVendor,
    HighAvailability,
    Interface,
    LocalUser,
    LoggingSettings,
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    OspfSettings,
    ParsedFirewallInventory,
    PasswordPolicy,
    PolicyInspection,
    Route,
    ScheduleObject,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnConfiguration,
    VpnCryptoSettings,
)
from frr.infrastructure.parsers.base import VendorParser, config_hash
from frr.infrastructure.parsers.fortinet.central_auth import assess_central_auth


class FortinetParser(VendorParser):
    vendor = FirewallVendor.FORTINET
    plugin_name = "fortinet"
    capabilities = {
        "multi_context": True,
        "vdom": True,
        "security_policies": True,
        "interfaces": True,
        "routes": True,
        "objects": True,
    }

    #: A FortiOS export that defines only addresses, interfaces or routing
    #: matched none of the original markers, so it fell through to whichever
    #: later parser claimed it first -- Check Point, on the strength of
    #: ``set hostname``, which FortiOS also writes.
    indicators = (
        "#config-version=fg",
        "config firewall policy",
        "config firewall address",
        "config firewall addrgrp",
        "config firewall service",
        "config firewall vip",
        "config system global",
        "config system interface",
        "config system ha",
        "config system admin",
        "config router static",
        "config vpn ipsec",
        "fortigate",
        "fortios",
        "config vdom",
        "set srcintf",
    )

    def can_parse(self, config_text: str) -> bool:
        lowered = config_text.lower()
        return any(indicator in lowered for indicator in self.indicators)

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        """Entries in the table each VDOM actually filters with.

        A VDOM in NGFW policy-based mode filters with ``config firewall
        security-policy``; its ``config firewall policy`` only selects SSL
        inspection.  Counting that table instead made the rulebase-shortfall
        check compare 410 parsed rules with 5 expected, which can never report
        a loss.
        """
        lines = [line.rstrip() for line in config_text.splitlines()]
        sections = [lines for _, lines in self._split_vdoms(lines)] or [lines]
        total = 0
        for section in sections:
            stripped = [line.strip() for line in section if line.strip()]
            table = (
                "config firewall security-policy"
                if self._policy_based(stripped)
                else "config firewall policy"
            )
            total += self._count_table_entries(section, table)
        return total

    @staticmethod
    def _count_table_entries(lines: list[str], table: str) -> int:
        entries = 0
        depth = 0
        in_policy = False
        for raw in lines:
            line = raw.strip().lower()
            if not in_policy:
                if line == table:
                    in_policy = True
                    depth = 1
                continue
            if line.startswith("config "):
                depth += 1
            elif line == "end":
                depth -= 1
                if depth <= 0:
                    in_policy = False
            elif depth == 1 and line.startswith("edit "):
                entries += 1
        return entries

    def parse(self, config_text: str) -> CommonFirewallModel:
        return self.parse_inventory(config_text).primary

    def parse_inventory(self, config_text: str) -> ParsedFirewallInventory:
        raw_hash = config_hash(config_text)
        lines = [line.rstrip() for line in config_text.splitlines()]
        hostname = self._hostname(lines)
        model = self._model_name(lines)
        version = self._version(lines)
        vdoms = self._split_vdoms(lines)

        contexts: list[CommonFirewallModel] = [
            self._parse_context(
                "\n".join(self._global_lines(lines)),
                raw_hash=raw_hash,
                device_name=hostname,
                device_type=f"Fortinet FortiGate Firewall {model}" if model else "Fortinet FortiGate Firewall",
                os_version=version,
                context_name=hostname or self._exported_vdom_name(lines),
                context_type="physical",
                parent_device_name=None,
                is_virtual=False,
            )
        ]

        for name, context_lines in vdoms:
            contexts.append(
                self._parse_context(
                    "\n".join(context_lines),
                    raw_hash=raw_hash,
                    # Keep the physical chassis as the device identity so a
                    # finding reads "FGT-PRI-01 / PCI-DSS" and stays
                    # unambiguous when several firewalls share a VDOM name.
                    device_name=hostname or name,
                    device_type="Fortinet FortiGate Virtual Domain",
                    os_version=version,
                    context_name=name,
                    context_type="vdom",
                    parent_device_name=hostname,
                    is_virtual=True,
                )
            )

        if len(contexts) == 1:
            contexts[0] = self._parse_context(
                config_text,
                raw_hash=raw_hash,
                device_name=hostname,
                device_type=f"Fortinet FortiGate Firewall {model}" if model else "Fortinet FortiGate Firewall",
                os_version=version,
                context_name=hostname or self._exported_vdom_name(lines),
                context_type="physical",
                parent_device_name=None,
                is_virtual=False,
            )

        if len(contexts) > 1:
            # Interfaces are declared once, in the global scope, while zones
            # and rules live in each VDOM; the global context alone sees
            # neither, so every port there would read as governed by nothing.
            self._assign_interface_zones(
                contexts[0],
                [zone for context in contexts for zone in context.zone_details],
                [policy for context in contexts for policy in context.security_policies],
            )

        # Read across the whole export: the admin account is in `config global`
        # and its servers in the management VDOM, so no one context holds both.
        # It belongs to the context that answers for the appliance.
        contexts[0].aaa.central_auth = assess_central_auth(lines)

        return ParsedFirewallInventory(
            vendor=self.vendor,
            raw_config_hash=raw_hash,
            device_name=hostname,
            device_type=f"Fortinet FortiGate Firewall {model}" if model else "Fortinet FortiGate Firewall",
            os_name="FortiOS",
            os_version=version,
            contexts=contexts,
        )

    def _parse_context(
        self,
        config_text: str,
        raw_hash: str,
        device_name: str | None,
        device_type: str,
        os_version: str | None,
        context_name: str | None,
        context_type: str,
        parent_device_name: str | None,
        is_virtual: bool,
    ) -> CommonFirewallModel:
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        pre_banner, pre_enabled = self._banner(lines, "pre")
        post_banner, post_enabled = self._banner(lines, "post")
        # ``config system global`` is the appliance-wide block and appears once
        # in a global-scope export.  ``config system settings`` is per-VDOM (a
        # five-VDOM export contains five of them), so it says nothing about
        # whether the device-wide configuration is present.
        export_scope = (
            "device"
            if is_virtual or self._top_level_block(lines, "config system global")
            else "context-only"
        )
        policies = self._parse_policies(lines, context_name)
        interfaces = self._parse_interfaces(lines)
        model = CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=raw_hash,
            device_name=device_name,
            device_type=device_type,
            os_name="FortiOS",
            os_version=os_version,
            context_name=context_name,
            context_type=context_type,
            parent_device_name=parent_device_name,
            is_virtual=is_virtual,
            interfaces=interfaces,
            address_objects=self._parse_address_objects(lines),
            service_objects=self._parse_service_objects(lines),
            object_groups=self._parse_object_groups(lines),
            security_policies=policies,
            schedules=self._parse_schedules(lines),
            routes=self._parse_routes(lines),
            vpn_configuration=self._parse_vpn_configuration(lines),
            logging=self._parse_logging_settings(lines, policies),
            management_services=self._parse_management(lines),
            management_access=self._parse_management_access(lines),
            export_scope=export_scope,
            system_settings=SystemSettings(
                hostname=device_name,
                admin_timeout_minutes=self._admin_timeout(lines),
                password_policy=self._password_policy(lines),
                password_policy_settings=self._password_policy_settings(lines),
                password_expiry_days=self._password_expiry_days(lines),
                password_expiry_warning_days=self._password_expiry_warning_days(lines),
                pre_login_banner=pre_banner,
                pre_login_banner_enabled=pre_enabled,
                post_login_banner=post_banner,
                post_login_banner_enabled=post_enabled,
            ),
            snmp=self._parse_snmp(lines),
            ntp=self._parse_ntp(lines),
            aaa=self._parse_aaa(lines),
            local_users=self._parse_local_users(lines),
            ospf=self._parse_ospf(lines),
            vpn_crypto=self._parse_vpn_crypto(lines),
            certificates=self._parse_certificates(lines),
            high_availability=self._parse_high_availability(lines),
            nat_policies=self._parse_nat_policies(lines),
        )
        model.zone_details = self._parse_zones(lines)
        self._assign_interface_zones(model, model.zone_details, policies)
        return model

    def _assign_interface_zones(
        self,
        model: CommonFirewallModel,
        zone_details: list[NetworkZone],
        policies: list[SecurityPolicy],
    ) -> None:
        """Give each interface the security zone a FortiGate rule knows it by.

        The zone used to be the interface's ``set vdom`` -- ``root`` on every
        port of a single-VDOM device -- so every interface "had a zone" and
        the zone and VLAN controls could never find one that did not.  A VDOM
        is the context the interface belongs to, not a policy boundary.

        On FortiOS a rule names either a ``config system zone`` or the
        interface itself.  So a zone member takes its zone's name; an
        interface a live rule names directly (or that a ``srcintf any`` rule
        covers) is its own zone; and an interface that neither a zone nor a
        rule names is left without one, because no policy governs it.
        ``set role`` is a GUI label and filters nothing, so it is not used.
        """
        membership: dict[str, str] = {}
        for zone in zone_details:
            for member in zone.other_services:
                membership.setdefault(member, zone.name)
        named = {
            value
            for policy in policies
            if not policy.disabled
            for value in [*policy.source_zones, *policy.destination_zones]
        }
        covers_all = "any" in {value.lower() for value in named}
        for interface in model.interfaces:
            interface.zone = membership.get(interface.name) or (
                interface.name if covers_all or interface.name in named else None
            )
        model.zones = sorted(
            {interface.zone for interface in model.interfaces if interface.zone}
            | {zone.name for zone in model.zone_details}
        )

    def _parse_logging_settings(self, lines: list[str], policies: list[SecurityPolicy]) -> LoggingSettings:
        """Where the device actually sends its logs.

        ``enabled`` was set from whether any *policy* logged traffic, and the
        destination was the literal string "FortiOS policy logtraffic".  A
        FortiGate whose rules log but which sends nothing off-box therefore
        satisfied ``FRR-LOG-002`` -- the control that exists to find exactly
        that -- on every export.  The real destinations are the syslog and
        FortiAnalyzer blocks.
        """
        destinations: list[str] = []
        for section in (
            "config log syslogd setting",
            "config log syslogd2 setting",
            "config log syslogd3 setting",
            "config log syslogd4 setting",
            "config log fortianalyzer setting",
            "config log fortianalyzer2 setting",
            "config log fortianalyzer3 setting",
            "config log fortiguard setting",
        ):
            block = self._config_section(lines, section)
            if not block:
                continue
            if (self._setting(block, "status") or "").lower() not in {"enable", "enabled"}:
                continue
            servers = self._setting_values(block, "server")
            label = section.replace("config log ", "").replace(" setting", "")
            destinations.extend(servers or [f"{label} (no server stated)"])
        return LoggingSettings(
            enabled=bool(destinations),
            destinations=sorted(dict.fromkeys(destinations)),
            suppressed_traffic_events=self._suppressed_traffic_events(lines),
            dns_lookup_enabled=any(
                line.strip().lower() == "set fqdn enable" for line in lines
            ),
        )

    #: The destinations whose filter genuinely decides what is recorded.  The
    #: same `set forward-traffic disable` appears under `config log tap-device`
    #: on 10 of the exports held here, where it configures a packet-capture
    #: device rather than a log destination, and under `null-device`, which
    #: discards by definition.  Reading the directive without its block would
    #: report those as suppressed logging on every one of them.
    _REAL_LOG_DESTINATIONS = (
        "syslogd",
        "syslogd2",
        "syslogd3",
        "syslogd4",
        "fortianalyzer",
        "fortianalyzer2",
        "fortianalyzer3",
        "fortiguard",
        "memory",
        "disk",
        "webtrends",
    )
    #: `config log <destination> filter` switches off a whole class of traffic
    #: record while the destination itself stays enabled, so a device can ship
    #: logs and still keep no record of what it forwarded.
    _FORTIOS_TRAFFIC_FILTERS = {
        "forward-traffic": "forwarded traffic",
        "local-traffic": "traffic to the device itself",
        "multicast-traffic": "multicast traffic",
        "sniffer-traffic": "sniffer traffic",
    }

    def _suppressed_traffic_events(self, lines: list[str]) -> list[str]:
        suppressed: list[str] = []
        for destination in self._REAL_LOG_DESTINATIONS:
            block = self._config_section(lines, f"config log {destination} filter")
            if not block:
                continue
            for setting, description in self._FORTIOS_TRAFFIC_FILTERS.items():
                if (self._setting(block, setting) or "").lower() == "disable":
                    suppressed.append(f"{destination} filter: {setting} ({description})")
        return sorted(set(suppressed))

    def _parse_zones(self, lines: list[str]) -> list[NetworkZone]:
        """Read ``config system zone``.

        Zones were only ever inferred from the zone each interface names, so a
        zone that groups interfaces -- which is what a FortiGate zone is for --
        existed in the model only if some interface happened to name it.
        Fourteen exports here declare zones, 121 in total, and the model held
        one apiece.  A rule whose ``srcintf`` is a zone could not be scoped.
        """
        zones: list[NetworkZone] = []
        for name, block in self._config_edit_blocks(lines, "config system zone"):
            if not name:
                continue
            zones.append(
                NetworkZone(
                    name=name,
                    zone_type="zone",
                    # ``intrazone deny`` is the security-relevant setting on a
                    # FortiGate zone; the members are what it groups.
                    admin_services=[self._setting(block, "intrazone") or "allow"],
                    other_services=self._zone_members(block),
                )
            )
        return zones

    def _zone_members(self, block: list[str]) -> list[str]:
        """The interfaces a zone holds once every membership statement applies.

        FortiOS accepts ``set``/``select`` (replace the list), ``append``
        (add to it) and ``unselect`` (remove from it).  Only the first
        ``set interface`` was read, so a zone built with ``append`` lost
        members and those interfaces were reported as belonging to no zone.
        """
        members: list[str] = []
        for line in block:
            words = line.split(maxsplit=2)
            if len(words) < 3 or words[1].lower() != "interface":
                continue
            verb = words[0].lower()
            values = self._values(words[2])
            if verb in {"set", "select"}:
                members = list(values)
            elif verb == "append":
                members.extend(value for value in values if value not in members)
            elif verb == "unselect":
                members = [value for value in members if value not in values]
        return members

    def _parse_nat_policies(self, lines: list[str]) -> list[NatPolicy]:
        """Virtual IPs and central SNAT, including the forms with no ``extip``.

        A VIP that presents the *interface's own* address states ``extintf``
        and no ``extip``; requiring ``extip`` dropped 19 of 19 translations on
        one real export and 8 of 10 on another, so the report said the device
        performed no destination NAT at all.
        """
        policies: list[NatPolicy] = []
        for section in ("config firewall vip", "config firewall vip6"):
            for name, block in self._config_edit_blocks(lines, section):
                if not name:
                    continue
                external = self._setting(block, "extip")
                interface = self._setting(block, "extintf")
                mapped = self._setting_values(block, "mappedip")
                external_port = self._setting(block, "extport")
                mapped_port = self._setting(block, "mappedport")
                destination = external or (f"address of {interface}" if interface else None)
                if external_port:
                    destination = f"{destination or 'interface address'}:{external_port}"
                translated = ", ".join(mapped) if mapped else None
                if translated and mapped_port:
                    translated = f"{translated}:{mapped_port}"
                if not (destination or translated):
                    continue
                policies.append(
                    NatPolicy(
                        id=f"fortinet-vip-{name}",
                        name=name,
                        destination=destination,
                        translated_destination=translated,
                    )
                )
        for name, block in self._config_edit_blocks(lines, "config firewall central-snat-map"):
            sources = self._setting_values(block, "orig-addr")
            translated = self._setting_values(block, "nat-ippool")
            policies.append(
                NatPolicy(
                    id=f"fortinet-central-snat-{name or len(policies)}",
                    name=f"Central SNAT {name}".strip(),
                    source=", ".join(sources) or None,
                    destination=", ".join(self._setting_values(block, "dst-addr")) or None,
                    translated_source=", ".join(translated) or ("interface address" if not translated else None),
                )
            )
        return policies

    def _split_vdoms(self, lines: list[str]) -> list[tuple[str, list[str]]]:
        """Collect the configuration lines belonging to each VDOM.

        A FortiOS ``show full-configuration`` export does not keep every VDOM
        inside one ``config vdom`` block.  It first emits a declaration block
        that only names the VDOMs::

            config vdom
            edit root
            next
            edit MANAGEMENT
            next
            end

        and then repeats ``config vdom`` once per VDOM, with that VDOM's real
        configuration inside.  Scanning only the first block therefore yields
        the correct VDOM names with empty bodies and silently drops every
        firewall policy on the device, so all ``config vdom`` blocks are read
        and the lines for a repeated VDOM name are merged.
        """
        collected: dict[str, list[str]] = {}
        order: list[str] = []
        in_vdom = False
        depth = 0
        current_name: str | None = None

        for raw in lines:
            line = raw.strip()
            lowered = line.lower()
            if not in_vdom:
                if lowered == "config vdom":
                    in_vdom = True
                    depth = 1
                    current_name = None
                continue
            if depth == 1 and lowered.startswith("edit "):
                current_name = self._value_after(line, "edit")
                if current_name not in collected:
                    collected[current_name] = []
                    order.append(current_name)
                continue
            if depth == 1 and lowered == "next":
                current_name = None
                continue
            if depth == 1 and lowered == "end":
                in_vdom = False
                current_name = None
                continue
            if current_name:
                collected[current_name].append(raw)
            if lowered.startswith("config "):
                depth += 1
            elif lowered == "end":
                depth = max(1, depth - 1)
        return [(name, collected[name]) for name in order]

    def _global_lines(self, lines: list[str]) -> list[str]:
        output: list[str] = []
        in_vdom = False
        depth = 0
        for raw in lines:
            line = raw.strip().lower()
            if line == "config vdom" and not in_vdom:
                in_vdom = True
                depth = 1
                continue
            if in_vdom:
                if line.startswith("config "):
                    depth += 1
                elif line == "end":
                    depth -= 1
                    if depth <= 0:
                        in_vdom = False
                continue
            output.append(raw)
        return output

    def _policy_inspection(self, block: list[str]) -> PolicyInspection:
        """The security processing the rule applies to what it permits.

        A rule that permits SMB into a management network with no antivirus
        profile, or HTTPS with certificate inspection rather than deep
        inspection, is a different proposition from one that scans the traffic.
        The configuration states both, and reporting only the permitted
        services leaves the reader unable to tell them apart.
        """

        def profile(key: str) -> str | None:
            value = (self._setting(block, key) or "").strip().strip('"').strip("'")
            return value or None

        def flag(key: str) -> bool | None:
            value = (self._setting(block, key) or "").strip().lower()
            if not value:
                return None
            return value in {"enable", "enabled", "on", "all", "utm"}

        ssl_profile = (profile("ssl-ssh-profile") or "").lower()
        tls = None
        if ssl_profile:
            # FortiOS ships `certificate-inspection` and `deep-inspection`;
            # a custom profile name cannot be classified from the rule alone.
            tls = (
                "certificate"
                if "certificate" in ssl_profile
                else "deep"
                if "deep" in ssl_profile
                else "custom"
            )
        elif self._setting(block, "ssl-ssh-profile") is not None:
            tls = "none"
        return PolicyInspection(
            enabled=flag("utm-status"),
            tls_inspection=tls,
            intrusion_prevention=profile("ips-sensor"),
            antivirus=profile("av-profile"),
            web_filter=profile("webfilter-profile"),
            dns_filter=profile("dnsfilter-profile"),
            application_control=profile("application-list"),
            data_loss_prevention=profile("dlp-profile"),
            mode=profile("inspection-mode"),
            source_nat=flag("nat"),
            expires=flag("policy-expiry"),
            comment=profile("comments"),
        )

    #: Settings a policy-based rule matches on besides addresses and ports,
    #: prefixed so an application id and a category id of the same number stay
    #: distinct.
    _APPLICATION_SETTINGS = ("application", "app-category", "app-group", "url-category")
    _IDENTITY_SETTINGS = ("groups", "users", "fsso-groups")
    _INTERNET_SERVICE_SETTINGS = (
        "internet-service-name", "internet-service-group", "internet-service-custom",
        "internet-service-custom-group",
    )

    def _policy_based(self, lines: list[str]) -> bool:
        """``set ngfw-mode policy-based`` in this VDOM's ``config system settings``.

        In that mode ``config firewall policy`` only selects SSL inspection and
        authentication, and the allow/deny rulebase is ``config firewall
        security-policy``.  Reading the first as the rulebase on a real 7.4
        export gave 3 "rules" -- all SSL inspection entries -- to a VDOM with
        296 security policies, so every rule-based control ran on nothing.
        """
        settings = self._section_lines(lines, "config system settings")
        return any(
            (self._setting([line], "ngfw-mode") or "").strip('"').lower() == "policy-based"
            for line in settings
        )

    def _parse_policies(self, lines: list[str], context_name: str | None) -> list[SecurityPolicy]:
        if self._policy_based(lines):
            return self._parse_security_policies(lines, context_name)
        blocks = self._config_edit_blocks(lines, "config firewall policy")
        policies: list[SecurityPolicy] = []
        for index, (policy_id, block) in enumerate(blocks, start=1):
            name = self._setting(block, "name") or f"Policy {policy_id or index}"
            action_text = (self._setting(block, "action") or "deny").lower()
            status_text = (self._setting(block, "status") or "enable").lower()
            log_text = (self._setting(block, "logtraffic") or "").lower()
            srcintf = self._setting_values(block, "srcintf")
            dstintf = self._setting_values(block, "dstintf")
            sources, destinations, services = self._policy_endpoints(block)
            policies.append(
                SecurityPolicy(
                    id=f"{context_name or 'global'}:policy-{policy_id or index}",
                    name=name,
                    source_zones=srcintf,
                    destination_zones=dstintf,
                    sources=sources,
                    destinations=destinations,
                    services=services,
                    action="allow" if action_text in {"accept", "allow", "permit"} else "deny",
                    logging_enabled=log_text not in {"", "disable", "disabled", "off"},
                    disabled=status_text in {"disable", "disabled", "off"},
                    raw="; ".join(block),
                    inspection=self._policy_inspection(block),
                    description=(self._setting(block, "comments") or "").strip().strip('"') or None,
                    rulebase_name=f"{context_name or 'global'}:firewall-policy",
                    sequence=int(policy_id) if policy_id and policy_id.isdigit() else index,
                    evaluation_order=index,
                    direction="forward",
                    matched_identities=self._policy_values(block, self._IDENTITY_SETTINGS),
                    schedule=(self._setting(block, "schedule") or "").strip('"') or None,
                )
            )
        return policies

    _INTERNET_SERVICE_SOURCE_SETTINGS = (
        "internet-service-src-name", "internet-service-src-group", "internet-service-src-custom",
        "internet-service-src-custom-group",
    )

    def _policy_endpoints(self, block: list[str]) -> tuple[list[str], list[str], list[str]]:
        """Sources, destinations and services as the rule actually matches them.

        Two settings change what the address and service lists mean, and both
        were ignored.  ``set internet-service enable`` replaces the destination
        *and* the service with an Internet Service Database entry: a rule
        written ``LAN_NET_10.0.0.0 -> Zoom.us-Zoom.Meeting`` has no dstaddr and
        no service, so it read as "to any destination on any port" and was
        reported as shadowing 854 rules and overriding 44 deny rules on a
        1,434-rule export.  ``set dstaddr-negate enable`` (and its source and
        service forms) makes the list mean "everything except"; read plainly,
        the rule matched the opposite of what it does.

        Both are kept as named values (``internet-service-name:...``,
        ``not:...``) that resolve to no address or port, so the rule is never
        taken to cover traffic it does not.
        """
        def negated(key: str) -> bool:
            return (self._setting(block, f"{key}-negate") or "").strip().lower() == "enable"

        def listed(key: str) -> list[str]:
            values = self._setting_values(block, key)
            return [f"not:{value}" for value in values] if negated(key) else values

        sources = listed("srcaddr")
        destinations = listed("dstaddr")
        services = [self._normalize_service(value) for value in self._setting_values(block, "service")]
        if negated("service"):
            services = [f"not:{value}" for value in services]
        if (self._setting(block, "internet-service-src") or "").strip().lower() == "enable":
            sources = [*sources, *self._policy_values(block, self._INTERNET_SERVICE_SOURCE_SETTINGS, prefix=True)]
        if (self._setting(block, "internet-service") or "").strip().lower() == "enable" or any(
            self._setting(block, key) for key in self._INTERNET_SERVICE_SETTINGS
        ):
            named = self._policy_values(block, self._INTERNET_SERVICE_SETTINGS, prefix=True)
            destinations = [*destinations, *named]
            # The database entry carries its own ports; an empty service list
            # would otherwise read as every port.
            if not services:
                services = list(named)
        return sources, destinations, services

    def _policy_values(self, block: list[str], keys: tuple[str, ...], prefix: bool = False) -> list[str]:
        values: list[str] = []
        for key in keys:
            values.extend(f"{key}:{value}" if prefix else value for value in self._setting_values(block, key))
        return values

    def _parse_security_policies(self, lines: list[str], context_name: str | None) -> list[SecurityPolicy]:
        """The rulebase of a VDOM in NGFW policy-based mode.

        Order is the order of the entries, not their ids: FortiOS evaluates
        security policies top down as listed, and an id is only a handle -- on
        the reference export the first rule is ``edit 209`` and the next
        ``edit 348``.  ``evaluation_order`` is therefore the position, and
        ``sequence`` the id the export and the proof lookup name.
        """
        policies: list[SecurityPolicy] = []
        scope = context_name or "global"
        for position, (policy_id, block) in enumerate(
            self._config_edit_blocks(lines, "config firewall security-policy"), start=1
        ):
            name = self._setting(block, "name") or f"Security policy {policy_id or position}"
            action_text = (self._setting(block, "action") or "deny").lower()
            status_text = (self._setting(block, "status") or "enable").lower()
            log_text = (self._setting(block, "logtraffic") or "").lower()
            sources, destinations, services = self._policy_endpoints(block)
            policies.append(
                SecurityPolicy(
                    id=f"{scope}:policy-{policy_id or position}",
                    name=name,
                    source_zones=self._setting_values(block, "srcintf"),
                    destination_zones=self._setting_values(block, "dstintf"),
                    sources=sources,
                    destinations=destinations,
                    # No service on an application rule means the application's
                    # own ports (or any port); the application list narrows it.
                    services=services,
                    action="allow" if action_text in {"accept", "allow", "permit"} else "deny",
                    logging_enabled=log_text not in {"", "disable", "disabled", "off"},
                    disabled=status_text in {"disable", "disabled", "off"},
                    raw="; ".join(block),
                    inspection=self._policy_inspection(block),
                    description=(self._setting(block, "comments") or "").strip().strip('"') or None,
                    rulebase_name=f"{scope}:security-policy",
                    sequence=int(policy_id) if policy_id and policy_id.isdigit() else position,
                    evaluation_order=position,
                    direction="forward",
                    matched_identities=self._policy_values(block, self._IDENTITY_SETTINGS),
                    applications=self._policy_values(block, self._APPLICATION_SETTINGS, prefix=True),
                    schedule=(self._setting(block, "schedule") or "").strip('"') or None,
                )
            )
        return policies

    def _parse_interfaces(self, lines: list[str]) -> list[Interface]:
        interfaces: list[Interface] = []
        members: dict[str, str] = {}
        for name, block in self._config_edit_blocks(lines, "config system interface"):
            ip = self._setting(block, "ip")
            status = (self._setting(block, "status") or "up").lower()
            allowaccess = self._setting_values(block, "allowaccess")
            vlan_text = self._setting(block, "vlanid")
            parent = self._setting(block, "interface")
            vrf = self._setting(block, "vrf")
            prefixes: list[str] = []
            if ip:
                parts = ip.split()
                if len(parts) >= 2:
                    try:
                        prefixes = [str(ipaddress.ip_interface(f"{parts[0]}/{parts[1]}").network)]
                    except ValueError:
                        pass
            interfaces.append(
                Interface(
                    name=name or f"interface-{len(interfaces) + 1}",
                    # Assigned from zone membership and the rules once both are
                    # read; see ``_assign_interface_zones``.
                    zone=None,
                    ip_address=ip,
                    enabled=status not in {"down", "disable", "disabled"},
                    management_services=[service.lower() for service in allowaccess],
                    parent_interface=parent,
                    interface_type="vlan" if vlan_text else "physical",
                    vlan_id=int(vlan_text) if vlan_text and vlan_text.isdigit() else None,
                    vrf=vrf,
                    network_prefixes=prefixes,
                )
            )
            if (self._setting(block, "type") or "").lower() in {"aggregate", "redundant"}:
                members.update({member: interfaces[-1].name for member in self._setting_values(block, "member")})
        # An aggregate or redundant interface holds the address and the zone;
        # its member ports carry its traffic with neither, and read as idle
        # unless they point at it.
        for interface in interfaces:
            if interface.name in members and not interface.parent_interface:
                interface.parent_interface = members[interface.name]
        return interfaces

    _ADDRESS_MASK = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})$")

    @classmethod
    def _cidr(cls, value: str | None) -> str | None:
        """``10.0.0.0 255.255.255.0`` as ``10.0.0.0/24``.

        FortiOS exports every subnet, route and trusted host as an address and
        a dotted mask.  The reachability matcher, the NAT index and the route
        lookup parse values with ``ip_network``, which reads neither the pair
        nor its text, so a route only ever matched a value spelt identically:
        REACH-001 almost never fired on a FortiGate and NAT overlap compared
        strings.  The proof line still quotes the configuration as written;
        only the model value is normalised.  A non-contiguous mask, which no
        prefix length can express, is kept as written.
        """
        if not value:
            return value
        match = cls._ADDRESS_MASK.match(value.strip())
        if not match:
            return value
        try:
            return str(ipaddress.IPv4Network(f"{match.group(1)}/{match.group(2)}", strict=False))
        except ValueError:
            return value

    def _address_range(self, block: list[str]) -> str | None:
        """``type iprange`` as ``start-end``, not as its first address.

        Keeping only ``start-ip`` turned a 375-object export of address ranges
        into 375 single hosts, so a rule admitting a whole range read as a rule
        admitting one server and the range never appeared in the review.  A
        range that is exactly one network (``10.0.0.0-10.0.0.255``) is written
        as that network, so the matchers that read only prefixes can use it.
        """
        start = self._setting(block, "start-ip")
        if not start:
            return None
        end = self._setting(block, "end-ip")
        if not end or end == start:
            return start
        try:
            networks = list(
                ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end))
            )
        except (ValueError, TypeError):
            networks = []
        return str(networks[0]) if len(networks) == 1 else f"{start}-{end}"

    def _parse_address_objects(self, lines: list[str]) -> list[AddressObject]:
        objects: list[AddressObject] = []
        # ``config firewall address6`` holds the IPv6 objects and was read by
        # nobody, so an IPv6 rule named objects the model did not contain.
        ipv4 = self._config_edit_blocks(lines, "config firewall address")
        ipv6 = self._config_edit_blocks(lines, "config firewall address6")
        # ``all`` is defined in both namespaces (0.0.0.0/0 and ::/0) and the
        # model addresses objects by name, so the IPv6 entry would silently
        # redefine what every IPv4 rule naming ``all`` resolves to.
        taken = {name for name, _ in ipv4}
        blocks = [*ipv4, *[(name, block) for name, block in ipv6 if name not in taken]]
        for name, block in blocks:
            value = (
                self._cidr(self._setting(block, "subnet"))
                or self._setting(block, "ip6")
                or self._setting(block, "fqdn")
                or self._address_range(block)
            )
            if name:
                # An entry whose address is not written in the file is still a
                # defined object. Dropping it made every rule that names it look
                # like a reference to something undefined. A dynamic object
                # genuinely has no address here -- its membership is resolved at
                # run time -- so say that rather than implying a parse failure.
                if not value:
                    kind = (self._setting(block, "type") or "").strip('"').lower()
                    value = (
                        f"Resolved at run time (type {kind})"
                        if kind in {"dynamic", "geography", "mac", "interface-subnet"}
                        else f"Address not extracted{f' (type {kind})' if kind else ''}"
                    )
                objects.append(AddressObject(name=name, value=value))
        # A FortiGate rule publishes a server by naming the virtual IP as its
        # destination (``set dstaddr "VIP-WEB"``).  The VIP is not in
        # ``config firewall address``, so the name resolved to nothing: the
        # path could not reach the NAT that translates it, nor the route to the
        # mapped server.  What the rule matches is the external address.
        taken = {item.name for item in objects}
        for section in ("config firewall vip", "config firewall vip6"):
            for name, block in self._config_edit_blocks(lines, section):
                external = self._setting(block, "extip")
                if name and external and name not in taken:
                    taken.add(name)
                    objects.append(AddressObject(name=name, value=external))
        return objects

    def _parse_object_groups(self, lines: list[str]) -> list[ObjectGroup]:
        """Read the address and service groups a policy may name instead of members.

        ``config firewall addrgrp`` was never collected, so a rule whose source
        or destination is a group resolved to nothing and every scope-based
        check assessed it blind.  On the reference export that was 323
        references across 133 of 420 policies.
        """
        groups: list[ObjectGroup] = []
        for section, kind in (
            ("config firewall addrgrp", "address"),
            # The IPv6 address groups were read by nobody: one real export
            # defines 120 of them and every rule naming one resolved to
            # nothing.
            ("config firewall addrgrp6", "address"),
            ("config firewall service group", "service"),
        ):
            for name, block in self._config_edit_blocks(lines, section):
                if not name:
                    continue
                groups.append(
                    ObjectGroup(name=name, members=self._setting_values(block, "member"), kind=kind)
                )
        return groups

    def _parse_schedules(self, lines: list[str]) -> list[ScheduleObject]:
        """The named time windows rules can be limited to.

        A rule naming a one-time schedule stops matching when it ends. Read
        only by name, a rule for a 2025 internship looked as current as a
        permanent one, and a shadow of it was advised as "delete the later
        rule" when the real problem was that the earlier rule made the
        temporary access permanent.
        """

        def stamp(text: str | None) -> str | None:
            # FortiOS writes "HH:MM YYYY/MM/DD".
            match = re.match(r"(\d{1,2}):(\d{2})\s+(\d{4})/(\d{1,2})/(\d{1,2})", (text or "").strip())
            if not match:
                return None
            hour, minute, year, month, day = match.groups()
            return f"{year}-{int(month):02d}-{int(day):02d} {int(hour):02d}:{minute}"

        schedules: list[ScheduleObject] = []
        for name, block in self._config_edit_blocks(lines, "config firewall schedule onetime"):
            if name:
                schedules.append(ScheduleObject(
                    name=name, kind="onetime",
                    start=stamp(self._setting(block, "start")), end=stamp(self._setting(block, "end")),
                ))
        for name, block in self._config_edit_blocks(lines, "config firewall schedule recurring"):
            if name:
                schedules.append(ScheduleObject(
                    name=name, kind="recurring", days=self._setting_values(block, "day"),
                    start=self._setting(block, "start"), end=self._setting(block, "end"),
                ))
        for name, block in self._config_edit_blocks(lines, "config firewall schedule group"):
            if name:
                schedules.append(ScheduleObject(name=name, kind="group", members=self._setting_values(block, "member")))
        return schedules

    def _parse_service_objects(self, lines: list[str]) -> list[ServiceObject]:
        """Read custom service objects, keeping what each one actually restricts.

        ``set protocol IP`` alone permits every IP protocol; the same setting
        with ``set protocol-number 47`` permits GRE and nothing else. The port
        field previously fell back to the object's *name*, so both arrived as
        ``ip/<name>`` and a check could not tell "GRE only" from "anything".
        """
        services: list[ServiceObject] = []
        for name, block in self._config_edit_blocks(lines, "config firewall service custom"):
            protocol = (self._setting(block, "protocol") or "tcp/udp").lower()
            port = self._setting(block, "tcp-portrange") or self._setting(block, "udp-portrange")
            if not name:
                continue
            if protocol == "ip" and not port:
                number = self._setting(block, "protocol-number")
                services.append(ServiceObject(name=name, protocol="ip", port=number if number else None))
                continue
            entries = self._service_entries(block)
            opened = sorted({entry.split("/", 1)[0] for entry in entries})
            services.append(
                ServiceObject(
                    name=name,
                    # The protocols the ranges actually name, not the object's
                    # `tcp/udp` default, which it keeps whichever range is set.
                    protocol="/".join(opened) if opened else protocol,
                    port=self._normalize_service(port or name),
                    entries=entries,
                )
            )
        return services

    def _service_entries(self, block: list[str]) -> list[str]:
        """``tcp/2049``, ``udp/53``, ``tcp/80-81`` -- one per range the object opens.

        A range may carry a source part (``80:1024-65535``); the destination
        port is what the rule opens, so only that is kept.
        """
        entries: list[str] = []
        for protocol in ("tcp", "udp", "sctp"):
            for item in self._setting_values(block, f"{protocol}-portrange"):
                destination = item.split(":", 1)[0].strip()
                if destination:
                    entries.append(f"{protocol}/{destination}")
        if not entries:
            kind = (self._setting(block, "protocol") or "").strip().lower()
            if kind in {"icmp", "icmp6"}:
                entries.append(kind)
        return list(dict.fromkeys(entries))

    def _parse_routes(self, lines: list[str]) -> list[Route]:
        """Read every static route, including the ones with no next-hop address.

        A route bound to a tunnel or point-to-point interface states ``device``
        and no ``gateway``, and a blackhole route states neither.  Requiring a
        gateway discarded those: 29 of 108 routes on one real FortiGate export
        and 40 of 2,030 on another, every one of them a destination reached
        over an IPsec tunnel -- precisely the routes exposure placement needs.
        """
        routes: list[Route] = []
        for section in ("config router static", "config router static6"):
            for _, block in self._config_edit_blocks(lines, section):
                destination = self._cidr(self._setting(block, "dst")) or (
                    "::/0" if section.endswith("6") else "0.0.0.0/0"
                )
                routes.append(
                    Route(
                        destination=destination,
                        gateway=self._setting(block, "gateway"),
                        interface=self._setting(block, "device"),
                    )
                )
        return routes

    #: ``set admin-telnet enable`` in ``config system global`` turns the
    #: administrative daemon on; the interface's ``allowaccess`` decides where
    #: it answers.  Those two are where FortiOS states management access.
    _ADMIN_DAEMON = re.compile(r"^set admin-(telnet|ssh|https?|scp)\s+(\S+)")
    _ENABLED = {"enable", "1", "yes", "on"}

    def _parse_management(self, lines: list[str]) -> list[str]:
        """The services the device answers administratively.

        Every line in the file used to be scanned for the words ``ssh``,
        ``https``, ``http``, ``telnet`` and ``snmp``, so a service object named
        ``http``, a webfilter pattern or a firewall rule permitting telnet
        registered as management access being enabled on the appliance.  On a
        real 1,434-rule FortiGate whose interfaces allow nothing but ``ping``,
        that published "clear-text management service enabled (telnet or HTTP)"
        as a high-severity finding, and "clear-text SNMP enabled" beside it.
        """
        services: set[str] = set()
        for line in lines:
            lowered = line.strip().lower()
            if lowered.startswith("set allowaccess"):
                services.update(value.lower() for value in self._values(line.split(maxsplit=2)[-1]))
                continue
            daemon = self._ADMIN_DAEMON.match(lowered)
            if daemon and daemon.group(2) in self._ENABLED:
                services.add(daemon.group(1))
        return sorted(services)

    _TRUSTHOST = re.compile(r"^set (ip6-)?trusthost\d+\s+(.+)$", re.IGNORECASE)
    _UNSET_TRUSTHOSTS = {"0.0.0.0/0", "::/0", "::/0 ::/0"}

    def _parse_management_access(self, lines: list[str]) -> ManagementAccess:
        """The sources each administrator may log in from.

        FortiOS writes all ten ``trusthostN`` slots in a full export, and an
        unused slot reads ``0.0.0.0 0.0.0.0``.  An administrator is restricted
        only when some slot names a real network; when every slot is the zero
        entry -- or none is written, which is the default -- the account
        answers from anywhere.  The zero pair used to be kept verbatim, which
        nothing recognised as "any", so an unrestricted administrator read as
        restricted to a source called ``0.0.0.0 0.0.0.0``.
        """
        sources: set[str] = set()
        for _, block in self._config_edit_blocks(lines, "config system admin"):
            restricted: list[str] = []
            for line in block:
                match = self._TRUSTHOST.match(line.strip())
                if not match:
                    continue
                value = self._cidr(" ".join(self._values(match.group(2))))
                if value and value not in self._UNSET_TRUSTHOSTS:
                    restricted.append(value)
            sources.update(restricted or ["0.0.0.0/0"])
        return ManagementAccess(allowed_sources=sorted(sources))

    def _parse_snmp(self, lines: list[str]) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        for name, block in self._config_edit_blocks(lines, "config system snmp community"):
            communities.add(name)
            for line in block:
                lowered = line.lower()
                if "query-v1-status enable" in lowered:
                    versions.add("v1")
                if "query-v2c-status enable" in lowered:
                    versions.add("v2c")
        for name, _ in self._config_edit_blocks(lines, "config system snmp user"):
            versions.add("v3")
            views.add(name)
        enabled = bool(versions or communities) or any("snmp" in line.lower() for line in lines)
        return SnmpSettings(enabled=enabled, versions=sorted(versions), communities=sorted(communities), views=sorted(views))

    def _parse_ntp(self, lines: list[str]) -> NtpSettings:
        """Read time synchronisation from ``config system ntp`` only.

        A previous pass scanned every line in the export for ``set server``,
        which is written by unrelated sections: ``system email-server``,
        ``system health-check-fortiguard`` and ``system ftm-push`` contributed
        ``mail.example.com``, ``www.fortinet.com`` and an empty string to the NTP
        server list on the reference device.  ``enabled`` was true whenever the
        letters "ntp" appeared anywhere, and ``authentication_enabled`` matched
        "authentication enable" anywhere in 139,000 lines.  Every NTP finding
        rested on that evidence.
        """
        section = self._section_lines(lines, "config system ntp")
        if not section:
            return NtpSettings(enabled=False, servers=[], authentication_enabled=False)
        servers: set[str] = set()
        for _, block in self._config_edit_blocks(section, "config ntpserver"):
            servers.update(self._setting_values(block, "server"))
        # A device using the vendor pool names no server of its own.
        pool = (self._setting(section, "type") or "").lower() in {"fortiguard", ""}
        sync = (self._setting(section, "ntpsync") or "").lower()
        # FortiOS states authentication per server inside ``config ntpserver``,
        # so where that block exists the export is authoritative on the
        # question.  Without saying so, ``FRR-NTP-002`` returned early and the
        # control could never fire on a FortiGate -- eight devices in the
        # intake batch where the comparison tool reports unauthenticated time
        # sources and FRR reported nothing.
        authenticated: set[str] = set()
        blocks = self._config_edit_blocks(section, "config ntpserver")
        for _, block in blocks:
            if (self._setting(block, "authentication") or "").lower() == "enable":
                authenticated.update(self._setting_values(block, "server"))
        return NtpSettings(
            enabled=sync not in {"disable", "disabled", "off"} and (bool(servers) or pool),
            servers=sorted(value for value in servers if value.strip()),
            authentication_enabled=bool(authenticated),
            authenticated_servers=sorted(authenticated),
            server_authentication_exported=bool(blocks),
        )

    def _section_lines(self, lines: list[str], section: str) -> list[str]:
        """Return the lines inside every occurrence of a top-level section.

        Nested ``config``/``end`` pairs are tracked so a section that contains
        sub-blocks is not truncated at the first ``end`` -- the defect class
        that previously dropped a device's whole rulebase.
        """
        collected: list[str] = []
        depth = 0
        section_l = section.lower()
        for line in lines:
            lowered = line.lower()
            if depth == 0:
                if lowered == section_l:
                    depth = 1
                continue
            if lowered.startswith("config "):
                depth += 1
            elif lowered == "end":
                depth -= 1
                if depth == 0:
                    continue
            collected.append(line)
        return collected

    #: ``set two-factor <method>`` names the second factor. The sibling
    #: ``two-factor-*-expiry`` settings are timers, not methods, and matching on
    #: the prefix collected five of them per device as configured methods.
    _AAA_METHOD_SETTINGS = ("two-factor", "remote-auth")

    def _parse_aaa(self, lines: list[str]) -> AaaSettings:
        """Read administrator authentication from the admin blocks.

        Methods were previously any line in the export containing
        ``set two-factor``, ``set remote-auth`` or ``set accprofile``. That
        collected expiry timers as methods and, worse, recorded
        ``set remote-auth disable`` as a configured method -- a disabled setting
        counted as evidence that it was in use.
        """
        radius = [name for name, _ in self._config_edit_blocks(lines, "config user radius")]
        tacacs = [name for name, _ in self._config_edit_blocks(lines, "config user tacacs+")]
        methods: list[str] = []
        for name, block in self._config_edit_blocks(lines, "config system admin"):
            for key in self._AAA_METHOD_SETTINGS:
                value = (self._setting(block, key) or "").strip().strip('"')
                if not value or value.lower() in {"disable", "disabled", "off", "none"}:
                    continue
                methods.append(f"{name}: {key} {value}" if name else f"{key} {value}")
        return AaaSettings(
            radius_servers=radius,
            tacacs_servers=tacacs,
            authentication_methods=list(dict.fromkeys(methods)),
        )

    #: A FortiOS account authenticates locally unless one of these delegates it.
    _REMOTE_AUTH_SETTINGS = ("remote-auth", "remote-group", "ldap-server", "radius-server", "tacacs+-server")

    def _parse_local_users(self, lines: list[str]) -> list[LocalUser]:
        """Read administrator and local user accounts and how each proves identity.

        An account may authenticate by password, by SSH key, by certificate, or
        by delegating to a remote directory. Only an account that does none of
        those has no credential at all.
        """
        users: list[LocalUser] = []
        for name, block in self._config_edit_blocks(lines, "config system admin"):
            users.append(self._local_user(name, block, privilege=self._setting(block, "accprofile")))
        for name, block in self._config_edit_blocks(lines, "config user local"):
            users.append(self._local_user(name, block, privilege=None))
        return users

    def _local_user(self, name: str, block: list[str], privilege: str | None) -> LocalUser:
        """Read the account and how it proves identity.

        ``password_set`` records only whether a password is configured. It used
        to be forced to ``True`` for every account that authenticated by some
        other means, which made the field a statement about the check's
        conclusion rather than about the export -- so ``fcnac``, an account with
        ``set remote-auth enable`` and no password at all, read as having one.
        The method is carried in ``authentication``, and it is the method the
        passwordless control reasons about.
        """
        password = bool(self._setting(block, "password") or self._setting(block, "passwd"))
        if self._delegates_authentication(block):
            method = "remote"
        elif self._has_value(block, "peer-auth") or self._has_value(block, "ssh-certificate"):
            method = "certificate"
        elif any(self._has_value(block, f"ssh-public-key{index}") for index in (1, 2, 3)):
            method = "key"
        else:
            method = "local"
        return LocalUser(name=name, authentication=method, password_set=password, privilege=privilege)

    def _delegates_authentication(self, block: list[str]) -> bool:
        if (self._setting(block, "type") or "").lower() in {"radius", "tacacs+", "ldap"}:
            return True
        return any(self._has_value(block, key) for key in self._REMOTE_AUTH_SETTINGS)

    def _has_value(self, block: list[str], key: str) -> bool:
        """True when the setting is present and not switched off.

        ``set remote-auth disable`` is the FortiOS way of saying the account
        authenticates locally, and ``set ssh-certificate ''`` is how it says no
        certificate is bound.  Reading either as delegation would hide exactly
        the accounts this exists to find.
        """
        value = (self._setting(block, key) or "").strip().strip('"').strip("'").lower()
        return bool(value) and value not in {"disable", "disabled", "off", "none", "0"}

    def _parse_ospf(self, lines: list[str]) -> OspfSettings:
        instances = [
            section
            for section in ("config router ospf", "config router ospf6")
            if self._config_section(lines, section)
        ]
        if not instances:
            return OspfSettings()
        limit: int | None = None
        declared: int | None = None
        for section in instances:
            block = self._config_section(lines, section)
            value = self._setting(block, "database-overflow-max-lsas") or self._setting(block, "max-lsa")
            if not (value and value.isdigit()):
                continue
            declared = int(value) if declared is None else min(declared, int(value))
            # `set database-overflow-max-lsas 10000` sits next to
            # `set database-overflow disable` on a real FortiGate, and the
            # number enforces nothing while the feature is off. Reading the
            # number alone reported the control as met on a device where Nipper
            # correctly showed the maximum as 0.
            overflow = (self._setting(block, "database-overflow") or "").strip().lower()
            if "database-overflow-max-lsas" in "\n".join(block) and overflow != "enable":
                continue
            limit = int(value) if limit is None else min(limit, int(value))
        return OspfSettings(
            enabled=True,
            instances=[section.removeprefix("config router ") for section in instances],
            lsa_limit=limit,
            lsa_limit_declared=declared,
        )

    def _password_expiry_warning_days(self, lines: list[str]) -> int | None:
        block = self._config_section(lines, "config system password-policy")
        if not block:
            return None
        value = self._setting(block, "warn-days") or self._setting(block, "expire-day-warning")
        return int(value) if value and value.isdigit() else None

    def _parse_vpn_configuration(self, lines: list[str]) -> list[VpnConfiguration]:
        vpns: list[VpnConfiguration] = []
        for name, block in self._config_edit_blocks(lines, "config vpn ipsec phase1-interface"):
            peer = self._setting(block, "remote-gw") or self._setting(block, "remote-gw6")
            enabled = (self._setting(block, "status") or "enable").lower() not in {"disable", "disabled", "off"}
            vpns.append(VpnConfiguration(name=name, enabled=enabled, peer=peer))
        block = self._config_section(lines, "config vpn ssl settings")
        if block:
            enabled = (self._setting(block, "status") or "enable").lower() not in {"disable", "disabled", "off"}
            vpns.append(VpnConfiguration(name="ssl-vpn", enabled=enabled, peer="remote-access"))
        return vpns

    def _parse_vpn_crypto(self, lines: list[str]) -> VpnCryptoSettings:
        joined = "\n".join(lines).lower()
        phase1_blocks = [
            block
            for _, block in self._config_edit_blocks(lines, "config vpn ipsec phase1-interface")
        ]
        phase2_blocks = [
            block
            for _, block in self._config_edit_blocks(lines, "config vpn ipsec phase2-interface")
        ]
        phase1 = "\n".join(line for block in phase1_blocks for line in block).lower()
        phase2 = "\n".join(line for block in phase2_blocks for line in block).lower()
        return VpnCryptoSettings(
            ike_version="ikev2" if "set ike-version 2" in phase1 or "ikev2" in phase1 else None,
            phase1_encryption=self._first_crypto(phase1, ("aes512", "aes256", "aes128", "3des")),
            phase1_hash=self._first_crypto(phase1, ("sha512", "sha384", "sha256", "sha1", "md5")),
            phase1_dh_group=self._first_match(phase1, r"set dhgrp\s+(\d+)"),
            phase1_lifetime_seconds=self._first_int(phase1, r"set keylife\s+(\d+)"),
            phase2_encryption=self._first_crypto(phase2 or joined, ("aes512", "aes256", "aes128", "3des")),
            phase2_hash=self._first_crypto(phase2 or joined, ("sha512", "sha384", "sha256", "sha1", "md5")),
            phase2_dh_group=self._first_match(phase2 or joined, r"set dhgrp\s+(\d+)"),
            pfs_enabled=False if "set pfs disable" in phase2 else (True if "set pfs enable" in phase2 else None),
            tls_min_version=self._first_match(joined, r"set ssl-min-proto-version\s+(\S+)"),
            split_tunnel_enabled=True if "set split-tunneling enable" in joined else (False if "set split-tunneling disable" in joined else None),
        )

    def _parse_certificates(self, lines: list[str]) -> list[Certificate]:
        certificates: list[Certificate] = []
        for name, block in self._config_edit_blocks(lines, "config vpn certificate local"):
            issuer = self._setting(block, "issuer")
            # ``set range global|vdom`` is the certificate's scope, not a date;
            # read as one, every FortiGate certificate "had an expiry" and
            # CERT-001 could never report one it could not date.
            expires_on = self._setting(block, "valid-to")
            certificates.append(Certificate(name=name, issuer=issuer, expires_on=expires_on))
        return certificates

    def _parse_high_availability(self, lines: list[str]) -> HighAvailability:
        block = self._config_section(lines, "config system ha")
        if block:
            mode = (self._setting(block, "mode") or "standalone").lower()
            return HighAvailability(enabled=mode not in {"standalone", "disable", "disabled"}, mode=mode)
        return HighAvailability()

    def _banner(self, lines: list[str], kind: str) -> tuple[str | None, bool | None]:
        """The banner statement and whether it switches the banner on.

        ``set post-login-banner disable`` names the banner and turns it off.
        Returning the line as the banner text made that read as a configured
        banner, so a control testing ``if not settings.post_login_banner``
        could never fire on this platform.
        """
        for line in lines:
            lowered = line.lower()
            if f"{kind}-login-banner" not in lowered:
                continue
            enabled = lowered.split()[-1] not in {"disable", "disabled", "off", "0"}
            return (line if enabled else None), enabled
        return None, None

    def _admin_timeout(self, lines: list[str]) -> int | None:
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set admintimeout "):
                value = line.split()[-1]
                if value.isdigit():
                    return int(value)
        return None

    def _password_policy(self, lines: list[str]) -> str | None:
        relevant = [
            line
            for line in lines
            if any(token in line.lower() for token in ("set min-password-length", "set minimum-length", "password-policy"))
        ]
        if relevant:
            return "; ".join(relevant[:5])
        return None

    def _password_policy_settings(self, lines: list[str]) -> PasswordPolicy:
        """Read ``config system password-policy`` as a structured policy.

        FortiOS states each character class as a minimum count, so
        ``set min-number 0`` is a device that requires no digits -- a finding --
        while an export with no block at all cannot settle the policy and must
        not be read as zero.  ``exported`` carries that distinction.
        """
        # FortiOS writes the failed-login threshold in ``config system
        # global``, not in the password policy; reading only the policy left
        # AUTH-010 "not stated" on a device that states it.
        global_lockout = self._global_number(lines, "admin-lockout-threshold")
        block = self._config_section(lines, "config system password-policy")
        if not block:
            return PasswordPolicy(exported=False, lockout_threshold=global_lockout)

        def number(*names: str) -> int | None:
            for name in names:
                value = self._setting(block, name)
                if value is not None and str(value).strip().lstrip("-").isdigit():
                    return int(str(value).strip())
            return None

        status = self._setting(block, "status")
        return PasswordPolicy(
            exported=True,
            enabled=None if status is None else str(status).strip().lower() == "enable",
            minimum_length=number("minimum-length", "min-password-length"),
            minimum_uppercase=number("min-upper-case-letter"),
            minimum_lowercase=number("min-lower-case-letter"),
            minimum_numbers=number("min-number"),
            # FortiOS calls the special-character class "non-alphanumeric".
            minimum_special=number("min-non-alphanumeric"),
            # ``reuse-password disable`` forbids reuse without naming a depth;
            # ``reuse-password-limit`` names it.
            history_count=number("reuse-password-limit")
            or (
                0
                if (self._setting(block, "reuse-password") or "").strip().lower() == "enable"
                else None
            ),
            lockout_threshold=number("login-attempt", "admin-lockout-threshold")
            if number("login-attempt", "admin-lockout-threshold") is not None
            else global_lockout,
            expiry_days=self._password_expiry_days(lines),
            expiry_warning_days=self._password_expiry_warning_days(lines),
        )

    def _global_number(self, lines: list[str], key: str) -> int | None:
        value = (self._setting(self._config_section(lines, "config system global"), key) or "").strip()
        return int(value) if value.isdigit() else None

    def _password_expiry_days(self, lines: list[str]) -> int | None:
        """Return the configured administrator password lifetime in days.

        FortiOS only enforces ``set expire-day`` when ``set expire-status`` is
        enabled in the same ``config system password-policy`` block, so the
        value is read from that block rather than from the whole export.
        """
        block = self._config_section(lines, "config system password-policy")
        if not block:
            return None
        enabled = False
        expire_day: int | None = None
        for line in block:
            lowered = line.strip().lower()
            if lowered == "set expire-status enable":
                enabled = True
            elif lowered.startswith("set expire-day "):
                value = lowered.split()[-1]
                if value.isdigit():
                    expire_day = int(value)
        # Without ``set expire-day`` FortiOS applies its default of 90 days; it
        # was read as no expiry, and "passwords never expire" was reported --
        # and proved by the ``set expire-status enable`` line that says otherwise.
        return (expire_day or self.DEFAULT_EXPIRE_DAYS) if enabled else None

    #: FortiOS ``config system password-policy`` default for ``expire-day``.
    DEFAULT_EXPIRE_DAYS = 90

    def _first_crypto(self, text: str, candidates: tuple[str, ...]) -> str | None:
        for candidate in candidates:
            if candidate in text:
                return candidate.replace("aes512", "AES-512").replace("aes256", "AES-256").replace("aes128", "AES-128").upper()
        return None

    def _first_match(self, text: str, pattern: str) -> str | None:
        match = re.search(pattern, text)
        return match.group(1) if match else None

    def _first_int(self, text: str, pattern: str) -> int | None:
        match = re.search(pattern, text)
        return int(match.group(1)) if match else None

    def _config_edit_blocks(self, lines: list[str], section: str) -> list[tuple[str, list[str]]]:
        """Collect every ``edit`` block from every occurrence of ``section``.

        FortiOS may emit the same section more than once in one scope.  Stopping
        at the first ``end`` silently discarded the rest, which is the same
        failure that previously dropped a device's entire rulebase, so scanning
        continues after a section closes.
        """
        blocks: list[tuple[str, list[str]]] = []
        in_section = False
        depth = 0
        current_name: str | None = None
        current: list[str] = []
        section_l = section.lower()
        for line in lines:
            lowered = line.lower()
            if not in_section:
                if lowered == section_l:
                    in_section = True
                    depth = 1
                    current_name = None
                    current = []
                continue
            if depth == 1 and lowered.startswith("edit "):
                current_name = self._value_after(line, "edit")
                current = []
                continue
            if depth == 1 and lowered == "next":
                if current_name is not None:
                    blocks.append((current_name, current))
                current_name = None
                current = []
                continue
            if depth == 1 and lowered == "end":
                if current_name is not None:
                    blocks.append((current_name, current))
                in_section = False
                current_name = None
                current = []
                continue
            if current_name is not None:
                current.append(line)
            if lowered.startswith("config "):
                depth += 1
            elif lowered == "end":
                depth = max(1, depth - 1)
        return blocks

    def _config_section(self, lines: list[str], section: str) -> list[str]:
        section_l = section.lower()
        in_section = False
        depth = 0
        output: list[str] = []
        for line in lines:
            lowered = line.lower()
            if lowered == section_l and not in_section:
                in_section = True
                depth = 1
                continue
            if not in_section:
                continue
            if lowered.startswith("config "):
                depth += 1
            elif lowered == "end":
                depth -= 1
                if depth <= 0:
                    break
            if depth >= 1 and lowered != "end":
                output.append(line)
        return output

    def _setting(self, block: list[str], key: str) -> str | None:
        prefix = f"set {key} "
        for line in block:
            if line.lower().startswith(prefix):
                return " ".join(self._values(line[len(prefix) :]))
        return None

    def _setting_values(self, block: list[str], key: str) -> list[str]:
        # ``_setting`` joins the parsed tokens back into one string, which loses
        # the boundaries of quoted names.  FortiOS object names may contain
        # spaces (``set dstaddr "ZAIN-RETAIL address"``), so the raw setting
        # text is tokenised directly instead of being re-split on whitespace.
        return self._values(self._setting_raw(block, key) or "")

    def _setting_raw(self, block: list[str], key: str) -> str | None:
        prefix = f"set {key} "
        for line in block:
            if line.lower().startswith(prefix):
                return line[len(prefix) :]
        return None

    def _values(self, value: str) -> list[str]:
        values = re.findall(r'"([^"]+)"|(\S+)', value)
        return [quoted or bare for quoted, bare in values if quoted or bare]

    def _normalize_service(self, value: str) -> str:
        lowered = value.lower()
        aliases = {
            "all": "any",
            "http": "tcp/80",
            "https": "tcp/443",
            "ftp": "tcp/21",
            "telnet": "tcp/23",
            "tftp": "udp/69",
            "rdp": "tcp/3389",
            "mysql": "tcp/3306",
            "postgresql": "tcp/5432",
            "mssql": "tcp/1433",
            "ms-sql": "tcp/1433",
            "oracle": "tcp/1521",
            "mongodb": "tcp/27017",
        }
        return aliases.get(lowered, value)

    def _value_after(self, line: str, keyword: str) -> str:
        return " ".join(self._values(line[len(keyword) :].strip())) or line[len(keyword) :].strip()

    def _hostname(self, lines: list[str]) -> str | None:
        # ``set hostname`` is also valid inside unrelated FortiOS features
        # (for example URL filters).  Only the system-global/system-settings
        # block is authoritative for the device identity.
        for section in ("config system global", "config system settings"):
            block = self._top_level_block(lines, section)
            for line in block:
                stripped = line.strip()
                if stripped.lower().startswith("set hostname "):
                    return " ".join(self._values(stripped[len("set hostname ") :])) or None

        # Some command-style exports contain a bare, top-level hostname.
        for line in lines:
            stripped = line.strip()
            if stripped.lower().startswith("hostname "):
                return stripped.split(maxsplit=1)[1].strip('"')
        return None

    def _top_level_block(self, lines: list[str], section: str) -> list[str]:
        block: list[str] = []
        collecting = False
        depth = 0
        for raw in lines:
            lowered = raw.strip().lower()
            if not collecting:
                if lowered == section:
                    collecting = True
                    depth = 1
                continue
            if lowered.startswith("config "):
                depth += 1
            elif lowered == "end":
                depth -= 1
                if depth == 0:
                    break
            block.append(raw)
        return block

    def _model_name(self, lines: list[str]) -> str | None:
        """Return the appliance model recorded in the export header.

        The header is ``#config-version=<model>-<firmware>-FW-build...`` and the
        model itself may contain hyphens (``FG-6KF-7.4.9-FW-build2829``), so the
        model is taken as everything before the firmware version rather than by
        matching word characters after ``FG``, which stopped at the first hyphen
        and returned nothing for those appliances.
        """
        joined = "\n".join(lines[:40])
        header = re.search(r"#config-version=([A-Za-z0-9_-]+?)-\d+(?:\.\d+)+-", joined)
        if header:
            return header.group(1).upper()
        match = re.search(r"(FG\w+)", joined, re.IGNORECASE)
        return match.group(1).upper() if match else None

    def _exported_vdom_name(self, lines: list[str]) -> str | None:
        """Return the VDOM a single-context export was taken from.

        An export produced inside one VDOM carries no ``config system global``
        block, so there is no hostname and no ``config vdom`` section.  The
        header still records ``#global_vdom=0:vd_name=<vdom>/<vdom>``, which at
        least lets findings name the context they belong to instead of leaving
        the review target blank.
        """
        for line in lines[:40]:
            match = re.search(r"vd_name=([^/\s]+)", line)
            if match:
                return match.group(1)
        return None

    def _version(self, lines: list[str]) -> str | None:
        joined = "\n".join(lines[:80])
        for pattern in (r"FortiOS\s+v?([\d.]+)", r"#config-version=.*?-([\d.]+)-", r"vdom=.*?FortiOS\s+([\d.]+)"):
            match = re.search(pattern, joined, re.IGNORECASE)
            if match:
                return match.group(1)
        return None
