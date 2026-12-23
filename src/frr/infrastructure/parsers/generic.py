import ipaddress
import re
import xml.etree.ElementTree as ET

from frr.domain.common_model import (
    AaaSettings,
    AddressObject,
    CommonFirewallModel,
    FirewallVendor,
    Interface,
    LoggingSettings,
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    PasswordPolicy,
    Route,
    ScheduleObject,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnCryptoSettings,
)
from frr.infrastructure.parsers.base import VendorParser, config_hash

#: The verbs an access-list entry states its action with.  ``trust`` is
#: Firepower's: it permits the flow and exempts it from inspection.
_ACE_ACTIONS = ("permit", "deny", "trust")
_ACE_PERMITS = {"permit", "trust"}

#: Keywords that record the entry's traffic.  ``log`` is the hand-written ASA
#: form; ``event-log flow-start|flow-end|both`` is what Firepower generates,
#: and it is the one place the manager does write a logging setting into the
#: device export -- on the entries it generates for deny and trust rules.
_ACE_LOGGING = {"log", "event-log"}

#: Keywords whose next token is a name, so a value that happens to read
#: ``inactive`` (an object called that) is not the entry's own keyword.
_ACE_NAMED_OPERANDS = {
    "host", "object", "object-group", "time-range", "interface", "ifc", "user",
    "user-group", "object-group-user", "object-group-security", "security-group",
    "eq", "neq", "lt", "gt", "range", "rule-id",
}


def _ace_inactive(lowered: list[str]) -> bool:
    """Whether an access-list entry carries the ASA ``inactive`` keyword.

    The ASA writes the keyword at the *end* of the entry (``access-list A
    extended permit ip any any log inactive``).  The reader checked whether
    the line started with it, which no ASA line does, so every switched-off
    entry was assessed as live and the disabled-rule controls never fired.
    """
    action = next((i for i, token in enumerate(lowered) if token in _ACE_ACTIONS), -1)
    if action < 0:
        return False
    return any(
        token == "inactive" and lowered[index - 1] not in _ACE_NAMED_OPERANDS
        for index, token in enumerate(lowered)
        if index > action + 1
    )


def _ace_time_range(tokens: list[str]) -> str | None:
    """The ``time-range NAME`` an access-list entry is limited to, if any."""
    lowered = [token.lower() for token in tokens]
    for index, token in enumerate(lowered[:-1]):
        if token == "time-range":
            return tokens[index + 1]
    return None


class HeuristicParser(VendorParser):
    vendor = FirewallVendor.UNKNOWN
    indicators: tuple[str, ...] = ()

    def __init__(self, vendor: FirewallVendor, indicators: tuple[str, ...]) -> None:
        self.vendor = vendor
        self.indicators = indicators

    def can_parse(self, config_text: str) -> bool:
        lowered = config_text.lower()
        return any(indicator in lowered for indicator in self.indicators)

    def parse(self, config_text: str) -> CommonFirewallModel:
        if config_text.lstrip().startswith("<"):
            xml_model = self._parse_xml(config_text)
            if xml_model is not None:
                return xml_model

        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        model = CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=config_hash(config_text),
            interfaces=self._parse_interfaces(lines),
            address_objects=self._parse_address_objects(lines),
            service_objects=self._parse_service_objects(lines),
            security_policies=self._parse_policies(lines),
            routes=self._parse_routes(lines),
            logging=self._parse_logging(lines),
            management_services=self._parse_management(lines),
            management_access=self._parse_management_access(lines),
            system_settings=self._parse_system(lines),
            snmp=self._parse_snmp(lines),
            ntp=self._parse_ntp(lines),
            aaa=self._parse_aaa(lines),
            vpn_crypto=self._parse_vpn_crypto(lines),
        )
        model.device_name = model.system_settings.hostname
        model.device_type = self.vendor.value
        model.context_name = model.system_settings.hostname
        model.context_type = "device"
        model.zones = sorted({iface.zone for iface in model.interfaces if iface.zone})
        return model

    def _parse_xml(self, config_text: str) -> CommonFirewallModel | None:
        try:
            root = ET.fromstring(config_text)
        except ET.ParseError:
            return None

        policies = self._parse_xml_policies(root)
        interfaces = self._parse_xml_interfaces(root)
        model = CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=config_hash(config_text),
            interfaces=interfaces,
            address_objects=self._parse_xml_address_objects(root),
            service_objects=self._parse_xml_service_objects(root),
            object_groups=self._parse_xml_object_groups(root),
            nat_policies=self._parse_xml_nat_policies(root),
            security_policies=policies,
            schedules=self._parse_xml_schedules(root),
            routes=self._parse_xml_routes(root),
            logging=LoggingSettings(
                enabled=any(policy.logging_enabled for policy in policies),
                destinations=["Per-policy LogTraffic settings"],
            ),
            management_services=self._parse_xml_management_services(root),
            management_access=self._parse_xml_management_access(root),
            system_settings=self._parse_xml_system(root),
            high_availability=self._parse_xml_high_availability(root),
            zone_details=self._parse_xml_zones(root),
            snmp=self._parse_xml_snmp(root),
            ntp=self._parse_xml_ntp(root),
            aaa=self._parse_xml_aaa(root),
        )
        model.device_name = model.system_settings.hostname
        model.device_type = self.vendor.value
        model.context_name = model.system_settings.hostname
        model.context_type = "device"
        model.zones = sorted(
            {
                zone
                for policy in policies
                for zone in [*policy.source_zones, *policy.destination_zones]
            }
            | {interface.zone for interface in interfaces if interface.zone}
        )
        return model

    def _parse_xml_interfaces(self, root: ET.Element) -> list[Interface]:
        """Collect interface definitions, ignoring references to them.

        An SFOS export uses ``<Interface>`` for two different things: a
        definition carrying ``<Name>``, ``<NetworkZone>`` and ``<IPAddress>``
        children, and a bare ``<Interface>Port3</Interface>`` reference used
        inside VLANs, routes and rules to point at one.  Treating both as
        interfaces turned 17 real interfaces into 304, and every reference
        looked like an enabled interface with no zone and no address -- 572
        findings on one export, all artefacts.  ``<VLAN>`` definitions are real
        interfaces and are collected too.
        """
        interfaces: list[Interface] = []
        seen: set[str] = set()
        for index, element in enumerate(self._elements(root, "Interface"), start=1):
            if not list(element):
                continue
            interface = self._xml_interface(element, index)
            if interface.name not in seen:
                seen.add(interface.name)
                interfaces.append(interface)
        for index, element in enumerate(self._elements(root, "VLAN"), start=1):
            if not list(element):
                continue
            interface = self._xml_interface(element, index, is_vlan=True)
            if interface.name not in seen:
                seen.add(interface.name)
                interfaces.append(interface)
        return interfaces

    def _xml_interface(self, element: ET.Element, index: int, is_vlan: bool = False) -> Interface:
        name = self._child_text(element, "Name") or self._child_text(element, "Hardware")
        zone = self._child_text(element, "NetworkZone") or self._child_text(element, "Zone")
        ip_address = self._child_text(element, "IPAddress")
        status = self._child_text(element, "InterfaceStatus") or self._child_text(element, "Status")
        vlan_id = self._child_text(element, "VLANID")
        netmask = self._first_child_text(element, ("Netmask", "NetMask", "SubnetMask"))
        address = self._meaningful(ip_address)
        # The connected network is what proves a policy's destination is
        # reachable.  Without the netmask the address is a host route and
        # reachability cannot resolve any local subnet.
        prefixes = []
        if address:
            cidr = self._as_cidr(address, netmask)
            if "/" in cidr:
                prefixes.append(cidr)
        return Interface(
            name=name or f"interface-{index}",
            zone=self._meaningful(zone),
            ip_address=address,
            network_prefixes=prefixes,
            enabled=(status or "").lower() not in {"off", "disable", "disabled"},
            interface_type="vlan" if is_vlan else None,
            vlan_id=int(vlan_id) if (vlan_id or "").isdigit() else None,
        )

    def _meaningful(self, value: str | None) -> str | None:
        # SFOS writes the literal text "None" where a value is unset.
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None if cleaned.lower() not in {"none", "n/a"} else None

    def _parse_xml_address_objects(self, root: ET.Element) -> list[AddressObject]:
        objects: list[AddressObject] = []
        # SFOS keeps address definitions in two element types. A rule names both
        # the same way, so reading only IPHost left every FQDN reference
        # unresolvable and its rule assessed without a destination.
        for container in ("IPHost", "FQDNHost"):
            for element in self._elements(root, container):
                name = self._child_text(element, "Name")
                value = self._xml_address_value(element)
                if name and value:
                    objects.append(AddressObject(name=name, value=value))
        return objects

    def _xml_address_value(self, element: ET.Element) -> str | None:
        """Render an SFOS host definition without narrowing what it covers.

        ``HostType`` decides which elements carry the value.  Reading only
        ``IPAddress`` turned a ``Network`` object into a single host and an
        ``IPRange`` into its first address, understating the scope of every rule
        that named them, and dropped ``IPList`` objects entirely.
        """
        host_type = (self._child_text(element, "HostType") or "").strip().lower()
        address = self._child_text(element, "IPAddress")
        if host_type == "network" and address:
            return self._as_cidr(address, self._child_text(element, "Subnet"))
        if host_type == "iprange":
            start = self._child_text(element, "StartIPAddress")
            end = self._child_text(element, "EndIPAddress")
            if start and end:
                return f"{start}-{end}"
            return start or end
        if host_type == "iplist":
            listed = self._child_text(element, "ListOfIPAddresses")
            if listed:
                return ", ".join(part.strip() for part in listed.split(",") if part.strip())
        return (
            address
            or self._child_text(element, "StartIPAddress")
            or self._child_text(element, "Network")
            or self._child_text(element, "FQDN")
            or self._child_text(element, "ListOfIPAddresses")
        )

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        """Count SFOS firewall rules without building the whole model.

        The prefix matters: ``<FirewallRuleGroup`` is a different element, so a
        substring match over-counts by the number of rule groups and would
        report a shortfall on a complete parse.
        """
        if "<FirewallRule" not in config_text:
            return None
        return len(re.findall(r"<FirewallRule(?=[\s>])", config_text))

    def _parse_xml_nat_policies(self, root: ET.Element) -> list[NatPolicy]:
        """Read the SFOS NAT rulebase.

        NAT was not parsed at all, so a translation that publishes an internal
        host was invisible to the review and every NAT-aware control was inert.
        SFOS writes the literal ``Original`` where a rule performs no
        translation on that side; recording it verbatim would read as a
        translation to a host named "Original".
        """
        policies: list[NatPolicy] = []
        for index, element in enumerate(self._elements(root, "NATRule"), start=1):
            name = self._child_text(element, "Name") or f"NAT Rule {index}"
            policies.append(
                NatPolicy(
                    id=f"nat-{index}",
                    name=name,
                    source=self._joined(self._descendant_texts(element, "OriginalSourceNetworks", "Network")),
                    destination=self._joined(
                        self._descendant_texts(element, "OriginalDestinationNetworks", "Network")
                    ),
                    translated_source=self._translated(self._child_text(element, "TranslatedSource")),
                    translated_destination=self._translated(
                        self._child_text(element, "TranslatedDestination")
                    ),
                    linked_policy_name=self._child_text(element, "LinkedFirewallrule"),
                )
            )
        return policies

    def _translated(self, value: str | None) -> str | None:
        cleaned = (value or "").strip()
        return None if cleaned.lower() in {"", "original", "none"} else cleaned

    def _joined(self, values: list[str]) -> str | None:
        return ", ".join(values) if values else None

    def _parse_xml_object_groups(self, root: ET.Element) -> list[ObjectGroup]:
        """Read the host and service groups an SFOS rule may name.

        A rule's ``SourceNetworks`` may name an ``IPHostGroup`` rather than the
        hosts themselves.  Without the groups those names resolve to nothing and
        the rule's real scope is unknown.
        """
        groups: list[ObjectGroup] = []
        for container, member in (
            ("IPHostGroup", "Host"),
            ("FQDNHostGroup", "FQDNHost"),
            ("ServiceGroup", "Service"),
        ):
            for element in self._elements(root, container):
                name = self._child_text(element, "Name")
                if not name:
                    continue
                groups.append(
                    ObjectGroup(name=name, members=self._descendant_texts(element, f"{member}List", member))
                )
        return groups

    def _parse_xml_service_objects(self, root: ET.Element) -> list[ServiceObject]:
        services: list[ServiceObject] = []
        for element in self._elements(root, "Services"):
            name = self._child_text(element, "Name")
            protocol = self._first_child_text(element, ("Protocol", "ProtocolName", "Type"))
            port = self._first_child_text(element, ("DestinationPort", "Port"))
            if name:
                services.append(
                    ServiceObject(name=name, protocol=protocol or "unknown", port=port)
                )
        return services

    def _parse_xml_policies(self, root: ET.Element) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        for index, element in enumerate(self._elements(root, "FirewallRule"), start=1):
            # SFOS writes the action, logging and match conditions inside a
            # wrapper named after the rule's PolicyType -- ``NetworkPolicy``
            # for a firewall rule, ``UserPolicy`` for an identity rule.  Only
            # the first was read, and the fallback to the ``FirewallRule``
            # element found no ``Action`` there, so every identity rule was
            # published as a deny that records nothing: on one Sophos
            # export four Accept rules with ``LogTraffic`` enabled, among them
            # GUEST_INTERNET_ACCESS, read as unlogged denies.  The wrapper is
            # found by the element that carries the action, so a policy type
            # this list has never seen is still read correctly.
            policy = next(
                (child for child in element if child.find("Action") is not None),
                element,
            )
            name = self._child_text(element, "Name") or f"Firewall Rule {index}"
            status = self._child_text(element, "Status")
            action_text = (self._child_text(policy, "Action") or "").lower()
            logging_text = (self._child_text(policy, "LogTraffic") or "").lower()
            source_zones = self._descendant_texts(policy, "SourceZones", "Zone")
            destination_zones = self._descendant_texts(policy, "DestinationZones", "Zone")
            sources = self._descendant_texts(policy, "SourceNetworks", "Network")
            destinations = self._descendant_texts(policy, "DestinationNetworks", "Network")
            services = self._descendant_texts(policy, "Services", "Service")
            # An identity rule names no address: it matches every host in the
            # zone whose user has authenticated as a member of these groups.
            # Read without them, GUEST_INTERNET_ACCESS is published as "any to
            # any on any", which is true of its addresses and tells the reader
            # the rule is broader than the device makes it.
            identities = (
                self._descendant_texts(policy, "Identity", "Member")
                if (self._child_text(policy, "MatchIdentity") or "").lower()
                in {"enable", "enabled", "on", "true", "yes"}
                else []
            )
            policies.append(
                SecurityPolicy(
                    id=f"rule-{index}",
                    name=name,
                    source_zones=source_zones,
                    destination_zones=destination_zones,
                    sources=sources,
                    destinations=destinations,
                    services=services,
                    action="allow" if action_text in {"accept", "allow", "permit"} else "deny",
                    logging_enabled=logging_text in {"enable", "enabled", "on", "true", "yes"},
                    matched_identities=identities,
                    schedule=self._child_text(policy, "Schedule") or None,
                    disabled=(status or "").lower() not in {"enable", "enabled", "on", "true", "yes"},
                    raw=self._policy_summary(
                        name, source_zones, destination_zones, sources, destinations, services
                    ),
                )
            )
        return policies

    def _parse_xml_schedules(self, root: ET.Element) -> list[ScheduleObject]:
        """Sophos ``<Schedule>`` objects: recurring days and hours, or a one-time window."""
        schedules: list[ScheduleObject] = []
        for element in root.iter("Schedule"):
            name = self._child_text(element, "Name")
            if not name:
                continue  # a rule's <Schedule>name</Schedule> reference, not an object
            kind_text = (self._child_text(element, "Type") or "").lower()
            details = list(element.iter("ScheduleDetail"))
            first = details[0] if details else element

            def stamp(date_tag: str, time_tag: str) -> str | None:
                date = self._child_text(first, date_tag)  # noqa: B023 (called in this pass)
                if not date:
                    return None
                time = self._child_text(first, time_tag) or "00:00"  # noqa: B023
                return f"{date.replace('/', '-')} {time}"

            if "one" in kind_text or "once" in kind_text:
                schedules.append(ScheduleObject(
                    name=name, kind="onetime",
                    start=stamp("StartDate", "StartTime"), end=stamp("StopDate", "StopTime") or stamp("EndDate", "EndTime"),
                ))
            else:
                schedules.append(ScheduleObject(
                    name=name, kind="recurring",
                    days=[text for item in details if (text := self._child_text(item, "Days"))],
                    start=self._child_text(first, "StartTime"), end=self._child_text(first, "StopTime"),
                ))
        return schedules

    def _parse_xml_routes(self, root: ET.Element) -> list[Route]:
        """Read static routes, keeping the prefix length.

        The destination and its netmask are separate elements.  Recording only
        the address made every route a host route, so longest-prefix lookup
        matched nothing and 269 of 366 policies on one export were reported as
        having no route evidence.
        """
        routes: list[Route] = []
        for element in self._elements(root, "UnicastRoute"):
            destination = self._first_child_text(element, ("DestinationIP", "Destination", "Network"))
            netmask = self._first_child_text(element, ("Netmask", "NetMask", "SubnetMask", "PrefixLength"))
            gateway = self._first_child_text(element, ("Gateway", "GatewayIP", "NextHop"))
            interface = self._child_text(element, "Interface")
            if destination and gateway:
                routes.append(
                    Route(
                        destination=self._as_cidr(destination, netmask),
                        gateway=gateway,
                        interface=interface,
                    )
                )
        return routes

    def _as_cidr(self, destination: str, netmask: str | None) -> str:
        address = destination.strip()
        mask = (netmask or "").strip()
        if not mask or "/" in address:
            return address
        try:
            prefix = mask if mask.isdigit() else str(ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen)
            return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
        except ValueError:
            return address

    #: Ancestors under which an enabled `<HTTP>` means "the appliance answers
    #: HTTP", rather than naming a protocol something else is configured for.
    _ACCESS_CONTAINERS = (
        "applianceaccess",
        "adminservices",
        "otherservices",
        "webadminsettings",
        "adminsettings",
        "managementaccess",
        "management",
    )

    _ENABLED = frozenset({"enable", "enabled", "on", "true", "yes"})

    def _parse_xml_management_services(self, root: ET.Element) -> list[str]:
        """The services the appliance itself answers on.

        This scanned the whole document for any element named after a
        protocol. On an SFOS export the match was
        `SyslogServers > LogSettings > AntiVirus > <HTTP>Enable</HTTP>` --
        a setting about which antivirus events to log -- and the device was
        reported as running a clear-text management service while its
        `<WebAdminSettings>` offers HTTPS on 4444 and nothing else, and every
        zone's `<AdminServices>` lists only HTTPS and SSH.
        """
        services: set[str] = set()
        if self._first_text(root, "HTTPSport"):
            services.add("https")
        parents = {child: parent for parent in root.iter() for child in parent}
        for element in root.iter():
            tag = self._tag(element).lower()
            if tag not in {"telnet", "http", "https", "ssh", "snmp"}:
                continue
            if (element.text or "").strip().lower() not in self._ENABLED:
                continue
            if self._declares_appliance_access(element, parents):
                services.add(tag)
        return sorted(services)

    def _declares_appliance_access(self, element: ET.Element, parents: dict) -> bool:
        node = parents.get(element)
        while node is not None:
            if self._tag(node).lower() in self._ACCESS_CONTAINERS:
                return True
            node = parents.get(node)
        return False

    def _parse_xml_management_access(self, root: ET.Element) -> ManagementAccess:
        sources = set()
        for tag in ("AllowedNetworks", "AllowedHosts", "TrustedHosts", "AdminAccessSource"):
            sources.update(self._descendant_any_texts(root, tag))
        return ManagementAccess(allowed_sources=sorted(sources))

    def _parse_xml_system(self, root: ET.Element) -> SystemSettings:
        settings = SystemSettings(hostname=self._first_text(root, "HostName") or self._first_text(root, "hostname"))
        for tag in ("LoginBanner", "PreLoginBanner", "Message", "Banner"):
            value = self._first_text(root, tag)
            if value:
                settings.pre_login_banner = value
                break
        timeout = self._first_text(root, "AdminTimeout") or self._first_text(root, "SessionTimeout")
        if timeout and timeout.isdigit():
            settings.admin_timeout_minutes = int(timeout)
        settings.password_policy = self._xml_password_policy(root) or settings.password_policy
        settings.password_policy_settings = self._parse_xml_password_settings(root)
        logout = self._first_text(root, "LogoutSession")
        if logout:
            settings.admin_session_logout_enabled = logout.strip().lower() not in {
                "disable",
                "disabled",
                "off",
                "0",
            }
        return settings

    def _parse_xml_password_settings(self, root: ET.Element) -> PasswordPolicy:
        """The structured policy, not just a sentence describing it.

        `<PasswordComplexitySettings>` was read into a summary *string* and
        nothing else, so `password_policy_settings` stayed empty on every SFOS
        device and all five administrator-password controls reported the
        policy as unread -- on a device stating a ten-character minimum with
        numeric and special characters required, and a five-attempt lockout.

        SFOS states only `IncludeAlphabeticCharacters`, which does not say
        whether *both* cases are required, so upper and lower are left
        unstated rather than inferred. `FRR-AUTH-008` tells the two apart.
        """
        block = next(
            (e for e in root.iter() if self._tag(e) == "PasswordComplexitySettings"), None
        )
        login = next((e for e in root.iter() if self._tag(e) == "LoginSecurity"), None)

        lockout = None
        if login is not None and (self._first_text(login, "BlockLogin") or "").lower() == "enable":
            attempts = self._first_text(login, "UnsucccessfulAttempt")  # SFOS spells it so
            if attempts and attempts.isdigit():
                lockout = int(attempts)

        if block is None:
            return PasswordPolicy(exported=lockout is not None, lockout_threshold=lockout)

        enabled = (self._first_text(block, "PasswordComplexityCheck") or "").lower() == "enable"

        def required(tag: str) -> int | None:
            value = self._first_text(block, tag)
            return None if value is None else (1 if value.strip().lower() == "enable" else 0)

        length = self._first_text(block, "MinimumPasswordLengthValue")
        return PasswordPolicy(
            exported=True,
            enabled=enabled,
            minimum_length=int(length) if length and length.isdigit() else None,
            minimum_numbers=required("IncludeNumericCharacter"),
            minimum_special=required("IncludeSpecialCharacter"),
            lockout_threshold=lockout,
        )

    def _xml_password_policy(self, root: ET.Element) -> str | None:
        """Summarise an SFOS administrator password-complexity policy.

        Sophos states password complexity and minimum length in
        ``<PasswordComplexitySettings>``.  Without reading it the review
        reported the policy as unconfirmed on a device that enforces a ten
        character minimum with alphabetic, numeric and special characters --
        the control Sophos's own hardening guidance puts first.
        """
        for element in root.iter():
            if self._tag(element) != "PasswordComplexitySettings":
                continue
            if (self._first_text(element, "PasswordComplexityCheck") or "").lower() != "enable":
                return "Password complexity check disabled"
            parts = ["password complexity enabled"]
            length = self._first_text(element, "MinimumPasswordLengthValue")
            if length and length.isdigit():
                parts.append(f"minimum-length {length}")
            for tag, label in (
                ("IncludeAlphabeticCharacters", "alphabetic"),
                ("IncludeNumericCharacter", "numeric"),
                ("IncludeSpecialCharacter", "special"),
            ):
                if (self._first_text(element, tag) or "").lower() == "enable":
                    parts.append(label)
            return "; ".join(parts)
        return None

    def _parse_xml_zones(self, root: ET.Element) -> list["NetworkZone"]:
        """Read each zone and the appliance services reachable from it.

        Sophos exposes administrative access per zone under
        ``<Zone><ApplianceAccess><AdminServices>``.  Vendor hardening guidance
        treats admin services reachable from an untrusted zone as a primary
        finding, and none of it was being read.
        """
        zones: list[NetworkZone] = []
        for element in self._elements(root, "Zone"):
            if not list(element):
                continue
            name = self._child_text(element, "Name")
            if not name:
                continue
            admin: list[str] = []
            other: list[str] = []
            for child in element.iter():
                bucket = self._tag(child)
                if bucket not in {"AdminServices", "OtherServices"}:
                    continue
                target = admin if bucket == "AdminServices" else other
                for service in child:
                    if (service.text or "").strip().lower() in {"enable", "enabled", "on"}:
                        target.append(self._tag(service))
            zones.append(
                NetworkZone(
                    name=name,
                    zone_type=self._child_text(element, "Type"),
                    admin_services=sorted(set(admin)),
                    other_services=sorted(set(other)),
                )
            )
        return zones

    def _parse_xml_high_availability(self, root: ET.Element):
        from frr.domain.common_model import HighAvailability

        for element in root.iter():
            if self._tag(element) != "HAConfiguration":
                continue
            status = (self._first_text(element, "HAStatus") or "").lower()
            if status in {"enable", "enabled", "on"}:
                return HighAvailability(
                    enabled=True, mode=self._first_text(element, "HAConfigMode")
                )
        return HighAvailability()

    def _parse_xml_snmp(self, root: ET.Element) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        enabled = False
        for element in root.iter():
            tag = self._tag(element).lower()
            text = (element.text or "").strip()
            lowered = text.lower()
            if "snmp" in tag or "snmp" in lowered:
                enabled = True
            if tag in {"version", "snmpversion"} and lowered:
                if "3" in lowered:
                    versions.add("v3")
                if "2" in lowered:
                    versions.add("v2c")
                if "1" == lowered:
                    versions.add("v1")
            if "community" in tag and text:
                versions.add("v2c")
                communities.add(text)
            if "view" in tag and text:
                views.add(text)
        return SnmpSettings(enabled=enabled, versions=sorted(versions), communities=sorted(communities), views=sorted(views))

    def _parse_xml_ntp(self, root: ET.Element) -> NtpSettings:
        servers = {
            text
            for tag in ("NTPServer", "NtpServer", "Timeserver", "TimeServer")
            for text in self._descendant_any_texts(root, tag)
        }
        auth = any("auth" in self._tag(element).lower() and (element.text or "").strip().lower() in {"enable", "enabled", "true", "yes"} for element in root.iter())
        return NtpSettings(enabled=bool(servers), servers=sorted(servers), authentication_enabled=auth)

    def _parse_xml_aaa(self, root: ET.Element) -> AaaSettings:
        radius = {
            text
            for tag in ("RadiusServer", "RADIUSServer", "RadiusServers")
            for text in self._descendant_any_texts(root, tag)
        }
        tacacs = {
            text
            for tag in ("TacacsServer", "TACACSServer", "TacacsServers")
            for text in self._descendant_any_texts(root, tag)
        }
        return AaaSettings(radius_servers=sorted(radius), tacacs_servers=sorted(tacacs), authentication_methods=sorted(radius | tacacs))

    def _parse_interfaces(self, lines: list[str]) -> list[Interface]:
        interfaces: list[Interface] = []
        current: Interface | None = None
        for line in lines:
            if line.startswith(("interface ", "set interface ", "config system interface")):
                name = line.split()[-1].strip('"')
                current = Interface(name=name)
                interfaces.append(current)
                continue
            if current and ("nameif " in line or "zone " in line):
                current.zone = line.split()[-1].strip('"')
            if current and ("ip address " in line or "set ip " in line):
                address = self._interface_address(line)
                if address:
                    current.ip_address = address
            if current and ("shutdown" == line or "disable" in line):
                current.enabled = False
        return interfaces

    _INTERFACE_ADDRESS = re.compile(
        r"\b(?:ip address|ipv6 address|set ip)\s+(\S+)(?:\s+(\S+))?", re.IGNORECASE
    )
    _DOTTED_QUAD = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

    def _interface_address(self, line: str) -> str | None:
        """Return the address an interface line assigns.

        IOS and ASA write ``ip address 10.0.0.1 255.255.255.0`` -- address then
        mask -- while NX-OS writes ``ip address 10.3.2.52/24`` in one token.
        Taking the last two tokens covered the first form and produced the
        literal string "address 10.3.2.52/24" for the second, so every NX-OS
        SVI carried the word "address" inside its IP and no prefix could be
        derived from it.
        """
        match = self._INTERFACE_ADDRESS.search(line)
        if not match:
            return None
        address, second = match.group(1), match.group(2)
        if second and self._DOTTED_QUAD.fullmatch(second):
            return f"{address} {second}"
        return address

    def _parse_address_objects(self, lines: list[str]) -> list[AddressObject]:
        objects: list[AddressObject] = []
        for line in lines:
            asa_match = re.match(r"object network (?P<name>\S+)", line)
            forti_match = re.match(r"set subnet (?P<value>[\d./ ]+)", line)
            if asa_match:
                # Filled from the block by ``segment_enrichment``.  One shared
                # placeholder made every unread object equal to every other, so
                # the placeholder names the object: it matches only itself.
                objects.append(AddressObject(name=asa_match.group("name"), value=f"unresolved {asa_match.group('name')}"))
            elif forti_match:
                objects.append(AddressObject(name=f"addr-{len(objects) + 1}", value=forti_match.group("value")))
        return objects

    #: Cisco writes many ports by name. These are the names the corpus
    #: actually uses plus the ones a check asks about; anything else is kept
    #: as written, so it still matches by name even without a number.
    _ASA_PORT_NAMES = {
        "echo": 7, "discard": 9, "daytime": 13, "chargen": 19, "ftp-data": 20,
        "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "whois": 43,
        "domain": 53, "tftp": 69, "finger": 79, "www": 80, "http": 80,
        "pop3": 110, "ident": 113, "nntp": 119, "ntp": 123, "netbios-ns": 137,
        "netbios-dgm": 138, "netbios-ssn": 139, "imap4": 143, "snmp": 161,
        "snmptrap": 162, "bgp": 179, "irc": 194, "ldap": 389, "https": 443,
        "exec": 512, "login": 513, "syslog": 514, "rsh": 514, "cmd": 514,
        "lpd": 515, "talk": 517, "uucp": 540, "klogin": 543, "kshell": 544,
        "rtsp": 554, "ldaps": 636, "kerberos": 750, "nfs": 2049,
        "sqlnet": 1521, "h323": 1720, "pptp": 1723, "citrix-ica": 1494,
        "ctiqbe": 2748, "sip": 5060,
    }

    #: Firepower appends a keyword to the platform's own objects --
    #: `object service ah pre-defined` -- so anchoring the name to the end of
    #: the line dropped all 153 service objects on four real FTD exports.
    _ASA_SERVICE_HEADER = re.compile(r"^object service (?P<name>\S+)(?:\s+\S.*)?$", re.IGNORECASE)
    _ASA_SERVICE_BODY = re.compile(r"^service\s+(?P<protocol>[\w-]+)(?P<rest>.*)$", re.IGNORECASE)
    _ASA_DESTINATION = re.compile(r"\bdestination\s+(?P<op>eq|range|lt|gt|neq)\s+(?P<rest>.+)$", re.IGNORECASE)

    def _parse_service_objects(self, lines: list[str]) -> list[ServiceObject]:
        """An ASA `object service` block, with the protocol and port it states.

        The protocol was hard-coded to `tcp` and the body line was never read
        at all, so across seven real ASA exports **not one service object
        carried a port**. Every control that asks what a rule exposes --
        clear-text, RDP, database, file transfer -- reads the port, so each
        was blind on this platform, and an object defined as `service ip`
        read as TCP rather than as permitting every protocol.

            object service 5480
             service tcp destination eq 5480
        """
        services: list[ServiceObject] = []
        pending: ServiceObject | None = None
        for line in lines:
            header = self._ASA_SERVICE_HEADER.match(line)
            if header:
                pending = ServiceObject(name=header.group("name"), protocol="unknown")
                services.append(pending)
                continue
            if pending is None:
                continue
            body = self._ASA_SERVICE_BODY.match(line)
            if body:
                pending.protocol = body.group("protocol").lower()
                pending.port = self._asa_destination_port(body.group("rest"))
                pending = None
                continue
            # Any other statement ends the block; the body always follows the
            # header directly, so nothing is lost by closing it here.
            pending = None
        return services

    def _asa_destination_port(self, rest: str) -> str | None:
        """The destination port an ASA service body states, as a number or range.

        Only the destination: `service tcp source eq www` restricts which port
        the traffic comes *from* and leaves every destination port open, so
        recording it as the object's port would invert what the object means.
        """
        match = self._ASA_DESTINATION.search(rest or "")
        if match is None:
            return None
        tokens = match.group("rest").split()
        operator = match.group("op").lower()
        if operator == "range" and len(tokens) >= 2:
            low, high = self._asa_port_number(tokens[0]), self._asa_port_number(tokens[1])
            return f"{low}-{high}" if low and high else None
        if not tokens:
            return None
        value = self._asa_port_number(tokens[0])
        if value is None:
            # A name with no number is still worth keeping: a check that
            # matches on service names recognises `ldaps` where it cannot
            # recognise "no port at all".
            return tokens[0].lower() if operator == "eq" else None
        if operator == "eq":
            return str(value)
        if operator == "lt":
            return f"1-{value - 1}" if value > 1 else None
        if operator == "gt":
            return f"{value + 1}-65535" if value < 65535 else None
        return None  # `neq` names the ports it does *not* cover.

    def _asa_port_number(self, token: str) -> int | None:
        text = (token or "").strip().lower()
        if text.isdigit():
            return int(text)
        return self._ASA_PORT_NAMES.get(text)

    def _parse_policies(self, lines: list[str]) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        keyed_policies: dict[str, SecurityPolicy] = {}
        # An entry's `object-group NAME` after an address may be a port group
        # or the next address; only the group's own definition says which.
        self._ace_service_names = {
            match.group(1).lower()
            for line in lines
            if (match := re.match(r"(?:object-group\s+(?:service|port)|object\s+service)\s+(\S+)", line, re.IGNORECASE))
        }
        for index, line in enumerate(lines, start=1):
            lowered = line.lower()
            if lowered.startswith("access-list "):
                policies.append(self._parse_access_list_policy(index, line))
                continue
            if " rulebase security rules " in lowered:
                policy = self._parse_keyed_policy(index, line, "palo-alto")
                self._merge_keyed_policy(keyed_policies, policy, policy.name)
                continue
            if lowered.startswith("set security policies "):
                # ``set security policies default-policy deny-all`` and
                # ``policy-rematch`` are rulebase settings, not rules.  Parsing
                # them produced a nameless "Rule N" with no source, destination
                # or service, which reads in the report as an unrestricted rule.
                if " policy " in lowered:
                    policy = self._parse_keyed_policy(index, line, "juniper-srx")
                    # Junos scopes a rule to its zone pair, and the same name
                    # is reused across pairs: merging on the name alone
                    # collapsed 122 rules of a real SRX into 38 and gave each
                    # survivor the union of what several rules permit.
                    scope = f"{','.join(policy.source_zones) or 'global'}->{','.join(policy.destination_zones) or 'global'}"
                    self._merge_keyed_policy(keyed_policies, policy, f"{scope}:{policy.name}")
                continue
            if (
                lowered.startswith("set action ")
                or " set action " in lowered
                or lowered.startswith("pass ")
            ):
                action = "allow" if any(token in lowered for token in (" permit ", " accept", " allow", "pass ")) else "deny"
                services = ["any"] if " any" in lowered else []
                sources = ["any"] if re.search(r"\bany\b", lowered) else []
                destinations = ["any"] if re.search(r"\bany\b", lowered) else []
                policies.append(
                    SecurityPolicy(
                        id=f"rule-{index}",
                        name=f"Rule {index}",
                        sources=sources,
                        destinations=destinations,
                        services=services,
                        action=action,
                        logging_enabled=" log" in lowered or "set logtraffic" in lowered,
                        disabled=lowered.startswith("inactive") or " disable" in lowered,
                        raw=line,
                    )
                )
        return [*policies, *keyed_policies.values()]

    def _merge_keyed_policy(self, policies: dict[str, SecurityPolicy], policy: SecurityPolicy, key: str) -> None:
        existing = policies.get(key)
        if existing is None:
            policies[key] = policy
            return
        existing.sources = sorted(set([*existing.sources, *policy.sources]))
        existing.destinations = sorted(set([*existing.destinations, *policy.destinations]))
        existing.services = sorted(set([*existing.services, *policy.services]))
        if policy.action == "allow":
            existing.action = "allow"
        existing.logging_enabled = existing.logging_enabled or policy.logging_enabled
        existing.disabled = existing.disabled and policy.disabled
        existing.raw = f"{existing.raw}; {policy.raw}"

    def _parse_keyed_policy(self, index: int, line: str, style: str) -> SecurityPolicy:
        tokens = line.split()
        lowered = [token.lower() for token in tokens]
        name = self._name_from_keyed_policy(tokens, lowered, style) or f"Rule {index}"
        # One token each: the value-list reader runs on to the next stop word,
        # which in ``from-zone A to-zone B policy NAME`` is the rest of the line.
        from_zone = self._value_after_key(tokens, lowered, "from-zone") if style == "juniper-srx" else None
        to_zone = self._value_after_key(tokens, lowered, "to-zone") if style == "juniper-srx" else None
        source_zones = [from_zone] if from_zone else []
        destination_zones = [to_zone] if to_zone else []
        action = self._value_after_key(tokens, lowered, "action") or self._value_after_key(tokens, lowered, "then") or "deny"
        sources = self._first_values_after_keys(tokens, lowered, ("source", "source-address"))
        destinations = self._first_values_after_keys(tokens, lowered, ("destination", "destination-address"))
        services = self._first_values_after_keys(tokens, lowered, ("service", "application"))
        if not services:
            services = self._first_values_after_keys(tokens, lowered, ("destination-port", "port"))
        return SecurityPolicy(
            id=f"rule-{index}",
            name=name,
            sources=sources,
            destinations=destinations,
            services=services,
            source_zones=source_zones,
            destination_zones=destination_zones,
            action="allow" if action.lower() in {"allow", "permit", "accept"} else "deny",
            # ``then`` is Junos's action keyword, present on every rule that
            # permits or denies anything, so counting it as logging marked all
            # 122 policies of a real SRX as logged when only one was.
            logging_enabled=any(token in {"log", "log-start", "log-end"} for token in lowered),
            disabled="disabled" in lowered or "disable" in lowered,
            raw=line,
        )

    def _name_from_keyed_policy(self, tokens: list[str], lowered: list[str], style: str) -> str | None:
        if style == "palo-alto" and "rules" in lowered:
            index = lowered.index("rules")
            if index + 1 < len(tokens):
                return tokens[index + 1].strip('"')
        if style == "juniper-srx" and "policy" in lowered:
            index = lowered.index("policy")
            if index + 1 < len(tokens):
                return tokens[index + 1].strip('"')
        return None

    def _values_after_key(self, tokens: list[str], lowered: list[str], key: str) -> list[str]:
        if key not in lowered:
            return []
        index = lowered.index(key) + 1
        stop_words = {
            "source",
            "destination",
            "service",
            "application",
            "action",
            "from",
            "to",
            "match",
            "then",
            "log",
            "log-start",
            "log-end",
            # Junos writes several match criteria on one line --
            # `match source-address any destination-address web service http`
            # -- and without its hyphenated keywords here the source read as
            # "any, destination-address, web".
            "source-address",
            "destination-address",
            "source-port",
            "destination-port",
            "source-identity",
            "source-user",
            "dynamic-application",
            "url-category",
            "from-zone",
            "to-zone",
        }
        values = []
        while index < len(tokens) and lowered[index] not in stop_words:
            values.append(tokens[index].strip('"[]{};,'))
            index += 1
        return [value for value in values if value]

    def _value_after_key(self, tokens: list[str], lowered: list[str], key: str) -> str | None:
        values = self._values_after_key(tokens, lowered, key)
        return values[0] if values else None

    def _first_values_after_keys(self, tokens: list[str], lowered: list[str], keys: tuple[str, ...]) -> list[str]:
        for key in keys:
            values = self._values_after_key(tokens, lowered, key)
            if values:
                return values
        return []

    def _parse_access_list_policy(self, index: int, line: str) -> SecurityPolicy:
        tokens = line.split()
        lowered = [token.lower() for token in tokens]
        # Firepower writes a third verb.  ``trust`` permits the flow and skips
        # deep inspection, so reading anything that is not ``permit`` as a deny
        # published six entries across the real ASA exports as blocks the
        # device does not make -- and the protocol slot, read as the token
        # after ``permit``/``deny``, was not found either.
        action = "allow" if _ACE_PERMITS.intersection(lowered) else "deny"
        protocol = self._token_after(lowered, _ACE_ACTIONS) or "ip"
        # A standard IOS ACL matches a source address only: there is no
        # protocol and no destination.  Reading the address as the protocol put
        # it in the service field, so ``access-list 5 permit 10.211.191.12``
        # became a rule with no source, no destination and a service of
        # "10.211.191.12".
        standard_source = self._standard_acl_source(tokens, protocol)
        if standard_source is not None:
            return SecurityPolicy(
                id=f"rule-{index}",
                name=f"Rule {index}",
                sources=[standard_source],
                destinations=[],
                services=["any"],
                action=action,
                logging_enabled=bool(_ACE_LOGGING.intersection(lowered)),
                disabled=_ace_inactive(lowered),
                schedule=_ace_time_range(tokens),
                raw=line,
            )
        entry = self._ace_fields(tokens)
        if entry is None:
            service = self._service_from_acl_tokens(tokens, protocol)
            sources, destinations = self._acl_endpoints(tokens)
            source_zones: list[str] = []
            destination_zones: list[str] = []
        else:
            service = entry["service"]
            sources, destinations = entry["sources"], entry["destinations"]
            source_zones, destination_zones = entry["source_zones"], entry["destination_zones"]
        source_ports = entry["source_ports"] if entry else []
        return SecurityPolicy(
            id=f"rule-{index}",
            name=f"Rule {index}",
            sources=sources,
            destinations=destinations,
            source_zones=source_zones,
            destination_zones=destination_zones,
            source_ports=source_ports,
            services=[service],
            action=action,
            logging_enabled=bool(_ACE_LOGGING.intersection(lowered)),
            disabled=_ace_inactive(lowered),
            schedule=_ace_time_range(tokens),
            raw=line,
        )

    def _standard_acl_source(self, tokens: list[str], protocol: str) -> str | None:
        """Return the source of a standard ACL entry, or ``None`` if extended."""
        lowered = [token.lower() for token in tokens]
        action_index = next(
            (i for i, token in enumerate(lowered) if token in _ACE_ACTIONS), -1
        )
        if action_index < 0 or action_index + 1 >= len(tokens):
            return None
        first = tokens[action_index + 1]
        if first.lower() == "any":
            return "any"
        if first.lower() == "host" and action_index + 2 < len(tokens):
            return tokens[action_index + 2]
        if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", first):
            return None
        wildcard = tokens[action_index + 2] if action_index + 2 < len(tokens) else None
        if wildcard and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", wildcard):
            try:
                prefix = 32 - bin(int(ipaddress.IPv4Address(wildcard))).count("1")
                return str(ipaddress.ip_network(f"{first}/{prefix}", strict=False))
            except ValueError:
                return first
        # No wildcard means a single host in a standard ACL.
        return first if protocol == first else first

    #: Port operators and how many values each takes.
    _ACE_PORT_OPERATORS = {"eq": 1, "lt": 1, "gt": 1, "neq": 1, "range": 2}
    #: Identity and TrustSec qualifiers that may precede an address.
    _ACE_QUALIFIERS = {"user": 1, "user-group": 1, "object-group-user": 1, "object-group-security": 1, "security-group": 2}
    #: Keywords after the destination that end the match part of an entry.
    _ACE_TAIL = {"rule-id", "log", "event-log", "time-range", "inactive", "interval", "disable", "default"}

    def _ace_fields(self, tokens: list[str]) -> dict | None:
        """Read an extended entry slot by slot; ``None`` if it is not one.

        ``permit <protocol> [ifc IN] <source> [source port] [ifc OUT]
        <destination> [destination port]``.  The previous reader took the
        token after the protocol as the source and never knew ``ifc`` or a
        source port, so on every Firepower entry -- ``permit tcp ifc inside
        object-group SRC ifc outside object-group DST object-group SVC`` --
        the source read ``ifc inside``, the destination was the real source
        and the port group was dropped, leaving the service a bare ``tcp``.
        That was 38,748 of the 42,727 entries on the largest export here.
        ``any4 rule-id`` came from ``any4``, which was not read as ``any``.
        """
        lowered = [token.lower() for token in tokens]
        action_index = next((i for i, token in enumerate(lowered) if token in _ACE_ACTIONS), -1)
        if action_index < 0 or action_index + 1 >= len(tokens):
            return None
        cursor = action_index + 1
        service_ref = None
        protocol = lowered[cursor]
        if protocol in {"object", "object-group"}:
            if cursor + 1 >= len(tokens):
                return None
            service_ref = tokens[cursor + 1]
            protocol = ""
            cursor += 2
        else:
            cursor += 1

        def qualifiers(at: int) -> int:
            while at < len(lowered) and lowered[at] in self._ACE_QUALIFIERS:
                at += 1 + self._ACE_QUALIFIERS[lowered[at]]
            return at

        def interface(at: int) -> tuple[str | None, int]:
            if at + 1 < len(lowered) and lowered[at] == "ifc":
                return tokens[at + 1], at + 2
            return None, at

        def endpoint(at: int) -> tuple[str | None, int]:
            if at >= len(tokens) or lowered[at] in self._ACE_TAIL:
                return None, at
            token = lowered[at]
            if token in {"any", "any4", "any6"}:
                return "any", at + 1
            if token in {"host", "object", "object-group", "interface"} and at + 1 < len(tokens):
                value = tokens[at + 1]
                return (f"interface {value}" if token == "interface" else value), at + 2
            if "/" in token:
                return tokens[at], at + 1
            if at + 1 < len(tokens) and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", tokens[at]) and re.fullmatch(
                r"\d{1,3}(?:\.\d{1,3}){3}", tokens[at + 1]
            ):
                try:
                    return str(ipaddress.ip_network(f"{tokens[at]}/{tokens[at + 1]}", strict=False)), at + 2
                except ValueError:
                    return f"{tokens[at]} {tokens[at + 1]}", at + 2
            return None, at

        def port(at: int) -> tuple[tuple | None, int]:
            if at < len(lowered) and lowered[at] in self._ACE_PORT_OPERATORS:
                width = self._ACE_PORT_OPERATORS[lowered[at]]
                return (lowered[at], tokens[at + 1 : at + 1 + width]), at + 1 + width
            if (
                at + 1 < len(lowered)
                and lowered[at] == "object-group"
                and lowered[at + 1] in getattr(self, "_ace_service_names", set())
            ):
                return ("group", [tokens[at + 1]]), at + 2
            return None, at

        cursor = qualifiers(cursor)
        in_interface, cursor = interface(cursor)
        source, cursor = endpoint(cursor)
        if source is None:
            return None
        source_port, cursor = port(cursor)  # narrows where traffic comes from, not what it reaches
        cursor = qualifiers(cursor)
        out_interface, cursor = interface(cursor)
        destination, cursor = endpoint(cursor)
        if destination is None:
            return None
        destination_port, cursor = port(cursor)
        if destination_port is None and cursor + 1 < len(lowered) and lowered[cursor] in {"object", "object-group"}:
            # A trailing object after the destination can only be its port.
            destination_port = ("group", [tokens[cursor + 1]])
        return {
            "sources": [source],
            "destinations": [destination],
            "source_zones": [in_interface] if in_interface else [],
            "destination_zones": [out_interface] if out_interface else [],
            "service": self._ace_service(protocol, service_ref, destination_port),
            "source_ports": [self._ace_service(protocol, None, source_port)] if source_port else [],
        }

    def _ace_service(self, protocol: str, service_ref: str | None, destination_port: tuple | None) -> str:
        if destination_port is not None and destination_port[0] == "group":
            return destination_port[1][0]
        if service_ref is not None:
            return service_ref
        if protocol in {"ip", "icmp"} or destination_port is None:
            return "any" if protocol == "ip" else protocol
        operator, values = destination_port
        numbers = [self._asa_port_number(value) for value in values]
        # Kept as written (`tcp/http`): the report quotes the entry, and the
        # matching engines read Cisco's port names.
        if operator in {"eq", "range"} and values:
            return f"{protocol}/{'-'.join(values)}"
        if operator == "lt" and numbers and numbers[0]:
            return f"{protocol}/1-{numbers[0] - 1}" if numbers[0] > 1 else protocol
        if operator == "gt" and numbers and numbers[0] is not None:
            return f"{protocol}/{numbers[0] + 1}-65535" if numbers[0] < 65535 else protocol
        # `neq` opens every port but the one it names: no narrower than the protocol.
        return protocol

    def _service_from_acl_tokens(self, tokens: list[str], protocol: str) -> str:
        lowered = [token.lower() for token in tokens]
        if protocol in {"ip", "icmp"}:
            return "any" if protocol == "ip" else protocol
        # ``permit object SVC ...`` and ``permit object-group SVCGRP ...`` name a
        # service object in the protocol slot. Reading the keyword itself as the
        # protocol made the service literally "object".
        if protocol in {"object", "object-group"}:
            action_index = next((index for index, token in enumerate(lowered) if token in _ACE_ACTIONS), -1)
            if action_index >= 0 and action_index + 2 < len(tokens):
                return tokens[action_index + 2]
        for operator in ("eq", "range"):
            if operator in lowered:
                index = lowered.index(operator)
                values = tokens[index + 1 : index + 3] if operator == "range" else tokens[index + 1 : index + 2]
                if values:
                    return f"{protocol}/{'-'.join(values)}"
        return protocol

    def _acl_endpoints(self, tokens: list[str]) -> tuple[list[str], list[str]]:
        lowered = [token.lower() for token in tokens]
        try:
            action_index = next(index for index, token in enumerate(lowered) if token in _ACE_ACTIONS)
        except StopIteration:
            return [], []
        cursor = action_index + 2
        # The protocol slot may be ``object NAME`` or ``object-group NAME``, two
        # tokens rather than one. Advancing only past ``object-group`` left the
        # cursor on the object name for an ``object`` reference, so the source
        # was read as "<name> object" and matched no defined object -- every
        # rule using ``permit object`` lost both endpoints.
        if action_index + 1 < len(lowered) and lowered[action_index + 1] in {"object", "object-group"}:
            cursor += 1
        source, cursor = self._acl_endpoint(tokens, cursor)
        destination, _ = self._acl_endpoint(tokens, cursor)
        return [source] if source else [], [destination] if destination else []

    def _acl_endpoint(self, tokens: list[str], cursor: int) -> tuple[str | None, int]:
        if cursor >= len(tokens):
            return None, cursor
        token = tokens[cursor].lower()
        if token == "any":
            return "any", cursor + 1
        if token == "host" and cursor + 1 < len(tokens):
            return tokens[cursor + 1], cursor + 2
        if token in {"object", "object-group"} and cursor + 1 < len(tokens):
            return tokens[cursor + 1], cursor + 2
        if cursor + 1 < len(tokens):
            try:
                network = str(ipaddress.ip_network(f"{tokens[cursor]}/{tokens[cursor + 1]}", strict=False))
                return network, cursor + 2
            except ValueError:
                return f"{tokens[cursor]} {tokens[cursor + 1]}", cursor + 2
        return tokens[cursor], cursor + 1

    def _token_after(self, tokens: list[str], markers: tuple[str, ...]) -> str | None:
        for marker in markers:
            if marker in tokens:
                index = tokens.index(marker)
                if index + 1 < len(tokens):
                    return tokens[index + 1]
        return None

    def _parse_routes(self, lines: list[str]) -> list[Route]:
        routes: list[Route] = []
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("route "):
                parts = line.split()
                # ``route <ifname> <dest> <mask> [gateway] [metric]``. A
                # blackhole route names no gateway (``route null0 1.1.1.0
                # 255.255.255.0``); requiring five tokens discarded it, so the
                # destination looked unrouted.
                if len(parts) >= 4:
                    try:
                        destination = str(ipaddress.ip_network(f"{parts[2]}/{parts[3]}", strict=False))
                    except ValueError:
                        destination = parts[2]
                    gateway = parts[4] if len(parts) >= 5 else parts[1]
                    routes.append(Route(destination=destination, gateway=gateway, interface=parts[1]))
            elif lowered.startswith(("ip route ", "ipv6 route ")):
                route = self._ios_static_route(line.split())
                if route is not None:
                    routes.append(route)
            elif lowered.startswith("set static-route"):
                parts = line.split()
                if len(parts) >= 4:
                    routes.append(Route(destination=parts[-2], gateway=parts[-1]))
        return routes

    def _ios_static_route(self, parts: list[str]) -> Route | None:
        """``ip route`` in either the classic or the prefix form.

        IOS writes ``ip route 10.0.0.0 255.0.0.0 10.1.1.1``; NX-OS writes
        ``ip route 10.176.0.0/12 10.1.248.11``.  Only the first was read, so a
        Nexus switch's entire static routing table was dropped -- two routes on
        the real export here, and the route checks had nothing to assess.
        """
        cursor = 2
        if len(parts) > cursor + 1 and parts[cursor].lower() == "vrf":
            cursor += 2
        if cursor >= len(parts):
            return None
        if "/" in parts[cursor]:
            destination, cursor = parts[cursor], cursor + 1
        else:
            destination, cursor = self._acl_endpoint(parts, cursor)
            if destination is None:
                return None
        gateway = None
        interface = None
        skip = {"name", "tag", "track", "permanent", "vrf"}
        remaining = parts[cursor:]
        index = 0
        while index < len(remaining):
            token = remaining[index]
            if token.lower() in skip:
                index += 2
                continue
            if self._is_ip_literal(token):
                gateway = gateway or token
            elif not token.isdigit():
                interface = interface or token
            index += 1
        return Route(destination=destination, gateway=gateway, interface=interface)

    @staticmethod
    def _is_ip_literal(token: str) -> bool:
        try:
            ipaddress.ip_address(token)
        except ValueError:
            return False
        return True

    #: A logging directive, as opposed to any line that happens to contain the
    #: word.  A terminal capture ends sessions with "Inactive timeout reached,
    #: logging out." and that sentence was being reported to the reader as a
    #: configured log destination.
    _LOGGING_DIRECTIVE = re.compile(
        r"^(?:no\s+)?(?:logging|syslog|log\s|set\s+log)", re.IGNORECASE
    )

    #: The Cisco syslog messages that record traffic: a connection being built
    #: or torn down, and traffic being denied.  A device that emits none of
    #: these keeps no record of what it passed or blocked, however much else it
    #: logs.  Suppressing them is written as `no logging message <id>`.
    _TRAFFIC_EVENT_IDS = {
        "302013": "TCP connection built",
        "302014": "TCP connection torn down",
        "302015": "UDP connection built",
        "302016": "UDP connection torn down",
        "302017": "GRE connection built",
        "302018": "GRE connection torn down",
        "302020": "ICMP connection built",
        "302021": "ICMP connection torn down",
        "106023": "traffic denied by access list",
        "106100": "access list hit count",
        "106015": "TCP traffic denied, no connection",
        "313001": "ICMP traffic denied",
        "313008": "IPv6 ICMP traffic denied",
    }
    _SUPPRESSED_MESSAGE = re.compile(
        r"^no\s+logging\s+message\s+(\d+)", re.IGNORECASE
    )

    def _parse_logging(self, lines: list[str]) -> LoggingSettings:
        logging_lines = [
            line
            for line in lines
            if self._LOGGING_DIRECTIVE.match(line.strip())
            or "logtraffic" in line.lower()
        ]
        suppressed = []
        for line in lines:
            match = self._SUPPRESSED_MESSAGE.match(line.strip())
            if match and match.group(1) in self._TRAFFIC_EVENT_IDS:
                identifier = match.group(1)
                suppressed.append(f"{identifier} ({self._TRAFFIC_EVENT_IDS[identifier]})")
        return LoggingSettings(
            enabled=bool(logging_lines),
            destinations=logging_lines[:5],
            suppressed_traffic_events=sorted(set(suppressed)),
        )

    def _parse_management(self, lines: list[str]) -> list[str]:
        """List the management services the configuration actually enables.

        Matching the bare protocol name anywhere on a line reported a service
        as enabled because the line switching it *off* mentions it:
        ``no ip http server`` produced a high-severity "insecure management
        service enabled: http" on a switch where HTTP is explicitly disabled.
        A negated line now disables the service, and only statements that
        configure a service count as enabling it.
        """
        services: set[str] = set()
        disabled: set[str] = set()
        for line in lines:
            lowered = line.strip().lower()
            if not lowered:
                continue
            negated = lowered.startswith("no ")
            statement = lowered[3:].strip() if negated else lowered
            found = self._management_services_in(statement)
            if not found:
                continue
            if negated:
                disabled.update(found)
            else:
                services.update(found)
        return sorted(services - disabled)

    def _management_services_in(self, statement: str) -> set[str]:
        found: set[str] = set()
        if statement.startswith("ip http secure-server"):
            found.add("https")
        elif statement.startswith("ip http server"):
            found.add("http")
        elif statement.startswith("snmp-server") or statement.startswith("set snmp"):
            found.add("snmp")
        elif statement.startswith("transport input"):
            # ``transport input ssh telnet`` lists the permitted protocols.
            for token in statement.split()[2:]:
                if token in {"ssh", "telnet"}:
                    found.add(token)
                elif token == "all":
                    found.update({"ssh", "telnet"})
        elif statement.startswith("set allowaccess"):
            for token in statement.split()[2:]:
                if token in {"ssh", "telnet", "http", "https", "snmp"}:
                    found.add(token)
        else:
            # ASA-style ``ssh 10.0.0.0 255.255.255.0 inside`` / ``http ...``.
            # Only an access statement naming a source enables the service:
            # ``telnet timeout 10`` is a default line on every ASA/FTD and
            # reported telnet as enabled on a device with no telnet access.
            tokens = statement.split()
            head = tokens[0] if tokens else ""
            if head in {"ssh", "telnet", "http", "https"} and _management_source_token(tokens):
                found.add(head)
        return found

    def _parse_management_access(self, lines: list[str]) -> ManagementAccess:
        sources: set[str] = set()
        for line in lines:
            stripped = line.strip()
            lowered = stripped.lower()
            if lowered.startswith(("ssh ", "http ", "telnet ")):
                parts = stripped.split()
                # ``ssh version 2`` / ``telnet timeout 10`` / ``http server
                # enable`` are settings, not a permitted source address.
                if _management_source_token(parts):
                    sources.add(parts[1])
            if lowered.startswith("set trustedhost"):
                parts = stripped.split()
                if len(parts) >= 3:
                    sources.add(parts[-1])
            # A Cisco vty line restricted with ``access-class <acl> in`` is a
            # management source restriction; treating it as absent reported a
            # high-severity finding against a switch that restricts admin
            # access to two access lists.
            access_class = re.match(r"access-class\s+(\S+)\s+in\b", lowered)
            if access_class:
                sources.add(f"access-class {access_class.group(1)}")
        return ManagementAccess(allowed_sources=sorted(sources))

    def _parse_system(self, lines: list[str]) -> SystemSettings:
        settings = SystemSettings()
        for line in lines:
            lowered = line.lower()
            if lowered.startswith(("hostname ", "set hostname ")):
                settings.hostname = line.split()[-1].strip('"')
            if "timeout" in lowered:
                numbers = re.findall(r"\d+", line)
                if numbers:
                    settings.admin_timeout_minutes = int(numbers[-1])
            # ``aaa common-criteria policy PassPolicy`` configures password
            # strength but contains neither "password" nor a length keyword, so
            # a name-based match missed it and reported the policy as absent.
            if lowered.startswith("aaa common-criteria policy") or (
                "password" in lowered and any(token in lowered for token in ("policy", "length", "min"))
            ):
                settings.password_policy = line
                policy_index = lines.index(line) if line in lines else -1
                body = self._password_policy_body(lines, policy_index)
                if body:
                    settings.password_policy = "; ".join([line, *body])
            if "banner" in lowered and any(token in lowered for token in ("login", "motd", "pre")):
                settings.pre_login_banner = line
            if "banner" in lowered and any(token in lowered for token in ("exec", "post")):
                settings.post_login_banner = line
        return settings

    PASSWORD_ATTRIBUTES = (
        "min-length",
        "max-length",
        "minimum-length",
        "numeric-count",
        "upper-case",
        "lower-case",
        "special-case",
        "char-changes",
        "lifetime",
    )

    def _password_policy_body(self, lines: list[str], header_index: int) -> list[str]:
        """Return the attribute lines that belong to a password policy block.

        A Cisco ``aaa common-criteria policy`` names the policy on one line and
        states its strength on the following lines.  Recording only the header
        left the policy looking unspecified, so a switch enforcing an eight
        character minimum with complexity requirements was reported as having
        an unconfirmed password policy.
        """
        if header_index < 0:
            return []
        body: list[str] = []
        for line in lines[header_index + 1 :]:
            stripped = line.strip()
            if stripped in {"!", "end", "exit"}:
                break
            if not any(stripped.lower().startswith(item) for item in self.PASSWORD_ATTRIBUTES):
                break
            body.append(stripped)
        return body

    def _parse_snmp(self, lines: list[str]) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        access_lists: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if "snmp" not in lowered:
                continue
            if "v3" in lowered or "version 3" in lowered:
                versions.add("v3")
            if "v2c" in lowered or "version 2" in lowered:
                versions.add("v2c")
            if "v1" in lowered or "version 1" in lowered:
                versions.add("v1")
            community_match = re.search(r"community\s+(\S+)", line, re.IGNORECASE)
            if community_match:
                communities.add(community_match.group(1).strip('"'))
            view_match = re.search(r"\bview\s+(\S+)", line, re.IGNORECASE)
            if view_match:
                views.add(view_match.group(1).strip('"'))
            if "access-list" in lowered or re.search(r"\bacl\b", lowered):
                access_lists.add(line)
        return SnmpSettings(
            enabled=any("snmp" in line.lower() for line in lines),
            versions=sorted(versions),
            communities=sorted(communities),
            views=sorted(views),
            access_lists=sorted(access_lists),
        )

    def _parse_ntp(self, lines: list[str]) -> NtpSettings:
        servers: set[str] = set()
        auth_enabled = False
        for line in lines:
            lowered = line.lower()
            if "ntp" not in lowered:
                continue
            if "authenticate" in lowered or "authentication" in lowered or "trusted-key" in lowered:
                auth_enabled = True
            server_match = re.search(r"ntp\s+server\s+(\S+)", line, re.IGNORECASE)
            if server_match:
                servers.add(server_match.group(1).strip('"'))
        return NtpSettings(
            enabled=bool(servers) or any("ntp" in line.lower() for line in lines),
            servers=sorted(servers),
            authentication_enabled=auth_enabled,
        )

    def _parse_aaa(self, lines: list[str]) -> AaaSettings:
        radius: set[str] = set()
        tacacs: set[str] = set()
        methods: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if "radius" in lowered:
                radius.add(line)
            if "tacacs" in lowered:
                tacacs.add(line)
            if lowered.startswith("aaa ") or "set auth-type" in lowered:
                methods.add(line)
        return AaaSettings(
            radius_servers=sorted(radius),
            tacacs_servers=sorted(tacacs),
            authentication_methods=sorted(methods),
        )

    def _parse_vpn_crypto(self, lines: list[str]) -> VpnCryptoSettings:
        joined = "\n".join(lines).lower()
        lifetime = self._first_int(joined, r"lifetime\s+(\d+)")
        tls_min = None
        tls_match = re.search(r"tls(?:-min|-version|min-version)?\s+([.\w]+)", joined)
        if tls_match:
            tls_min = tls_match.group(1).upper().replace("TLSV", "TLS")
        return VpnCryptoSettings(
            ike_version="ikev2" if "ikev2" in joined else ("ikev1" if "ikev1" in joined else None),
            phase1_encryption=self._first_crypto(joined, ("aes-512", "aes512", "aes-256", "aes256", "aes-128", "aes128", "3des")),
            phase1_hash=self._first_crypto(joined, ("sha512", "sha-512", "sha256", "sha-256", "sha1", "md5")),
            phase1_dh_group=self._first_text_match(joined, r"(?:group|dh-group|set dhgrp)\s+(\d+)"),
            phase1_lifetime_seconds=lifetime,
            phase2_encryption=self._first_crypto(joined, ("aes-512", "aes512", "aes-256", "aes256", "aes-128", "aes128", "3des")),
            phase2_hash=self._first_crypto(joined, ("sha512", "sha-512", "sha256", "sha-256", "sha1", "md5")),
            phase2_dh_group=self._first_text_match(joined, r"(?:pfs|dh-group|set dhgrp)\s+(\d+)"),
            pfs_enabled=True if "pfs enable" in joined or "set pfs enable" in joined else None,
            tls_min_version=tls_min,
            split_tunnel_enabled=True if "split-tunnel enable" in joined or "split-tunneling enable" in joined else None,
        )

    def _first_crypto(self, text: str, candidates: tuple[str, ...]) -> str | None:
        for candidate in candidates:
            if candidate in text:
                return candidate.replace("aes512", "aes-512").replace("aes256", "aes-256").replace("aes128", "aes-128").upper()
        return None

    def _first_text_match(self, text: str, pattern: str) -> str | None:
        match = re.search(pattern, text)
        return match.group(1) if match else None

    def _first_int(self, text: str, pattern: str) -> int | None:
        match = re.search(pattern, text)
        return int(match.group(1)) if match else None

    def _elements(self, root: ET.Element, tag: str) -> list[ET.Element]:
        return [element for element in root.iter() if self._tag(element) == tag]

    def _tag(self, element: ET.Element) -> str:
        return element.tag.rsplit("}", 1)[-1]

    def _child(self, element: ET.Element, tag: str) -> ET.Element | None:
        for child in list(element):
            if self._tag(child) == tag:
                return child
        return None

    def _child_text(self, element: ET.Element, tag: str) -> str | None:
        child = self._child(element, tag)
        if child is None or child.text is None:
            return None
        text = child.text.strip()
        return text or None

    def _first_text(self, root: ET.Element, tag: str) -> str | None:
        for element in root.iter():
            if self._tag(element) == tag and element.text:
                text = element.text.strip()
                if text:
                    return text
        return None

    def _first_child_text(self, element: ET.Element, tags: tuple[str, ...]) -> str | None:
        """The first tag in ``tags`` that carries a value, in *that* order.

        This walked the element once and took whichever listed tag appeared
        first in the document, so the order of the tuple -- which is the
        caller stating its preference -- decided nothing. An SFOS service
        object writes ``<Type>IP</Type>`` above ``<ProtocolName>AH</...>``,
        so every IP-protocol service (AH, ESP, GRE, OSPF, PIM, IGMP) came
        back as protocol "IP" with no port, and FRR-SERVICE-001 reported each
        of them as permitting every protocol and every port. AH is protocol
        51.
        """
        for tag in tags:
            for descendant in element.iter():
                if self._tag(descendant) == tag and descendant.text:
                    text = descendant.text.strip()
                    if text:
                        return text
        return None

    def _descendant_texts(self, element: ET.Element, container_tag: str, value_tag: str) -> list[str]:
        values: list[str] = []
        for container in element.iter():
            if self._tag(container) != container_tag:
                continue
            for descendant in container.iter():
                if self._tag(descendant) == value_tag and descendant.text:
                    text = descendant.text.strip()
                    if text:
                        values.append(text)
        return values

    def _descendant_any_texts(self, element: ET.Element, tag: str) -> list[str]:
        values: list[str] = []
        for descendant in element.iter():
            if self._tag(descendant) == tag and descendant.text:
                text = descendant.text.strip()
                if text:
                    values.append(text)
        return values

    def _policy_summary(
        self,
        name: str,
        source_zones: list[str],
        destination_zones: list[str],
        sources: list[str],
        destinations: list[str],
        services: list[str],
    ) -> str:
        return (
            f"{name}: zones {source_zones or ['any']} -> {destination_zones or ['any']}; "
            f"sources {sources or ['any']}; destinations {destinations or ['any']}; "
            f"services {services or ['any']}"
        )


def _management_source_token(tokens: list[str]) -> bool:
    """True when ``tokens[1]`` of an ``ssh|telnet|http <src> <mask> <if>``
    statement is an address: ``0`` (ASA shorthand), an IPv4/IPv6 address or
    an IPv6 prefix. Keywords such as ``timeout``, ``version``, ``server`` or
    ``key-exchange`` configure the service without permitting anyone to it.
    """
    if len(tokens) < 3:
        return False
    candidate = tokens[1]
    if candidate == "0":
        return True
    try:
        ipaddress.ip_network(candidate, strict=False)
    except ValueError:
        return False
    return True
