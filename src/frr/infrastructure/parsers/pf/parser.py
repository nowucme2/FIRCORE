"""pfSense and OPNsense ``config.xml``.

Both platforms are pf front-ends that persist the whole appliance in a single
XML document, and neither states its rules the way the SFOS-shaped XML reader
in :class:`HeuristicParser` expects.  Parsed with that reader a real export
yields a hostname and nothing else -- no interfaces, no rules, no NAT, no
accounts -- so every policy check ran against an empty rulebase and the report
presented a firewall that had never been read as a firewall with no findings.

The two dialects disagree in ways that a single reader has to absorb:

* pfSense keeps filter rules in ``<filter><rule>`` with nested
  ``<source><network>`` children.  OPNsense's current firewall plugin keeps
  them in ``<OPNsense><Firewall><Filter><rules><rule uuid=...>`` with flat
  ``<source_net>`` children and leaves the legacy ``<filter>`` empty, so a
  reader that knows only the legacy path finds nothing on a current export.
* pfSense writes a boolean as the presence of an empty element
  (``<enable></enable>``); OPNsense writes ``<enable>1</enable>``.  Reading
  either as "text is truthy" disables every pfSense setting.
* pfSense marks an enabled rule by the *absence* of ``<disabled>``; OPNsense
  by ``<enabled>1</enabled>``.

Rules are rendered into a pf-syntax ``raw`` summary rather than an XML
fragment.  That is the form an administrator reads in the ruleset, and it lets
the shared pf binding pass recover the interface and direction the same way it
does for a ``pf.conf`` capture.
"""

import ipaddress
import re
import xml.etree.ElementTree as ET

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
    NatPolicy,
    NtpSettings,
    PasswordPolicy,
    Route,
    ScheduleObject,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnConfiguration,
    VpnCryptoSettings,
)
from frr.infrastructure.parsers.base import config_hash
from frr.infrastructure.parsers.generic import HeuristicParser

#: Values a pf front-end uses for "no restriction on this dimension".
_ANY = {"", "any", "all", "0.0.0.0/0", "::/0"}

#: Rule element paths, in the order a reader should try them.  The legacy
#: ``filter`` path is kept because pfSense still uses it and an OPNsense
#: config that predates the firewall plugin does too.
_RULE_PATHS = ("./filter/rule", "./OPNsense/Firewall/Filter/rules/rule")

_NAT_PATHS = ("./nat/rule", "./nat/outbound/rule")


class PfConfigParser(HeuristicParser):
    """Read a pfSense or OPNsense ``config.xml`` into the common model."""

    plugin_name = "pf"
    capabilities = {
        "xml": True,
        "security_policies": True,
        "interfaces": True,
        "nat": True,
        "management": True,
    }

    def parse(self, config_text: str) -> CommonFirewallModel:
        root = self._root(config_text)
        if root is None:
            return super().parse(config_text)
        return self._parse_config_xml(root, config_text)

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        """Count the filter rules the export states.

        Counting only the rule elements this parser also reads keeps
        ``FRR-PARSE-001`` honest in both directions: a dialect that moves its
        rulebase (OPNsense's firewall plugin) is counted where it actually
        lives, and NAT rules -- which are not security policies -- are left
        out so a complete parse does not look like a shortfall.
        """
        root = self._root(config_text)
        if root is None:
            return None
        entries = sum(len(root.findall(path)) for path in _RULE_PATHS)
        return entries or None

    def _root(self, config_text: str) -> ET.Element | None:
        """Return the document root when this really is a pf ``config.xml``."""
        if not config_text.lstrip().startswith("<"):
            return None
        try:
            root = ET.fromstring(config_text)
        except ET.ParseError:
            return None
        return root if root.tag.lower() in {"pfsense", "opnsense"} else None

    # ---------------------------------------------------------------- model

    def _parse_config_xml(self, root: ET.Element, config_text: str) -> CommonFirewallModel:
        interfaces = self._interfaces(root)
        networks = self._interface_networks(root)
        policies = self._policies(root, networks)
        addresses, services = self._aliases(root)
        addresses = [*self._interface_macros(root, networks), *addresses]
        tunnels, crypto = self._ipsec(root)
        model = CommonFirewallModel(
            vendor=self.vendor,
            raw_config_hash=config_hash(config_text),
            interfaces=interfaces,
            address_objects=addresses,
            service_objects=services,
            security_policies=policies,
            nat_policies=self._nat_policies(root, networks),
            routes=self._routes(root),
            logging=LoggingSettings(
                enabled=any(policy.logging_enabled for policy in policies),
                destinations=["Per-rule pf log setting"],
            ),
            management_services=self._management_services(root),
            system_settings=self._system_settings(root),
            snmp=self._snmp(root),
            ntp=self._ntp(root),
            local_users=self._local_users(root),
            certificates=self._certificates(root),
            high_availability=self._high_availability(root),
            aaa=self._aaa(root),
            schedules=self._schedules(root),
            vpn_configuration=tunnels,
            vpn_crypto=crypto,
        )
        model.device_name = model.system_settings.hostname
        model.device_type = self.vendor.value
        model.os_name = "pfSense" if root.tag.lower() == "pfsense" else "OPNsense"
        # Deliberately not ``<version>``: on pfSense that element is the
        # configuration-format revision the upgrade scripts bump, not the
        # firmware release.  Feeding it to advisory matching would look up
        # CVEs against a version string the vendor never shipped, so the
        # honest "version is not extracted" finding is left to stand.
        model.os_version = self._text(root, "./system/firmware/version")
        model.context_name = model.system_settings.hostname
        model.context_type = "device"
        model.zones = sorted({item.zone for item in interfaces if item.zone})
        return model

    # ----------------------------------------------------------- interfaces

    def _interfaces(self, root: ET.Element) -> list[Interface]:
        """Read ``<interfaces>``, whose children are named by assignment.

        The element name is the pf interface key (``wan``, ``lan``, ``opt1``)
        that every rule refers to, so it is the interface name; ``<if>`` holds
        the hardware device and ``<descr>`` the label the administrator sees.
        """
        interfaces: list[Interface] = []
        container = root.find("./interfaces")
        for element in list(container) if container is not None else []:
            name = element.tag
            address = self._text(element, "./ipaddr")
            subnet = self._text(element, "./subnet")
            interfaces.append(
                Interface(
                    name=name,
                    zone=(self._text(element, "./descr") or name).upper(),
                    ip_address=self._address(address, subnet),
                    enabled=self._flag(element, "enable"),
                    parent_interface=self._text(element, "./if"),
                    interface_type="loopback" if self._flag(element, "virtual") else "physical",
                    network_prefixes=[
                        *self._prefixes(address, subnet),
                        *self._prefixes(
                            self._text(element, "./ipaddrv6"),
                            self._text(element, "./subnetv6"),
                        ),
                    ],
                )
            )
        for element in root.findall("./vlans/vlan"):
            device, tag = self._text(element, "./if"), self._text(element, "./tag")
            if not device or not (tag or "").isdigit():
                continue
            interfaces.append(
                Interface(
                    name=f"{device}.{tag}",
                    zone=(self._text(element, "./descr") or "").upper() or None,
                    parent_interface=device,
                    interface_type="vlan",
                    vlan_id=int(tag),
                )
            )
        return interfaces

    def _interface_networks(self, root: ET.Element) -> dict[str, dict[str, str]]:
        """Map the pseudo-hosts a rule may name to the address they stand for.

        pf lets a rule say ``lan`` for "the LAN subnet" and ``lanip`` for "the
        LAN interface address".  Leaving those as bare keys makes a rule that
        is scoped to one subnet indistinguishable from one that names an
        object, so they are resolved wherever the interface states an address.

        The map is kept per address family because the same key means a
        different network in each.  Resolving ``lan`` on an ``inet6`` rule
        against the IPv4 subnet claims the rule filters traffic it never sees,
        and makes the IPv4 and IPv6 halves of pfSense's default rule pair look
        identical -- which reported one as a duplicate of the other.
        """
        networks: dict[str, dict[str, str]] = {"inet": {}, "inet6": {}}
        container = root.find("./interfaces")
        for element in list(container) if container is not None else []:
            for family, address_tag, subnet_tag in (
                ("inet", "./ipaddr", "./subnet"),
                ("inet6", "./ipaddrv6", "./subnetv6"),
            ):
                address = self._text(element, address_tag)
                prefixes = self._prefixes(address, self._text(element, subnet_tag))
                if prefixes:
                    networks[family][element.tag] = prefixes[0]
                # A DHCP interface states ``dhcp`` where its address would be,
                # so resolving ``wanip`` against it turns a NAT destination
                # into the word ``dhcp``.  Leave the pseudo-host name in place
                # instead: it names the address correctly even though the
                # export cannot say what that address currently is.
                if address and self._is_ip(address):
                    networks[family][f"{element.tag}ip"] = address
        return networks

    def _interface_macros(
        self, root: ET.Element, networks: dict[str, dict[str, str]]
    ) -> list[AddressObject]:
        """Declare the address macros the platform defines for each interface.

        pf gives every assigned interface a ``lan``/``lanip`` pair of macros
        that a rule may name in place of an address.  They are definitions the
        platform ships, not names an administrator has to create, so a rule
        that uses one is not referencing an undefined object -- which is how a
        rule on an interface whose address the export does not state (a
        track6 IPv6 delegation, say) was being read.
        """
        macros: list[AddressObject] = []
        container = root.find("./interfaces")
        for element in list(container) if container is not None else []:
            label = (self._text(element, "./descr") or element.tag).upper()
            network = networks["inet"].get(element.tag) or networks["inet6"].get(element.tag)
            address = networks["inet"].get(f"{element.tag}ip") or networks["inet6"].get(
                f"{element.tag}ip"
            )
            macros.append(
                AddressObject(
                    name=element.tag,
                    value=network or f"{label} interface network",
                )
            )
            macros.append(
                AddressObject(
                    name=f"{element.tag}ip",
                    value=address or f"{label} interface address",
                )
            )
        return macros

    # -------------------------------------------------------------- policies

    def _policies(
        self, root: ET.Element, networks: dict[str, dict[str, str]]
    ) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        for element in root.findall("./filter/rule"):
            policies.append(self._legacy_rule(element, len(policies) + 1, networks))
        for element in root.findall("./OPNsense/Firewall/Filter/rules/rule"):
            policies.append(self._plugin_rule(element, len(policies) + 1, networks))
        return policies

    def _legacy_rule(
        self, element: ET.Element, index: int, networks: dict[str, dict[str, str]]
    ) -> SecurityPolicy:
        """Build a policy from a pfSense ``<filter><rule>`` element."""
        action = (self._text(element, "./type") or "pass").lower()
        protocol = (self._text(element, "./protocol") or "").lower()
        family = (self._text(element, "./ipprotocol") or "inet").lower()
        scope = self._family_networks(networks, family)
        source, source_port = self._legacy_endpoint(element, "source", scope)
        destination, destination_port = self._legacy_endpoint(element, "destination", scope)
        interfaces = self._interface_list(element)
        return self._policy(
            index=index,
            identifier=self._text(element, "./tracker"),
            name=self._text(element, "./descr"),
            action=action,
            protocol=protocol,
            source=source,
            source_port=source_port,
            destination=destination,
            destination_port=destination_port,
            interfaces=interfaces,
            direction=(self._text(element, "./direction") or "in").lower(),
            quick=not self._flag(element, "floating") or self._flag(element, "quick"),
            disabled=self._flag(element, "disabled"),
            logging=self._flag(element, "log"),
            ip_protocol=family,
            sequence=None,
            schedule=self._text(element, "./sched"),
        )

    def _plugin_rule(
        self, element: ET.Element, index: int, networks: dict[str, dict[str, str]]
    ) -> SecurityPolicy:
        """Build a policy from an OPNsense ``Firewall/Filter/rules/rule``."""
        protocol = (self._text(element, "./protocol") or "").lower()
        sequence = self._text(element, "./sequence")
        family = (self._text(element, "./ipprotocol") or "inet").lower()
        scope = self._family_networks(networks, family)
        return self._policy(
            index=index,
            identifier=element.get("uuid"),
            name=self._text(element, "./description"),
            action=(self._text(element, "./action") or "pass").lower(),
            protocol="" if protocol in {"any", ""} else protocol,
            source=self._endpoint_value(self._text(element, "./source_net"), scope),
            source_port=self._text(element, "./source_port"),
            destination=self._endpoint_value(self._text(element, "./destination_net"), scope),
            destination_port=self._text(element, "./destination_port"),
            interfaces=self._interface_list(element),
            direction=(self._text(element, "./direction") or "in").lower(),
            quick=self._flag(element, "quick"),
            # The plugin states the enabled state positively, so a rule
            # without the element is disabled -- the opposite of the legacy
            # ``<disabled>`` marker.
            disabled=not self._flag(element, "enabled"),
            logging=self._flag(element, "log"),
            ip_protocol=family,
            sequence=int(sequence) if (sequence or "").isdigit() else None,
            schedule=self._text(element, "./sched"),
        )

    def _policy(
        self,
        *,
        index: int,
        identifier: str | None,
        name: str | None,
        action: str,
        protocol: str,
        source: str,
        source_port: str | None,
        destination: str,
        destination_port: str | None,
        interfaces: list[str],
        direction: str,
        quick: bool,
        disabled: bool,
        logging: bool,
        ip_protocol: str,
        sequence: int | None,
        schedule: str | None = None,
    ) -> SecurityPolicy:
        rule_name = name or f"Rule {index}"
        raw = self._pf_summary(
            action=action,
            direction=direction,
            quick=quick,
            interfaces=interfaces,
            ip_protocol=ip_protocol,
            protocol=protocol,
            source=source,
            source_port=source_port,
            destination=destination,
            destination_port=destination_port,
            logging=logging,
            name=rule_name,
        )
        return SecurityPolicy(
            id=f"pf-rule-{identifier or index}",
            name=rule_name,
            sources=[source],
            destinations=[destination],
            services=[self._service(protocol, destination_port or source_port)],
            action="allow" if action in {"pass", "allow", "permit"} else "deny",
            logging_enabled=logging,
            disabled=disabled,
            raw=raw,
            sequence=sequence if sequence is not None else index,
            # pf evaluates a rule only against its address family, so the IPv4
            # and IPv6 halves of a default rule pair are not each other's
            # duplicate or shadow.  Naming the family as the scope states that
            # explicitly instead of leaving it to whether the two happened to
            # resolve to different addresses.  It is derived, not a rule list
            # the device keeps separately, so rulebase-structure checks still
            # see one ordered ruleset.
            rulebase_name=ip_protocol,
            rulebase_derived=True,
            # A rule that names one interface is evaluated only there.  A
            # floating rule names several or none, and claiming one of them
            # would scope shadow analysis to a list the device does not use.
            attached_interface=interfaces[0] if len(interfaces) == 1 else None,
            direction=direction,
            schedule=schedule,
        )

    def _legacy_endpoint(
        self, element: ET.Element, side: str, networks: dict[str, str]
    ) -> tuple[str, str | None]:
        """Read a nested pfSense ``<source>``/``<destination>`` element."""
        node = element.find(f"./{side}")
        if node is None:
            return "any", None
        port = self._text(node, "./port")
        if node.find("./any") is not None:
            return "any", port
        value = (
            self._text(node, "./address")
            or self._text(node, "./network")
            or ""
        )
        endpoint = self._endpoint_value(value, networks)
        # pfSense negates by the bare presence of ``<not>``; OPNsense writes
        # ``<not>0</not>`` on every rule, so presence alone would invert every
        # NAT endpoint on an OPNsense export.
        if self._flag(node, "not"):
            endpoint = f"!{endpoint}"
        return endpoint, port

    def _family_networks(
        self, networks: dict[str, dict[str, str]], family: str
    ) -> dict[str, str]:
        """Pick the resolution map for a rule's address family.

        ``inet46`` matches both families, so no single address stands for the
        key; leaving it unresolved keeps the rule honest rather than picking
        the IPv4 half of what it matches.
        """
        return networks.get(family, {})

    def _endpoint_value(self, value: str | None, networks: dict[str, str]) -> str:
        text = (value or "").strip()
        if text.lower() in _ANY:
            return "any"
        return networks.get(text.lower(), text)

    def _interface_list(self, element: ET.Element) -> list[str]:
        raw = self._text(element, "./interface") or ""
        return [part.strip() for part in raw.split(",") if part.strip()]

    def _service(self, protocol: str, port: str | None) -> str:
        """Render the service the way the service checks match on.

        A pf rule states protocol and port separately and may state neither,
        which is the unrestricted case.
        """
        protocol = protocol.strip().lower()
        port = (port or "").strip()
        if protocol in {"", "any", "ip"}:
            return f"any/{port}" if port else "any"
        return f"{protocol}/{port}" if port else protocol

    def _pf_summary(
        self,
        *,
        action: str,
        direction: str,
        quick: bool,
        interfaces: list[str],
        ip_protocol: str,
        protocol: str,
        source: str,
        source_port: str | None,
        destination: str,
        destination_port: str | None,
        logging: bool,
        name: str,
    ) -> str:
        """Render the rule as the pf line it becomes.

        ``_pf_bindings`` in segment enrichment recovers the interface and
        direction from this text for a ``pf.conf`` capture; writing the XML
        rule in the same syntax means one binding pass serves both inputs.
        """
        parts = [action, direction]
        if quick:
            parts.append("quick")
        if interfaces:
            parts.append(f"on {interfaces[0]}" if len(interfaces) == 1 else f"on {{{','.join(interfaces)}}}")
        parts.append(ip_protocol)
        if protocol:
            parts.append(f"proto {protocol}")
        parts.append(f"from {source}")
        if source_port:
            parts.append(f"port {source_port}")
        parts.append(f"to {destination}")
        if destination_port:
            parts.append(f"port {destination_port}")
        if logging:
            parts.append("log")
        return f"{' '.join(parts)}  # {name}"

    # ------------------------------------------------------------------ nat

    def _nat_policies(
        self, root: ET.Element, networks: dict[str, dict[str, str]]
    ) -> list[NatPolicy]:
        policies: list[NatPolicy] = []
        for path in _NAT_PATHS:
            for element in root.findall(path):
                scope = self._family_networks(
                    networks, (self._text(element, "./ipprotocol") or "inet").lower()
                )
                source, source_port = self._legacy_endpoint(element, "source", scope)
                destination, destination_port = self._legacy_endpoint(
                    element, "destination", scope
                )
                target = self._text(element, "./target") or self._text(element, "./targetip")
                local_port = self._text(element, "./local-port")
                index = len(policies) + 1
                policies.append(
                    NatPolicy(
                        id=f"pf-nat-{element.get('uuid') or index}",
                        name=self._text(element, "./descr") or f"NAT rule {index}",
                        source=self._with_port(source, source_port),
                        destination=self._with_port(destination, destination_port),
                        translated_source=target if path.endswith("outbound/rule") else None,
                        translated_destination=(
                            None if path.endswith("outbound/rule") else self._with_port(target, local_port)
                        ),
                        linked_policy_name=self._text(element, "./associated-rule-id"),
                    )
                )
        return policies

    def _with_port(self, address: str | None, port: str | None) -> str | None:
        if not address:
            return None
        return f"{address}:{port}" if port else address

    # -------------------------------------------------------------- objects

    def _aliases(self, root: ET.Element) -> tuple[list[AddressObject], list[ServiceObject]]:
        """Read aliases from both the legacy and the plugin location.

        A port alias is a service object, not an address object; filing it as
        an address makes a rule that names it look unrestricted on address and
        leaves the service checks with nothing to resolve.
        """
        addresses: list[AddressObject] = []
        services: list[ServiceObject] = []
        elements = [
            *root.findall("./aliases/alias"),
            *root.findall("./OPNsense/Firewall/Alias/aliases/alias"),
        ]
        for element in elements:
            name = self._text(element, "./name")
            if not name:
                continue
            kind = (self._text(element, "./type") or "").lower()
            value = self._text(element, "./address") or self._text(element, "./content") or ""
            value = " ".join(value.split())
            if kind == "port":
                services.append(ServiceObject(name=name, protocol="any", port=value or None))
            else:
                addresses.append(AddressObject(name=name, value=value))
        return addresses, services

    def _routes(self, root: ET.Element) -> list[Route]:
        """Read static routes, resolving the gateway name to its address."""
        gateways = {
            self._text(item, "./name"): (
                self._text(item, "./gateway"),
                self._text(item, "./interface"),
            )
            for item in root.findall("./gateways/gateway_item")
            if self._text(item, "./name")
        }
        routes: list[Route] = []
        for element in root.findall("./staticroutes/route"):
            destination = self._text(element, "./network")
            gateway_name = self._text(element, "./gateway")
            if not destination or not gateway_name:
                continue
            address, interface = gateways.get(gateway_name, (None, None))
            routes.append(
                Route(
                    destination=destination,
                    # A dynamic gateway has no address in the export; naming it
                    # is more useful than dropping the route.
                    gateway=address if address and address != "dynamic" else gateway_name,
                    interface=interface,
                )
            )
        return routes

    # ------------------------------------------------------------- services

    def _management_services(self, root: ET.Element) -> list[str]:
        services: list[str] = []
        protocol = (self._text(root, "./system/webgui/protocol") or "https").lower()
        services.append("http" if protocol == "http" else "https")
        # pfSense enables the SSH daemon with ``<enablesshd>``; OPNsense keeps
        # an ``<ssh>`` block that exists whether or not the daemon is on and
        # marks the daemon itself with ``<enabled>``.
        ssh = root.find("./system/ssh")
        if root.find("./system/enablesshd") is not None or (
            ssh is not None and self._flag(ssh, "enabled")
        ):
            services.append("ssh")
        if self._snmp(root).enabled:
            services.append("snmp")
        return services

    def _snmp(self, root: ET.Element) -> SnmpSettings:
        """Read the SNMP daemon, honouring its enable flag.

        A pfSense export keeps ``<snmpd>`` with its community string after the
        daemon is switched off, so treating the section's presence as "SNMP is
        running" reports a public-community finding on an appliance that
        answers no SNMP request at all.
        """
        node = root.find("./snmpd")
        if node is None:
            return SnmpSettings()
        communities = [
            value
            for value in (self._text(node, "./rocommunity"), self._text(node, "./rwcommunity"))
            if value
        ]
        enabled = self._flag(node, "enable")
        return SnmpSettings(
            enabled=enabled,
            versions=["v1", "v2c"] if enabled else [],
            communities=communities,
        )

    def _ntp(self, root: ET.Element) -> NtpSettings:
        servers = (self._text(root, "./system/timeservers") or "").split()
        return NtpSettings(enabled=bool(servers), servers=servers, authentication_enabled=False)

    def _system_settings(self, root: ET.Element) -> SystemSettings:
        timeout = self._text(root, "./system/webgui/session_timeout")
        return SystemSettings(
            hostname=self._text(root, "./system/hostname"),
            admin_timeout_minutes=int(timeout) if (timeout or "").isdigit() else None,
            password_policy_settings=self._password_policy(root),
        )

    def _password_policy(self, root: ET.Element) -> PasswordPolicy:
        """OPNsense's local-database password constraints, where switched on.

        OPNsense keeps them beside the GUI settings:
        ``enable_password_policy_constraints`` turns them on, with
        ``password_policy_length`` (minimum length) and
        ``password_policy_duration`` (days before a change is forced).
        ``password_policy_complexity`` requires characters from three of four
        classes, which leaves the user to choose which, so no single class is
        claimed.  pfSense has no administrator password policy at all, so its
        export states none and FRR-AUTH-001 is the accurate reading there.
        """
        webgui = root.find("./system/webgui")
        if webgui is None or not self._flag(webgui, "enable_password_policy_constraints"):
            return PasswordPolicy()
        length = self._text(webgui, "./password_policy_length")
        duration = self._text(webgui, "./password_policy_duration")
        return PasswordPolicy(
            exported=True,
            enabled=True,
            minimum_length=int(length) if (length or "").isdigit() else None,
            expiry_days=int(duration) if (duration or "").isdigit() and int(duration) > 0 else None,
        )

    def _aaa(self, root: ET.Element) -> AaaSettings:
        """Directory and RADIUS servers from ``<system><authserver>``.

        Both platforms keep each external authentication server as an
        ``<authserver>`` with a ``<type>`` (``ldap``, ``radius``) and a
        ``<host>``; nothing read them, so FRR-AAA-001 ("no central
        authentication") fired on every pfSense and OPNsense export.  The GUI
        login backend is ``<webgui><authmode>``; it is kept as the method.
        """
        radius: list[str] = []
        ldap: list[str] = []
        for element in root.findall("./system/authserver"):
            kind = (self._text(element, "./type") or "").lower()
            host = self._text(element, "./host")
            if not host:
                continue
            if kind == "radius":
                radius.append(host)
            elif kind in {"ldap", "ldap-totp"}:
                ldap.append(host)
        methods = [self._text(root, "./system/webgui/authmode") or ""]
        return AaaSettings(
            radius_servers=sorted(set(radius)),
            ldap_servers=sorted(set(ldap)),
            authentication_methods=[method for method in methods if method],
        )

    #: pfSense ``<position>`` numbers the weekdays from Monday = 1.
    _WEEKDAYS = {"1": "monday", "2": "tuesday", "3": "wednesday", "4": "thursday",
                 "5": "friday", "6": "saturday", "7": "sunday"}

    def _schedules(self, root: ET.Element) -> list[ScheduleObject]:
        """``<schedules><schedule>``, referenced from a rule's ``<sched>``.

        A time range is either weekly (``<position>`` lists weekdays) or a set
        of calendar days (``<month>`` and ``<day>``).  Neither form carries a
        year -- a pfSense schedule repeats -- so none of them ends, and
        FRR-POLICY-024 (rule on an expired schedule) cannot apply here.
        """
        schedules: list[ScheduleObject] = []
        for element in root.findall("./schedules/schedule"):
            name = self._text(element, "./name")
            if not name:
                continue
            days: list[str] = []
            hours: list[str] = []
            for timerange in element.findall("./timerange"):
                position = self._text(timerange, "./position")
                if position:
                    days.extend(self._WEEKDAYS.get(item.strip(), item.strip()) for item in position.split(","))
                else:
                    month, day = self._text(timerange, "./month"), self._text(timerange, "./day")
                    if month and day:
                        days.extend(f"{m}/{d}" for m, d in zip(month.split(","), day.split(","), strict=False))
                if self._text(timerange, "./hour"):
                    hours.append(self._text(timerange, "./hour") or "")
            start, _, end = (hours[0] if hours else "").partition("-")
            schedules.append(
                ScheduleObject(
                    name=name,
                    kind="recurring",
                    days=list(dict.fromkeys(days)),
                    start=start or None,
                    end=end or None,
                )
            )
        return schedules

    def _ipsec(self, root: ET.Element) -> tuple[list[VpnConfiguration], VpnCryptoSettings]:
        """IPsec tunnels from ``<ipsec><phase1>`` and their proposal.

        Each ``<phase1>`` is a tunnel (``<remote-gateway>`` is the peer; a
        mobile-client phase 1 has none and serves remote users).  pfSense 2.4.4
        and later list the proposals under ``<encryption><item>``; older
        exports, and the legacy OPNsense IPsec pages, state one proposal
        directly on the phase 1.  The crypto settings are read from the first
        enabled tunnel, the way the PAN-OS reader takes the first profile.
        """
        tunnels: list[VpnConfiguration] = []
        crypto = VpnCryptoSettings()
        phase1s = root.findall("./ipsec/phase1")
        enabled = [item for item in phase1s if not self._flag(item, "disabled")]
        for element in phase1s:
            name = self._text(element, "./descr") or f"phase1 {self._text(element, './ikeid') or len(tunnels) + 1}"
            peer = self._text(element, "./remote-gateway")
            if not peer and self._flag(element, "mobile"):
                peer = "remote-access"
            tunnels.append(VpnConfiguration(name=name, enabled=not self._flag(element, "disabled"), peer=peer))
        chosen = (enabled or phase1s or [None])[0]
        if chosen is None:
            return tunnels, crypto
        proposal = chosen.find("./encryption/item")
        source = proposal if proposal is not None else chosen
        iketype = (self._text(chosen, "./iketype") or "").lower()
        lifetime = self._text(chosen, "./lifetime")
        crypto.ike_version = iketype or None
        crypto.phase1_encryption = self._cipher(source.find("./encryption-algorithm"))
        crypto.phase1_hash = self._text(source, "./hash-algorithm")
        crypto.phase1_dh_group = self._text(source, "./dhgroup")
        crypto.phase1_lifetime_seconds = int(lifetime) if (lifetime or "").isdigit() else None
        ikeid = self._text(chosen, "./ikeid")
        phase2 = next(
            (item for item in root.findall("./ipsec/phase2")
             if self._text(item, "./ikeid") == ikeid and not self._flag(item, "disabled")),
            None,
        )
        if phase2 is not None:
            crypto.phase2_encryption = self._cipher(phase2.find("./encryption-algorithm-option"))
            crypto.phase2_hash = self._text(phase2, "./hash-algorithm-option")
            group = self._text(phase2, "./pfsgroup")
            if group is not None:
                crypto.pfs_enabled = group != "0"
                crypto.phase2_dh_group = group if group != "0" else None
        return tunnels, crypto

    def _cipher(self, element: ET.Element | None) -> str | None:
        """``<name>aes</name><keylen>256</keylen>`` as ``aes256``.

        The GCM variants are named for their ICV length (``aes128gcm``) and
        state the key size in ``<keylen>`` like CBC does, so the key size is
        what is reported; the baseline judges cipher strength by it.
        """
        if element is None:
            return None
        name = (self._text(element, "./name") or "").lower()
        keylen = self._text(element, "./keylen")
        if name.startswith("aes") and (keylen or "").isdigit():
            return f"aes{keylen}"
        return name or None

    def _local_users(self, root: ET.Element) -> list[LocalUser]:
        """Read local accounts and the privilege each one carries.

        Both platforms export the password hash, so the account list is
        complete enough for the credential checks to speak.
        """
        users: list[LocalUser] = []
        admin_groups = {
            self._text(group, "./name")
            for group in root.findall("./system/group")
            if "page-all" in [item.text for item in group.findall("./priv")]
        }
        for element in root.findall("./system/user"):
            name = self._text(element, "./name")
            if not name:
                continue
            groups = [value for value in (self._text(element, "./groupname"),) if value]
            privileged = self._text(element, "./uid") == "0" or bool(
                admin_groups.intersection(groups)
            )
            users.append(
                LocalUser(
                    name=name,
                    authentication="local",
                    password_set=bool(
                        self._text(element, "./bcrypt-hash") or self._text(element, "./password")
                    ),
                    credentials_exported=True,
                    privilege="admin" if privileged else "user",
                )
            )
        return users

    def _certificates(self, root: ET.Element) -> list[Certificate]:
        certificates: list[Certificate] = []
        for element in root.findall("./cert"):
            name = self._text(element, "./descr") or self._text(element, "./refid")
            if name:
                certificates.append(Certificate(name=name))
        return certificates

    def _high_availability(self, root: ET.Element) -> HighAvailability:
        """Report HA only when a peer is actually configured.

        OPNsense writes an empty ``<hasync>`` block on a standalone appliance,
        so the section's presence says nothing; the peer address does.
        """
        node = root.find("./hasync")
        if node is None:
            return HighAvailability()
        peer = self._text(node, "./pfsyncpeerip") or self._text(node, "./synchronizetoip")
        return HighAvailability(enabled=bool(peer), mode="pfsync" if peer else None)

    # -------------------------------------------------------------- helpers

    def _text(self, element: ET.Element, path: str) -> str | None:
        found = element.find(path)
        if found is None:
            return None
        value = (found.text or "").strip()
        return value or None

    def _flag(self, element: ET.Element, name: str) -> bool:
        """Read a pf front-end boolean.

        pfSense stores ``true`` as an empty element and omits it for ``false``;
        OPNsense stores ``1`` or ``0`` in the same element.  Only an explicit
        false value overrides the presence of the element.
        """
        found = element.find(f"./{name}")
        if found is None:
            return False
        return (found.text or "").strip().lower() not in {"0", "false", "no", "off", "disabled"}

    def _address(self, address: str | None, subnet: str | None) -> str | None:
        if not address or not self._is_ip(address):
            return address or None
        return f"{address}/{subnet}" if (subnet or "").isdigit() else address

    def _prefixes(self, address: str | None, subnet: str | None) -> list[str]:
        if not address or not self._is_ip(address) or not (subnet or "").isdigit():
            return []
        try:
            return [str(ipaddress.ip_network(f"{address}/{subnet}", strict=False))]
        except ValueError:
            return []

    def _is_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        return True


class OpenSourceFirewallParser(PfConfigParser):
    """pfSense/OPNsense, from either a ``config.xml`` or a ``pf.conf`` capture.

    The XML path is the real export.  The line path stays for a ruleset
    captured from ``pfctl -sr``, which states rules as ``pass``/``block``
    lines and carries none of the appliance configuration around them.
    """

    def parse(self, config_text: str) -> CommonFirewallModel:
        if self._root(config_text) is not None:
            return super().parse(config_text)
        model = HeuristicParser.parse(self, config_text)
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        # The generic line reader also matches a ``pass``/``block`` line, so
        # appending the pf rules left every rule in the model twice -- once
        # without its protocol and port, which both doubled the rulebase and
        # reported each rule as a duplicate of itself.  The pf reading of a pf
        # line is the better one, so it replaces rather than joins.
        model.security_policies = [
            *(
                policy
                for policy in model.security_policies
                if not (policy.raw or "").strip().lower().startswith(("pass ", "block "))
            ),
            *self._pf_rules(lines),
        ]
        return model

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        counted = super().count_raw_policy_entries(config_text)
        if counted is not None or config_text.lstrip().startswith("<"):
            return counted
        entries = sum(
            1
            for line in config_text.splitlines()
            if line.strip().lower().startswith(("pass ", "block "))
        )
        return entries or None

    def _pf_rules(self, lines: list[str]) -> list[SecurityPolicy]:
        policies: list[SecurityPolicy] = []
        for index, line in enumerate(lines, start=1):
            lowered = line.lower()
            if not lowered.startswith(("pass ", "block ")):
                continue
            policies.append(
                SecurityPolicy(
                    id=f"pf-rule-{index}",
                    name=f"Rule {index}",
                    sources=[self._value_after(line, "from") or "any"],
                    destinations=[self._value_after(line, "to") or "any"],
                    services=[self._line_service(line)],
                    action="allow" if lowered.startswith("pass ") else "deny",
                    logging_enabled=" log " in f" {lowered} ",
                    disabled=False,
                    raw=line,
                )
            )
        return policies

    def _line_service(self, line: str) -> str:
        protocol = self._value_after(line, "proto") or "ip"
        port = self._value_after(line, "port")
        if protocol == "ip":
            return "any"
        return f"{protocol}/{port}" if port else protocol

    def _value_after(self, line: str, key: str) -> str | None:
        match = re.search(rf"\b{re.escape(key)}\s+(\S+)", line, re.IGNORECASE)
        return match.group(1).strip('"') if match else None


def pfsense_parser() -> OpenSourceFirewallParser:
    return OpenSourceFirewallParser(FirewallVendor.PFSENSE, ("pfsense", "<pfsense>"))


def opnsense_parser() -> OpenSourceFirewallParser:
    return OpenSourceFirewallParser(FirewallVendor.OPNSENSE, ("opnsense", "<opnsense>"))
