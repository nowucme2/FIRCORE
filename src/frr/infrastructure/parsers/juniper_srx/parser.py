import re

from frr.domain.common_model import (
    AaaSettings,
    AddressObject,
    Certificate,
    CommonFirewallModel,
    FirewallVendor,
    Interface,
    LocalUser,
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    Route,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnConfiguration,
    VpnCryptoSettings,
)
from frr.infrastructure.parsers.generic import HeuristicParser


def flatten_junos_braces(config_text: str) -> str:
    """Rewrite a Junos curly-brace configuration as ``set`` statements.

    Junos is exported either as ``set`` commands or as the nested brace form
    ``show configuration`` prints. Only the first was understood.
    """
    statements: list[str] = []
    path: list[str] = []
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("/*"):
            continue
        if line.startswith("inactive:"):
            line = line[len("inactive:") :].strip()
        if line in {"}", "};"}:
            if path:
                path.pop()
            continue
        if line.endswith("{"):
            head = line[:-1].strip()
            if head:
                path.append(head)
            continue
        if line.endswith(";"):
            leaf = line[:-1].strip()
            if leaf:
                statements.append("set " + " ".join([*path, leaf]))
    return "\n".join(statements)


_POLICY_DECLARATION = re.compile(
    r"^set\s+security\s+policies\s+(?:from-zone\s+(\S+)\s+to-zone\s+(\S+)\s+)?"
    r"(?:global\s+)?policy\s+(\S+)",
    re.IGNORECASE,
)


def count_junos_policies(config_text: str, pattern: re.Pattern[str] | None = None) -> int | None:
    """Distinct ``(from-zone, to-zone, policy)`` rules a Junos export declares.

    Used by the rulebase-integrity guard, including when another vendor's
    parser was chosen: four real SRX exports were claimed by the FortiGate
    parser and reviewed as firewalls with no rules at all, and nothing raised
    because no counter understood the brace form.
    """
    pattern = pattern or _POLICY_DECLARATION
    if not re.search(r"^\s*set\s", config_text, re.MULTILINE) and "{" in config_text:
        config_text = flatten_junos_braces(config_text)
    rules = {
        (match.group(1), match.group(2), match.group(3).strip('"'))
        for match in (pattern.match(line.strip()) for line in config_text.splitlines())
        if match
    }
    return len(rules) or None


class JuniperSrxParser(HeuristicParser):
    plugin_name = "juniper_srx"
    capabilities = {"logical_systems": True, "routing_instances": True, "security_policies": True}

    def __init__(self) -> None:
        # A Junos configuration carrying only interfaces or routing matched
        # none of the original three markers, so 277 of 339 reference
        # configurations fell through to the generic parser.
        super().__init__(
            FirewallVendor.JUNIPER_SRX,
            (
                "security policies",
                "junos",
                "set security",
                "set system host-name",
                "set interfaces ",
                "set routing-options",
                "set routing-instances",
                "set protocols bgp",
                "set firewall family",
                "rancid-content-type: juniper",
                # The brace form that ``show configuration`` prints was only
                # recognised through the word "junos", so a captured session
                # could be claimed by another vendor's parser on the strength
                # of one object name.  These appear in no other vendor's file.
                "## last commit:",
                "root-authentication {",
                "## secret-data",
                "routing-options {",
                "security-zone ",
                "from-zone ",
                "apply-groups ",
            ),
        )

    #: ``set security policies from-zone a to-zone b policy NAME match ...``.
    #: Junos writes one statement per attribute, so a single rule spans many
    #: lines.  A rule is identified by its zone pair *and* its name -- the same
    #: name is reused across pairs, and counting names alone reported 38 rules
    #: for a real SRX whose rulebase holds 124 across 29 zone pairs.
    _JUNOS_POLICY = re.compile(
        r"^set\s+security\s+policies\s+(?:from-zone\s+(\S+)\s+to-zone\s+(\S+)\s+)?"
        r"(?:global\s+)?policy\s+(\S+)",
        re.IGNORECASE,
    )

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        return count_junos_policies(config_text, self._JUNOS_POLICY)

    def parse(self, config_text: str) -> CommonFirewallModel:
        if not re.search(r"^\s*set\s", config_text, re.MULTILINE) and "{" in config_text:
            config_text = flatten_junos_braces(config_text)
        model = super().parse(config_text)
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        self._apply_junos_inventory(model, lines)
        model.device_name = self._hostname(config_text) or model.device_name
        model.device_type = "Juniper SRX Firewall"
        model.os_name = "Junos"
        model.os_version = self._version(config_text)
        model.context_name = model.device_name
        model.context_type = "device"
        model.system_settings = self._system_settings(lines, model.system_settings)
        model.management_services = self._management_services(lines)
        model.management_access = self._management_access(lines)
        model.ntp = self._ntp_settings(lines)
        model.snmp = self._snmp_settings(lines)
        model.aaa = self._aaa_settings(lines)
        model.vpn_configuration = self._vpn_configuration(lines)
        model.vpn_crypto = self._vpn_crypto(lines)
        model.certificates = self._certificates(lines)
        model.local_users = self._local_users(lines)
        model.routes = self._routes(lines)
        model.nat_policies = self._nat_policies(lines)
        services, application_sets = self._applications(lines)
        model.service_objects = services
        if application_sets:
            model.object_groups = [*model.object_groups, *application_sets]
        return model

    def _apply_junos_inventory(self, model: CommonFirewallModel, lines: list[str]) -> None:
        """Read the objects a Junos ``set`` configuration defines.

        Interfaces, security zones and the address book were not read at all,
        so a rule naming a zone or an address-book entry had no resolvable
        scope and every interface-based control had nothing to assess.
        """
        interfaces: dict[str, Interface] = {}
        zone_of: dict[str, str] = {}
        zones: dict[str, NetworkZone] = {}
        addresses: dict[str, str] = {}

        for line in lines:
            tokens = line.split()
            if len(tokens) < 3 or tokens[0].lower() != "set":
                continue
            section = tokens[1].lower()

            if section == "interfaces" and len(tokens) >= 3:
                # ``set interfaces ge-0/0/1 unit 10 family inet address 10.0.0.1/24``
                name = tokens[2]
                unit = tokens[4] if len(tokens) > 4 and tokens[3].lower() == "unit" else None
                full = f"{name}.{unit}" if unit else name
                entry = interfaces.setdefault(
                    full,
                    Interface(name=full, parent_interface=name if unit else None),
                )
                lowered = [item.lower() for item in tokens]
                if "address" in lowered:
                    value = tokens[lowered.index("address") + 1] if lowered.index("address") + 1 < len(tokens) else None
                    if value and value not in entry.network_prefixes:
                        entry.network_prefixes.append(value)
                        entry.ip_address = entry.ip_address or value
                if "vlan-id" in lowered:
                    raw = tokens[lowered.index("vlan-id") + 1] if lowered.index("vlan-id") + 1 < len(tokens) else ""
                    if raw.isdigit():
                        entry.vlan_id = int(raw)
                if "disable" in lowered:
                    entry.enabled = False
                continue

            if section == "security" and len(tokens) >= 5 and tokens[2].lower() == "zones":
                # ``set security zones security-zone trust interfaces ge-0/0/0.0``
                if tokens[3].lower() != "security-zone":
                    continue
                zone_name = tokens[4]
                zones.setdefault(zone_name, NetworkZone(name=zone_name, zone_type="security-zone"))
                if len(tokens) >= 7 and tokens[5].lower() == "interfaces":
                    zone_of[tokens[6]] = zone_name
                # A zone may carry its own address book rather than the global
                # one, and only the global form was read, so a policy naming a
                # zone-scoped entry resolved to nothing.
                elif len(tokens) >= 7 and tokens[5].lower() == "address-book":
                    self._read_address_book(tokens[6:], addresses)
                continue

            if section == "security" and len(tokens) >= 7 and tokens[2].lower() == "address-book":
                # ``set security address-book global address ADDR1 2.2.2.2/32``
                self._read_address_book(tokens[3:], addresses)

        for full, interface in interfaces.items():
            interface.zone = zone_of.get(full)
        if interfaces:
            model.interfaces = list(interfaces.values())
        if zones:
            model.zone_details = list(zones.values())
            model.zones = sorted(zones)
        if addresses:
            model.address_objects = [
                AddressObject(name=name, value=value or name) for name, value in sorted(addresses.items())
            ]

    @staticmethod
    def _read_address_book(tokens: list[str], addresses: dict[str, str]) -> None:
        """Record an ``address`` entry, ignoring ``address-set`` membership.

        ``address-set NAME address MEMBER`` names a group and a member it
        already defines elsewhere; treating its member as a definition
        invented an address object with no value.
        """
        lowered = [item.lower() for item in tokens]
        if "address-set" in lowered:
            return
        if "address" not in lowered:
            return
        index = lowered.index("address")
        if index + 2 < len(tokens):
            addresses[tokens[index + 1].strip('"')] = tokens[index + 2].strip('"')
        elif index + 1 < len(tokens):
            addresses.setdefault(tokens[index + 1].strip('"'), "")

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"^set\s+system\s+host-name\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip('"') if match else None

    def _version(self, config_text: str) -> str | None:
        # A real export states the release as ``set version 21.4R3-S4.9``; only
        # the literal word "junos" was recognised, so the version was unknown
        # on every device that writes the standard statement and the
        # version-based checks had nothing to assess.
        match = re.search(r"^set\s+version\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        if match:
            return match.group(1).rstrip(";").strip('"')
        match = re.search(r"\bjunos\s+([\w.-]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None

    #: ``set routing-options static route 10.0.0.0/8 next-hop 10.1.1.1``, and
    #: the same statement under ``routing-instances <name>``.
    _STATIC_ROUTE = re.compile(
        r"^set\s+(?:routing-instances\s+\S+\s+)?routing-options\s+(?:rib\s+\S+\s+)?"
        r"static\s+route\s+(\S+)\s+(.*)$",
        re.IGNORECASE,
    )

    def _local_users(self, lines: list[str]) -> list[LocalUser]:
        """``set system login user NAME class|authentication|uid``.

        Local accounts were not read at all, so the four real SRX exports here
        -- nine accounts on two of them, seven on the other two -- published no
        account inventory and every account-based control had nothing to assess.
        """
        users: dict[str, LocalUser] = {}
        for line in lines:
            match = re.match(r"^set\s+system\s+login\s+user\s+(\S+)\s+(\S+)(?:\s+(.*))?$", line, re.IGNORECASE)
            if not match:
                continue
            name = match.group(1).strip('"')
            attribute = match.group(2).lower()
            value = (match.group(3) or "").strip()
            user = users.setdefault(name, LocalUser(name=name))
            if attribute == "class":
                user.privilege = value.strip('"') or None
            elif attribute == "authentication":
                user.password_set = True
                # Junos writes the hash inline and marks it ## SECRET-DATA;
                # an export that carries it is an exported credential.
                user.credentials_exported = "$" in value
                user.password_hash_type = value.split("$")[1] if value.count("$") > 1 else None
                user.authentication = "local"
        for line in lines:
            match = re.match(r"^set\s+system\s+authentication-order\s+(\S+)", line, re.IGNORECASE)
            if match:
                for user in users.values():
                    user.authentication = user.authentication or match.group(1).lower()
        return list(users.values())

    def _routes(self, lines: list[str]) -> list[Route]:
        """Read the static routing table.

        Junos routing was not read at all, so two real SRX firewalls carrying
        183 and 264 static routes each published an empty route table and every
        route-based check had nothing to assess.  One destination spans several
        statements (next-hop, preference, qualified-next-hop), so they merge by
        destination the way the policies do.
        """
        routes: dict[str, Route] = {}
        for line in lines:
            match = self._STATIC_ROUTE.match(line)
            if not match:
                continue
            destination = match.group(1).strip('"')
            tokens = match.group(2).split()
            lowered = [token.lower() for token in tokens]
            gateway = None
            for keyword in ("next-hop", "qualified-next-hop", "next-table"):
                if keyword in lowered:
                    index = lowered.index(keyword) + 1
                    if index < len(tokens):
                        gateway = tokens[index].strip('"')
                        break
            if gateway is None and {"discard", "reject"} & set(lowered):
                gateway = "discard" if "discard" in lowered else "reject"
            entry = routes.get(destination)
            if entry is None:
                routes[destination] = Route(destination=destination, gateway=gateway)
            elif entry.gateway is None:
                entry.gateway = gateway
        return list(routes.values())

    def _nat_policies(self, lines: list[str]) -> list[NatPolicy]:
        """Read source, destination and static NAT rules.

        Translation was invisible: a real SRX pair carries 2 and 32 NAT rules
        and the model held none, so nothing could report what the device
        translates or reconcile a rule against the address it presents.
        """
        rules: dict[str, NatPolicy] = {}
        pattern = re.compile(
            r"^set\s+security\s+nat\s+(source|destination|static)\s+rule-set\s+(\S+)\s+rule\s+(\S+)\s+(.*)$",
            re.IGNORECASE,
        )
        for line in lines:
            match = pattern.match(line)
            if not match:
                continue
            kind, rule_set, name = (value.strip('"') for value in match.group(1, 2, 3))
            tokens = match.group(4).split()
            lowered = [token.lower() for token in tokens]
            key = f"{kind}:{rule_set}:{name}"
            entry = rules.setdefault(
                key, NatPolicy(id=key, name=name, linked_policy_name=rule_set)
            )
            value = self._token_after(tokens, lowered, "source-address")
            if value:
                entry.source = value
            value = self._token_after(tokens, lowered, "destination-address")
            if value:
                entry.destination = value
            if "then" in lowered:
                translated = (
                    self._token_after(tokens, lowered, "pool")
                    or self._token_after(tokens, lowered, "prefix")
                    or ("interface" if "interface" in lowered else None)
                    or ("off" if "off" in lowered else None)
                )
                if translated and kind == "destination":
                    entry.translated_destination = translated
                elif translated:
                    entry.translated_source = translated
        return list(rules.values())

    def _applications(self, lines: list[str]) -> tuple[list[ServiceObject], list[ObjectGroup]]:
        """Read custom applications and application sets.

        A policy naming ``TCP_8443`` or an application set resolved to nothing,
        so no check could tell what ports a rule actually opens.  Two real SRX
        firewalls define 249 and 550 of these.
        """
        services: dict[str, ServiceObject] = {}
        sets: dict[str, ObjectGroup] = {}
        application = re.compile(r"^set\s+applications\s+application\s+(\S+)\s+(.*)$", re.IGNORECASE)
        application_set = re.compile(
            r"^set\s+applications\s+application-set\s+(\S+)\s+(?:application|application-set)\s+(\S+)",
            re.IGNORECASE,
        )
        for line in lines:
            member = application_set.match(line)
            if member:
                group = sets.setdefault(member.group(1).strip('"'), ObjectGroup(name=member.group(1).strip('"')))
                value = member.group(2).strip('"')
                if value not in group.members:
                    group.members.append(value)
                continue
            match = application.match(line)
            if not match:
                continue
            name = match.group(1).strip('"')
            tokens = match.group(2).split()
            lowered = [token.lower() for token in tokens]
            entry = services.setdefault(name, ServiceObject(name=name, protocol="unknown"))
            protocol = self._token_after(tokens, lowered, "protocol")
            if protocol:
                entry.protocol = protocol.lower()
            port = self._token_after(tokens, lowered, "destination-port")
            if port:
                entry.port = port
        return list(services.values()), list(sets.values())

    @staticmethod
    def _token_after(tokens: list[str], lowered: list[str], key: str) -> str | None:
        if key not in lowered:
            return None
        index = lowered.index(key) + 1
        return tokens[index].strip('"') if index < len(tokens) else None

    def _system_settings(self, lines: list[str], existing: SystemSettings) -> SystemSettings:
        settings = existing
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set system host-name "):
                settings.hostname = line.split()[-1].strip('"')
            if "login message" in lowered or "login announcement" in lowered:
                settings.pre_login_banner = line
            if "idle-timeout" in lowered:
                numbers = re.findall(r"\d+", line)
                if numbers:
                    settings.admin_timeout_minutes = int(numbers[-1])
            if "password" in lowered and any(token in lowered for token in ("minimum-length", "change-type", "format")):
                settings.password_policy = line
        return settings

    #: ``set system services <name>`` -> the service name the checks use.
    #: Junos enables a service by declaring it, so the statement's presence is
    #: the setting.  Only ssh/http/https/telnet were recognised, so FTP --
    #: enabled on both real SRX firewalls in the supplied audit -- along with
    #: finger, the BSD r-services and the cleartext XML API went unreported.
    _JUNOS_SERVICES = {
        "ssh": "ssh",
        "telnet": "telnet",
        "ftp": "ftp",
        "finger": "finger",
        "rlogin": "rlogin",
        "rsh": "rsh",
        "tftp-server": "tftp",
        "xnm-clear-text": "xnm-clear-text",
        "netconf": "netconf",
        "dhcp": "dhcp",
    }

    def _management_services(self, lines: list[str]) -> list[str]:
        services: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set system services web-management https"):
                services.add("https")
                continue
            if lowered.startswith("set system services web-management http"):
                services.add("http")
                continue
            if lowered.startswith("set system services "):
                keyword = lowered.split()[3] if len(lowered.split()) > 3 else ""
                name = self._JUNOS_SERVICES.get(keyword)
                if name:
                    services.add(name)
                continue
            if lowered.startswith("set snmp "):
                services.add("snmp")
        return sorted(services)

    def _management_access(self, lines: list[str]) -> ManagementAccess:
        sources: set[str] = set()
        for line in lines:
            match = re.search(r"\ballowed-address\s+(\S+)", line, re.IGNORECASE)
            if match:
                sources.add(match.group(1).strip('"'))
        return ManagementAccess(allowed_sources=sorted(sources))

    def _ntp_settings(self, lines: list[str]) -> NtpSettings:
        servers: set[str] = set()
        auth_enabled = False
        for line in lines:
            lowered = line.lower()
            match = re.search(r"set\s+system\s+ntp\s+server\s+(\S+)", line, re.IGNORECASE)
            if match:
                servers.add(match.group(1).strip('"'))
            if "set system ntp" in lowered and any(token in lowered for token in ("key", "trusted-key", "authentication")):
                auth_enabled = True
        return NtpSettings(enabled=bool(servers), servers=sorted(servers), authentication_enabled=auth_enabled)

    def _snmp_settings(self, lines: list[str]) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        access_lists: set[str] = set()
        enabled = False
        for line in lines:
            lowered = line.lower()
            if not lowered.startswith("set snmp "):
                continue
            enabled = True
            if " v3 " in f" {lowered} " or "usm" in lowered:
                versions.add("v3")
            if " community " in lowered:
                versions.add("v2c")
                match = re.search(r"\bcommunity\s+(\S+)", line, re.IGNORECASE)
                if match:
                    communities.add(match.group(1).strip('"'))
            view_match = re.search(r"\bview\s+(\S+)", line, re.IGNORECASE)
            if view_match:
                views.add(view_match.group(1).strip('"'))
            if "clients" in lowered or "routing-instance-access" in lowered:
                access_lists.add(line)
        return SnmpSettings(
            enabled=enabled,
            versions=sorted(versions),
            communities=sorted(communities),
            views=sorted(views),
            access_lists=sorted(access_lists),
        )

    def _aaa_settings(self, lines: list[str]) -> AaaSettings:
        radius: set[str] = set()
        tacacs: set[str] = set()
        methods: set[str] = set()
        for line in lines:
            lowered = line.lower()
            radius_match = re.search(r"set\s+system\s+radius-server\s+(\S+)", line, re.IGNORECASE)
            tacacs_match = re.search(r"set\s+system\s+tacplus-server\s+(\S+)", line, re.IGNORECASE)
            if radius_match:
                radius.add(radius_match.group(1).strip('"'))
            if tacacs_match:
                tacacs.add(tacacs_match.group(1).strip('"'))
            if "set system authentication-order" in lowered:
                methods.add(line)
        return AaaSettings(
            radius_servers=sorted(radius),
            tacacs_servers=sorted(tacacs),
            authentication_methods=sorted(methods),
        )

    def _vpn_configuration(self, lines: list[str]) -> list[VpnConfiguration]:
        names: set[str] = set()
        peers: set[str] = set()
        for line in lines:
            vpn_match = re.search(r"set\s+security\s+ipsec\s+vpn\s+(\S+)", line, re.IGNORECASE)
            if vpn_match:
                names.add(vpn_match.group(1).strip('"'))
            peer_match = re.search(r"set\s+security\s+ike\s+gateway\s+\S+\s+address\s+(\S+)", line, re.IGNORECASE)
            if peer_match:
                peers.add(peer_match.group(1).strip('"'))
        peer = sorted(peers)[0] if peers else None
        return [VpnConfiguration(name=name, enabled=True, peer=peer) for name in sorted(names)]

    def _vpn_crypto(self, lines: list[str]) -> VpnCryptoSettings:
        joined = "\n".join(lines).lower()
        return VpnCryptoSettings(
            ike_version="ikev2" if "version v2-only" in joined or " ikev2" in joined else ("ikev1" if "version v1-only" in joined else None),
            phase1_encryption=self._first_crypto(joined, ("aes-256", "aes-192", "aes-128", "3des")),
            phase1_hash=self._first_crypto(joined, ("sha-512", "sha-384", "sha-256", "sha1", "md5")),
            phase1_dh_group=self._first_match(joined, r"\bdh-group\s+group(\d+)"),
            phase1_lifetime_seconds=self._first_int(joined, r"\blifetime-seconds\s+(\d+)"),
            phase2_encryption=self._first_crypto(joined, ("aes-256", "aes-192", "aes-128", "3des")),
            phase2_hash=self._first_crypto(joined, ("sha-512", "sha-384", "sha-256", "sha1", "md5")),
            phase2_dh_group=self._first_match(joined, r"\bpfs\s+keys\s+group(\d+)"),
            pfs_enabled=True if " pfs keys " in joined else (False if " no-pfs " in joined else None),
        )

    def _certificates(self, lines: list[str]) -> list[Certificate]:
        certificates: list[Certificate] = []
        for line in lines:
            local_match = re.search(r"set\s+security\s+certificates\s+local\s+(\S+)", line, re.IGNORECASE)
            if local_match:
                certificates.append(Certificate(name=local_match.group(1).strip('"')))
                continue
            match = re.search(r"\b(local-certificate|certificate)\s+(\S+)", line, re.IGNORECASE)
            if match:
                certificates.append(Certificate(name=match.group(2).strip('"')))
        return certificates[:50]

    def _first_crypto(self, text: str, candidates: tuple[str, ...]) -> str | None:
        for candidate in candidates:
            if candidate in text:
                return candidate.upper()
        return None

    def _first_match(self, text: str, pattern: str) -> str | None:
        match = re.search(pattern, text)
        return match.group(1) if match else None

    def _first_int(self, text: str, pattern: str) -> int | None:
        value = self._first_match(text, pattern)
        return int(value) if value else None
