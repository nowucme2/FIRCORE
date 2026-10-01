import ipaddress
import re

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
    NtpSettings,
    Route,
    SecurityPolicy,
    SnmpSettings,
    SystemSettings,
)
from frr.infrastructure.parsers.generic import HeuristicParser


class CheckPointParser(HeuristicParser):
    plugin_name = "checkpoint"
    capabilities = {"policy_packages": True, "gateways": True}

    def __init__(self) -> None:
        super().__init__(
            FirewallVendor.CHECK_POINT,
            # "set hostname" is not Check Point-specific: FortiOS writes it
            # inside ``config system global``, so every FortiGate export whose
            # own markers were missed was claimed here and parsed as Gaia.
            (
                "checkpoint",
                "check point",
                "smartcenter",
                "fw ctl",
                "add access-rule",
                "set access-rule",
                "add host name",
                "gaia",
                # The management API's command-line client; an export written
                # as a script of its calls names it on every line.
                "mgmt_cli ",
            ),
        )

    def parse(self, config_text: str) -> CommonFirewallModel:
        model = super().parse(config_text)
        lines = [line.strip() for line in config_text.splitlines() if line.strip()]
        model.device_name = self._hostname(config_text) or model.device_name
        model.device_type = "Check Point Security Gateway"
        model.os_name = "Gaia"
        model.os_version = self._version(config_text)
        model.context_name = model.device_name
        model.context_type = "gateway"
        model.security_policies = [*model.security_policies, *self._access_rules(lines)]
        model.nat_policies = [*model.nat_policies, *self._nat_rules(lines)]
        model.local_users = self._local_users(lines)
        model.system_settings = self._system_settings(lines, model.system_settings)
        model.management_services = self._management_services(lines)
        model.management_access = self._management_access(lines)
        model.ntp = self._ntp_settings(lines)
        model.snmp = self._snmp_settings(lines)
        model.aaa = self._aaa_settings(lines)
        return model

    def _hostname(self, config_text: str) -> str | None:
        match = re.search(r"^set\s+hostname\s+(\S+)", config_text, re.IGNORECASE | re.MULTILINE)
        return match.group(1).strip('"') if match else None

    def _version(self, config_text: str) -> str | None:
        match = re.search(r"\b(?:gaia|r8\d(?:\.\d+)?)\s+([\w.-]+)", config_text, re.IGNORECASE)
        return match.group(1) if match else None

    def count_raw_policy_entries(self, config_text: str) -> int | None:
        entries = sum(
            1
            for line in config_text.splitlines()
            if line.strip().lower().startswith(("add access-rule ", "set access-rule "))
        )
        return entries or None

    def _access_rules(self, lines: list[str]) -> list[SecurityPolicy]:
        rules: list[SecurityPolicy] = []
        for index, line in enumerate(lines, start=1):
            lowered = line.lower()
            if not lowered.startswith(("add access-rule ", "set access-rule ")):
                continue
            name = self._value_after(line, "name") or self._value_after(line, "rule-name") or f"Rule {index}"
            action = self._value_after(line, "action") or "drop"
            source = self._values_after(line, "source")
            destination = self._values_after(line, "destination")
            service = self._values_after(line, "service")
            rules.append(
                SecurityPolicy(
                    id=f"checkpoint-rule-{index}",
                    name=name,
                    sources=source,
                    destinations=destination,
                    services=[self._normalize_service(value) for value in service],
                    action="allow" if action.lower() in {"accept", "allow", "permit"} else "deny",
                    logging_enabled=any(token in lowered for token in (" track log", " track alert", " log true")),
                    disabled="enabled false" in lowered or "disabled true" in lowered,
                    raw=line,
                )
            )
        return rules

    def _system_settings(self, lines: list[str], existing: SystemSettings) -> SystemSettings:
        settings = existing
        for line in lines:
            lowered = line.lower()
            if lowered.startswith("set hostname "):
                settings.hostname = line.split()[-1].strip('"')
            if "banner" in lowered or "message" in lowered:
                settings.pre_login_banner = line
            if any(token in lowered for token in ("idle-timeout", "session-timeout", "inactivity-timeout")):
                numbers = re.findall(r"\d+", line)
                if numbers:
                    settings.admin_timeout_minutes = int(numbers[-1])
            if "password" in lowered and any(token in lowered for token in ("complexity", "minimum", "min")):
                settings.password_policy = line
        return settings

    def _management_services(self, lines: list[str]) -> list[str]:
        services: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if "ssh" in lowered and any(token in lowered for token in ("set ssh", "ssh server", "allowed-client")):
                services.add("ssh")
            if "web" in lowered or "https" in lowered:
                services.add("https")
            if "http" in lowered and "https" not in lowered:
                services.add("http")
            if "telnet" in lowered:
                services.add("telnet")
            if "snmp" in lowered:
                services.add("snmp")
        return sorted(services)

    def _management_access(self, lines: list[str]) -> ManagementAccess:
        """The hosts Gaia accepts administrative connections from.

        Gaia writes them as ``add allowed-client host ipv4-address 192.0.2.10``,
        ``add allowed-client network ipv4-address 192.0.2.0 mask-length 24`` or
        ``add allowed-client host any-host``.  Taking the token after the
        keyword recorded the word ``host`` or ``network`` as the source, so the
        restriction looked present on a gateway that allows any host.
        """
        sources: set[str] = set()
        for line in lines:
            gaia = re.match(
                r"add\s+allowed-client\s+(host|network)\s+(?:any-host|ipv4-address\s+(\S+)(?:\s+mask-length\s+(\d+))?)",
                line,
                re.IGNORECASE,
            )
            if gaia:
                address, length = gaia.group(2), gaia.group(3)
                if not address:
                    sources.add("any")
                else:
                    sources.add(f"{address}/{length}" if length else address)
                continue
            match = re.search(r"\b(?:allowed-client|allowed-clients|trusted-client)\s+(\S+)", line, re.IGNORECASE)
            if match and match.group(1).lower() not in {"host", "network", "range"}:
                sources.add(match.group(1).strip('"'))
        return ManagementAccess(allowed_sources=sorted(sources))

    # -- Gaia clish ``show configuration`` -------------------------------- #

    _GAIA_INTERFACE = re.compile(r"^set\s+interface\s+(\S+)\s+(\S+)(?:\s+(.*))?$", re.IGNORECASE)
    _GAIA_VLAN = re.compile(r"^add\s+interface\s+(\S+)\s+vlan\s+(\d+)\b", re.IGNORECASE)

    def _parse_interfaces(self, lines: list[str]) -> list[Interface]:
        """One interface per name, with every ``set interface`` attribute merged.

        Gaia states an interface as a run of lines, one attribute each
        (``state``, ``ipv4-address ... mask-length``, ``comments``, ``mtu``).
        The shared reader opened a new interface on every ``set interface``
        line and named it after the line's last token, so one port became
        five interfaces called ``on``, ``1500`` and ``24``.  Lines that are not
        Gaia's are left to the shared reader.
        """
        interfaces: dict[str, Interface] = {}

        def get(name: str) -> Interface:
            if name not in interfaces:
                interfaces[name] = Interface(name=name)
            return interfaces[name]

        other: list[str] = []
        for line in lines:
            vlan = self._GAIA_VLAN.match(line)
            if vlan:
                parent, tag = vlan.group(1), int(vlan.group(2))
                item = get(f"{parent}.{tag}")
                item.parent_interface, item.vlan_id, item.interface_type = parent, tag, "vlan"
                continue
            if re.match(r"^add\s+interface\s+", line, re.IGNORECASE):
                continue  # aliases and the like: not an interface of their own
            match = self._GAIA_INTERFACE.match(line)
            if not match:
                other.append(line)
                continue
            name, attribute, rest = match.group(1), match.group(2).lower(), (match.group(3) or "").strip()
            item = get(name)
            if attribute == "state":
                item.enabled = rest.lower() == "on"
            elif attribute == "ipv4-address":
                address = re.match(r"(\S+)\s+mask-length\s+(\d+)", rest)
                if address:
                    item.ip_address = f"{address.group(1)}/{address.group(2)}"
                    try:
                        prefix = str(ipaddress.ip_network(item.ip_address, strict=False))
                    except ValueError:
                        prefix = None
                    if prefix and prefix not in item.network_prefixes:
                        item.network_prefixes.append(prefix)
            if name.lower().startswith("lo"):
                item.interface_type = item.interface_type or "loopback"
            elif "." in name and name.rsplit(".", 1)[1].isdigit() and item.vlan_id is None:
                item.parent_interface, item.vlan_id = name.rsplit(".", 1)[0], int(name.rsplit(".", 1)[1])
                item.interface_type = "vlan"
        return [*interfaces.values(), *super()._parse_interfaces(other)]

    _GAIA_ROUTE = re.compile(r"^set\s+static-route\s+(\S+)\s+nexthop\s+(.*)$", re.IGNORECASE)

    def _parse_routes(self, lines: list[str]) -> list[Route]:
        """Gaia static routes, one per next hop.

        ``set static-route 10.20.0.0/16 nexthop gateway address 10.1.1.254 on``
        states the destination first and the gateway after ``address``; the
        trailing ``on`` switches that next hop on.  The shared reader took the
        last two tokens, so the gateway became ``on`` and the destination the
        gateway address.  A route whose next hop is switched ``off`` is not in
        the table and is left out.
        """
        routes: list[Route] = []
        seen: set[tuple] = set()
        for line in lines:
            match = self._GAIA_ROUTE.match(line)
            if not match:
                continue
            destination = "0.0.0.0/0" if match.group(1).lower() == "default" else match.group(1)
            hop = match.group(2).split()
            lowered = [token.lower() for token in hop]
            if lowered and lowered[-1] == "off":
                continue
            gateway = interface = None
            if lowered[:2] == ["gateway", "address"] and len(hop) > 2:
                gateway = hop[2]
            elif lowered[:2] == ["gateway", "logical"] and len(hop) > 2:
                interface = hop[2]
            elif lowered and lowered[0] in {"blackhole", "reject"}:
                gateway = lowered[0]
            else:
                continue
            key = (destination, gateway, interface)
            if key not in seen:
                seen.add(key)
                routes.append(Route(destination=destination, gateway=gateway, interface=interface))
        other = [line for line in lines if not line.lower().startswith("set static-route")]
        return [*routes, *super()._parse_routes(other)]

    def _parse_address_objects(self, lines: list[str]) -> list[AddressObject]:
        """Hosts and networks: Gaia ``add host name`` and mgmt_cli objects.

        Gaia's ``add host name db1 ipv4-address 10.0.0.5`` and the management
        API's ``add host name "db1" ip-address "10.0.0.5"`` both define a name
        a rule can use; ``add network`` states a subnet with ``subnet`` and
        ``mask-length`` (or ``subnet-mask``).
        """
        objects = super()._parse_address_objects(lines)
        for line in lines:
            text = re.sub(r"^mgmt_cli\s+", "", line, flags=re.IGNORECASE)
            lowered = text.lower()
            if lowered.startswith("add host "):
                name = self._value_after(text, "name")
                address = self._value_after(text, "ipv4-address") or self._value_after(text, "ip-address")
                if name and address:
                    objects.append(AddressObject(name=name, value=address))
            elif lowered.startswith("add network "):
                name = self._value_after(text, "name")
                subnet = self._value_after(text, "subnet") or self._value_after(text, "subnet4")
                length = self._value_after(text, "mask-length") or self._value_after(text, "mask-length4")
                mask = self._value_after(text, "subnet-mask")
                if name and subnet and (length or mask):
                    try:
                        value = str(ipaddress.ip_network(f"{subnet}/{length or mask}", strict=False))
                    except ValueError:
                        value = f"{subnet}/{length or mask}"
                    objects.append(AddressObject(name=name, value=value))
        return objects

    def _parse_logging(self, lines: list[str]) -> LoggingSettings:
        """Remote syslog: ``add syslog log-remote-address 192.0.2.50 level info``.

        The shared reader looks for Cisco and FortiOS directives, so a Gaia
        gateway sending its logs to a collector was reported as having no
        logging destination (FRR-LOG-002 on every Check Point export).
        """
        settings = super()._parse_logging(lines)
        remote = [
            line for line in lines if re.match(r"^add\s+syslog\s+log-remote-address\s+\S+", line, re.IGNORECASE)
        ]
        if remote:
            settings.enabled = True
            settings.destinations = [*remote, *(item for item in settings.destinations if item not in remote)][:5]
        return settings

    def _nat_rules(self, lines: list[str]) -> list[NatPolicy]:
        """Management API NAT rules (``add nat-rule ... original-source ...``).

        Gaia clish does not hold the gateway's NAT rulebase -- it lives in the
        management server's policy package -- so these exist only when the
        export is a ``mgmt_cli`` script.
        """
        rules: list[NatPolicy] = []
        for line in lines:
            text = re.sub(r"^mgmt_cli\s+", "", line, flags=re.IGNORECASE)
            if not text.lower().startswith("add nat-rule "):
                continue
            if (self._value_after(text, "enabled") or "true").lower() == "false":
                continue
            index = len(rules) + 1

            def field(key: str, text: str = text) -> str | None:
                value = self._value_after(text, key)
                return None if (value or "").lower() in {"", "original", "any"} and key.startswith("translated") else value

            rules.append(
                NatPolicy(
                    id=f"checkpoint-nat-{index}",
                    name=self._value_after(text, "name") or self._value_after(text, "comments") or f"NAT rule {index}",
                    source=self._value_after(text, "original-source"),
                    destination=self._value_after(text, "original-destination"),
                    translated_source=field("translated-source"),
                    translated_destination=field("translated-destination"),
                )
            )
        return rules

    def _local_users(self, lines: list[str]) -> list[LocalUser]:
        """Gaia accounts: ``add user``, ``set user ... password-hash``, ``add rba user``.

        ``show configuration`` writes every account's password hash, so an
        account without one has no password.  When the export carries no hash
        at all (trimmed by the person collecting it) that cannot be told, and
        the accounts are marked as not exporting credentials.
        """
        users: dict[str, LocalUser] = {}
        hashes_exported = any(
            re.match(r"^set\s+user\s+\S+\s+password-hash\s+\S+", line, re.IGNORECASE) for line in lines
        )
        for line in lines:
            match = re.match(r"^(add|set)\s+(rba\s+)?user\s+(\S+)(?:\s+(\S+)\s*(.*))?$", line, re.IGNORECASE)
            if not match:
                continue
            name = match.group(3)
            user = users.setdefault(name, LocalUser(name=name, credentials_exported=hashes_exported))
            attribute, rest = (match.group(4) or "").lower(), (match.group(5) or "").strip()
            if match.group(2) and attribute == "roles":
                user.privilege = rest.split()[0] if rest else user.privilege
            elif attribute == "password-hash" and rest:
                user.password_set = True
                user.password_hash_type = self._hash_type(rest.split()[0])
            elif attribute == "uid" and rest.split()[:1] == ["0"] and not user.privilege:
                user.privilege = "uid 0"
        return list(users.values())

    @staticmethod
    def _hash_type(value: str) -> str | None:
        value = value.strip('"')
        return {"$1$": "md5", "$5$": "sha256", "$6$": "sha512"}.get(value[:3])

    def _ntp_settings(self, lines: list[str]) -> NtpSettings:
        servers: set[str] = set()
        auth_enabled = False
        for line in lines:
            lowered = line.lower()
            match = re.search(r"\bntp\s+(?:server|servers?)\s+(\S+)", line, re.IGNORECASE)
            if match:
                servers.add(match.group(1).strip('"'))
            if "ntp" in lowered and any(token in lowered for token in ("auth", "key", "trusted")):
                auth_enabled = True
        return NtpSettings(enabled=bool(servers), servers=sorted(servers), authentication_enabled=auth_enabled)

    def _snmp_settings(self, lines: list[str]) -> SnmpSettings:
        versions: set[str] = set()
        communities: set[str] = set()
        views: set[str] = set()
        enabled = False
        for line in lines:
            lowered = line.lower()
            if "snmp" not in lowered:
                continue
            enabled = True
            if "v3" in lowered:
                versions.add("v3")
            if "community" in lowered:
                versions.add("v2c")
                value = self._value_after(line, "community")
                if value:
                    communities.add(value)
            view = self._value_after(line, "view")
            if view:
                views.add(view)
        return SnmpSettings(enabled=enabled, versions=sorted(versions), communities=sorted(communities), views=sorted(views))

    def _aaa_settings(self, lines: list[str]) -> AaaSettings:
        radius: set[str] = set()
        tacacs: set[str] = set()
        methods: set[str] = set()
        for line in lines:
            lowered = line.lower()
            if "radius" in lowered:
                value = self._value_after(line, "server") or self._last_ip(line)
                if value:
                    radius.add(value)
                methods.add(line)
            if "tacacs" in lowered or "tacacs+" in lowered:
                value = self._value_after(line, "server") or self._last_ip(line)
                if value:
                    tacacs.add(value)
                methods.add(line)
        return AaaSettings(radius_servers=sorted(radius), tacacs_servers=sorted(tacacs), authentication_methods=sorted(methods))

    def _value_after(self, line: str, key: str) -> str | None:
        match = re.search(rf"\b{re.escape(key)}\s+\"([^\"]+)\"|\b{re.escape(key)}\s+(\S+)", line, re.IGNORECASE)
        if not match:
            return None
        return (match.group(1) or match.group(2)).strip('"')

    def _values_after(self, line: str, key: str) -> list[str]:
        value = self._value_after(line, key)
        if not value:
            return []
        return [item.strip('"') for item in re.split(r"[,\s]+", value) if item.strip('"')]

    def _normalize_service(self, value: str) -> str:
        aliases = {
            "http": "http",
            "https": "https",
            "ftp": "ftp",
            "telnet": "telnet",
            "tftp": "tftp",
            "rdp": "rdp",
            "ms-rdp": "rdp",
            "mysql": "mysql",
            "mssql": "mssql",
            "ms-sql": "ms-sql",
            "postgresql": "postgresql",
            "oracle": "oracle",
        }
        return aliases.get(value.lower(), value)

    def _last_ip(self, line: str) -> str | None:
        matches = re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", line)
        return matches[-1] if matches else None
