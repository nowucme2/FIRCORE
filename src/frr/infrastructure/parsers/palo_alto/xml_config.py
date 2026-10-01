"""Read a PAN-OS XML backup.

The ``set`` form has always parsed; the XML backup form had no reader at all,
so twelve real exports here -- carrying 265, 784, 467, 464, 424, 81 and 64
security rules among them -- produced nothing.  Detection alone was not enough:
a rulebase that cannot be read is a review that omits the rulebase.

The element tree is stable across 9.x-11.x for everything below, and every
value is read from the element the platform writes rather than inferred:

    config/devices/entry/deviceconfig/system     device, services, NTP, SNMP
    config/devices/entry/network/interface/...   interfaces and their units
    config/devices/entry/network/virtual-router  static routes
    config/devices/entry/vsys/entry              one review context each
        address | address-group | service | service-group | zone
        rulebase/security/rules/entry            the rulebase
        rulebase/nat/rules/entry                 translations
    config/devices/entry/device-group/entry      Panorama: one context each
        pre-rulebase/security/rules/entry        rules pushed ahead of local
        post-rulebase/security/rules/entry       rules pushed after local
    config/shared                                objects every vsys can name

A **Panorama** backup has no vsys at all -- its policy lives in device-groups,
under the same ``pre-``/``post-rulebase`` paths.  Reading only vsys scopes meant
one export here declared 83 security rules and parsed none of them, which the
rulebase guard correctly refused; the refusal was right and the parser was
wrong.  A device-group that declares neither rules nor objects is a container
rather than a review target and is not published as a context.

Not implemented: **device-group hierarchy**.  A child device-group inherits its
parent's pre-rules, but no export held here declares a parent (none carries
``dg-meta-data`` or ``device-group-hierarchy``), so the relationship is read
from nothing and each device-group is treated as flat.  On a nested Panorama
this under-reports a child's effective rulebase by its parent's rules.
"""

from __future__ import annotations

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
    ManagementAccess,
    NatPolicy,
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    PasswordPolicy,
    PolicyInspection,
    Route,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnConfiguration,
    VpnCryptoSettings,
)

#: ``<service><disable-telnet>no</disable-telnet>`` means telnet is *on*; the
#: element is written even when the service is enabled, so its absence is the
#: platform default rather than "off".
_SERVICE_DEFAULTS = {
    "disable-telnet": ("telnet", False),
    "disable-http": ("http", False),
    "disable-https": ("https", True),
    "disable-ssh": ("ssh", True),
    "disable-snmp": ("snmp", False),
    "disable-icmp": ("ping", True),
}


def is_panos_xml(config_text: str) -> bool:
    stripped = config_text.lstrip()
    if not stripped.startswith("<"):
        return False
    head = stripped[:4000].lower()
    return "<config " in head or "<config>" in head


def count_panos_xml_rules(config_text: str) -> int | None:
    """Security rules the backup declares, for the rulebase-integrity guard."""
    try:
        root = ET.fromstring(config_text)
    except ET.ParseError:
        return None
    total = 0
    for security in root.iter("security"):
        for rules in security.iter("rules"):
            total += sum(1 for child in rules if child.tag == "entry")
    return total or None


def _text(node: ET.Element | None, path: str) -> str | None:
    if node is None:
        return None
    found = node.find(path)
    if found is None:
        return None
    value = (found.text or "").strip()
    return value or None


def _members(node: ET.Element | None, path: str) -> list[str]:
    """``<source><member>A</member><member>B</member></source>`` -> ``[A, B]``."""
    if node is None:
        return []
    container = node.find(path)
    if container is None:
        return []
    values = [(member.text or "").strip() for member in container.findall("member")]
    return [value for value in values if value]


def _entries(node: ET.Element | None, path: str) -> list[ET.Element]:
    if node is None:
        return []
    container = node.find(path)
    return [child for child in container if child.tag == "entry"] if container is not None else []


def _yes(node: ET.Element | None, path: str) -> bool:
    return (_text(node, path) or "").lower() == "yes"


def _panos_applications(entry: ET.Element) -> list[str]:
    """Applications and URL categories the rule matches on; empty means any.

    Two rules on the same addresses and ports that name different applications
    or URL categories match different traffic -- without these, a Facebook
    rule read as a duplicate of the Instagram rule below it. URL categories
    carry a ``url-category:`` prefix so App-ID checks can tell them apart.
    """
    applications = [app for app in _members(entry, "application") if app.lower() != "any"]
    categories = [f"url-category:{name}" for name in _members(entry, "category") if name.lower() != "any"]
    return applications + categories


def _panos_services(entry: ET.Element) -> list[str]:
    """What the rule permits, in the terms the rule states them.

    A PAN-OS rule restricts by service *and* by application.  ``service`` of
    ``application-default`` means "whatever port the application uses", so the
    application list is the restriction and dropping it would present the rule
    as unrestricted.
    """
    services = _members(entry, "service")
    applications = _members(entry, "application")
    if services and services != ["application-default"]:
        return services
    named = [value for value in applications if value.lower() != "any"]
    if services == ["application-default"] and named:
        return [f"application-default ({value})" for value in named]
    return services or applications


def _panos_profile(profiles: ET.Element | None, group: list[str], kind: str) -> str | None:
    """The profile this rule applies, by the name the rule states.

    A rule that uses a profile *group* names the group, not its contents, so
    the honest answer for that rule is the group -- not a claim about whether
    the feature is on.  ``None`` means the rule states nothing.
    """
    if profiles is None:
        return None
    named = _members(profiles, f"profiles/{kind}")
    if named:
        return named[0]
    return f"group {group[0]}" if group else None


class PanosXmlConfig:
    """Everything one XML backup states, indexed for the model builders."""

    def __init__(self, root: ET.Element) -> None:
        self.root = root
        self.version = root.get("detail-version") or root.get("version")
        self.device = root.find("./devices/entry")
        self.deviceconfig = self.device.find("deviceconfig") if self.device is not None else None
        self.system = self.deviceconfig.find("system") if self.deviceconfig is not None else None
        self.shared = root.find("./shared")
        self.network = self.device.find("network") if self.device is not None else None
        self.vsys_entries = _entries(self.device, "vsys") if self.device is not None else []
        #: Panorama keeps policy in device-groups instead of vsys entries.  The
        #: rulebase paths below them are the same ``pre-``/``post-rulebase``
        #: shapes, so only the enumeration of scopes differs.
        self.device_groups = _entries(self.device, "device-group") if self.device is not None else []

    @property
    def is_panorama(self) -> bool:
        """A Panorama backup declares device-groups and no vsys of its own."""
        return bool(self.device_groups) and not self.vsys_entries

    def scope_declares_policy(self, scope: ET.Element | None) -> bool:
        """Whether a scope carries anything worth reviewing.

        A Panorama device-group can exist purely as a container -- one export
        here has ``AWS-Baseline`` with no rules and no objects at all.  Building
        a review context for it would republish every baseline finding against a
        device-group that holds no policy, which is the same noise the empty
        FortiOS ``root`` VDOM used to create.
        """
        if scope is None:
            return False
        for path in (
            "pre-rulebase/security/rules",
            "post-rulebase/security/rules",
            "rulebase/security/rules",
            "pre-rulebase/nat/rules",
            "post-rulebase/nat/rules",
            "rulebase/nat/rules",
            "address",
            "address-group",
            "service",
            "service-group",
        ):
            if _entries(scope, path):
                return True
        return False

    # -- device ----------------------------------------------------------
    @property
    def hostname(self) -> str | None:
        return _text(self.system, "hostname")

    def management_services(self) -> list[str]:
        services: set[str] = set()
        block = self.system.find("service") if self.system is not None else None
        for element, (name, default_enabled) in _SERVICE_DEFAULTS.items():
            stated = _text(block, element) if block is not None else None
            enabled = default_enabled if stated is None else stated.lower() == "no"
            if enabled:
                services.add(name)
        return sorted(services)

    def management_access(self) -> ManagementAccess:
        sources = [entry.get("name", "") for entry in _entries(self.system, "permitted-ip")]
        return ManagementAccess(allowed_sources=sorted(value for value in sources if value))

    def ntp(self) -> NtpSettings:
        block = self.system.find("ntp-servers") if self.system is not None else None
        servers: list[str] = []
        authenticated = False
        for slot in ("primary-ntp-server", "secondary-ntp-server"):
            server = block.find(slot) if block is not None else None
            if server is None:
                continue
            address = _text(server, "ntp-server-address")
            if address:
                servers.append(address)
            if server.find("authentication-type") is not None:
                authenticated = authenticated or server.find("authentication-type/none") is None
        return NtpSettings(enabled=bool(servers), servers=servers, authentication_enabled=authenticated)

    def snmp(self) -> SnmpSettings:
        block = self.system.find("snmp-setting/access-setting/version") if self.system is not None else None
        versions: list[str] = []
        communities: list[str] = []
        if block is not None:
            if block.find("v2c") is not None:
                versions.append("v2c")
                community = _text(block, "v2c/snmp-community-string")
                if community:
                    communities.append(community)
            if block.find("v3") is not None:
                versions.append("v3")
        return SnmpSettings(
            enabled=bool(versions) or "snmp" in self.management_services(),
            versions=versions,
            communities=communities,
        )

    def aaa(self) -> AaaSettings:
        radius: list[str] = []
        tacacs: list[str] = []
        ldap: list[str] = []
        for vsys in [*self.vsys_entries, self.shared]:
            if vsys is None:
                continue
            for target, kind in ((radius, "radius"), (tacacs, "tacplus"), (ldap, "ldap")):
                # `server-profile/` is where PAN-OS actually writes them; the
                # bare name is kept for any layout that does not nest them.
                for path in (f"server-profile/{kind}", kind):
                    found = _entries(vsys, path)
                    if found:
                        target.extend(entry.get("name", "") for entry in found)
                        break
        methods = [
            entry.get("name", "")
            for entry in _entries(self.shared, "authentication-profile")
        ]
        return AaaSettings(
            radius_servers=sorted(set(value for value in radius if value)),
            tacacs_servers=sorted(set(value for value in tacacs if value)),
            ldap_servers=sorted(set(value for value in ldap if value)),
            authentication_methods=sorted(set(value for value in [*ldap, *methods] if value)),
        )

    def local_users(self) -> list[LocalUser]:
        users: list[LocalUser] = []
        for entry in _entries(self.root.find("./mgt-config"), "users"):
            role = "superuser" if entry.find("permissions/role-based/superuser") is not None else None
            if role is None and entry.find("permissions/role-based/superreader") is not None:
                role = "superreader"
            if role is None:
                custom = entry.find("permissions/role-based/custom")
                role = _text(custom, "profile") if custom is not None else None
            # How the account proves who it is. PAN-OS states it two ways and
            # neither was read, so every management account came back with the
            # defaults -- local, no password -- and FRR-AUTH-003 reported the
            # fifteen administrators of one device as able to authenticate
            # without a password. Fourteen of them are bound to an external
            # profile with MFA, and the fifteenth carries a `phash`.
            profile = _text(entry, "authentication-profile")
            users.append(
                LocalUser(
                    name=entry.get("name", ""),
                    privilege=role,
                    authentication="remote" if profile else "local",
                    password_set=entry.find("phash") is not None,
                )
            )
        for entry in _entries(self.shared, "local-user-database/user"):
            users.append(
                LocalUser(
                    name=entry.get("name", ""),
                    privilege="local-database",
                    password_set=entry.find("phash") is not None,
                    credentials_exported=entry.find("phash") is not None,
                )
            )
        return [user for user in users if user.name]

    def certificates(self) -> list[Certificate]:
        certificates: list[Certificate] = []
        for entry in _entries(self.shared, "certificate"):
            certificates.append(
                Certificate(
                    name=entry.get("name", ""),
                    issuer=_text(entry, "issuer"),
                    # PAN-OS is the first platform here that states certificate
                    # expiry at all; nothing read it before.
                    expires_on=_text(entry, "not-valid-after"),
                )
            )
        return [certificate for certificate in certificates if certificate.name]

    def logging(self) -> LoggingSettings:
        destinations: list[str] = []
        for entry in _entries(self.shared, "log-settings/syslog"):
            for server in _entries(entry, "server"):
                address = _text(server, "server")
                if address:
                    destinations.append(address)
        return LoggingSettings(enabled=bool(destinations), destinations=sorted(set(destinations)))

    def high_availability(self) -> HighAvailability:
        block = self.deviceconfig.find("high-availability") if self.deviceconfig is not None else None
        if block is None:
            return HighAvailability(enabled=False)
        enabled = block.find("interface") is not None or block.find("group") is not None
        mode = None
        group = block.find("group")
        if group is not None:
            for candidate in ("mode/active-passive", "mode/active-active"):
                if group.find(candidate) is not None:
                    mode = candidate.split("/")[-1]
        return HighAvailability(enabled=enabled, mode=mode)

    def password_policy(self) -> PasswordPolicy:
        """``mgt-config/password-complexity``, plus the lockout threshold.

        PAN-OS states each character class as a minimum count and keeps expiry
        under a nested ``password-change`` element.  The lockout threshold is
        not part of the complexity block -- it sits under
        ``deviceconfig/setting/management`` -- so it is read separately rather
        than reported as unstated.
        """
        block = self.root.find("./mgt-config/password-complexity")
        # PAN-OS keeps the lockout under its own element, not in the
        # complexity block: deviceconfig/setting/management/admin-lockout.
        attempts = _text(
            self.deviceconfig, "setting/management/admin-lockout/failed-attempts"
        ) or _text(self.deviceconfig, "setting/management/failed-attempts")

        def number(node, path: str) -> int | None:
            value = _text(node, path) if node is not None else None
            return int(value) if value and value.strip().isdigit() else None

        if block is None and attempts is None:
            return PasswordPolicy(exported=False)
        enabled = _text(block, "enabled") if block is not None else None
        return PasswordPolicy(
            exported=block is not None,
            enabled=None if enabled is None else enabled.strip().lower() == "yes",
            minimum_length=number(block, "minimum-length"),
            minimum_uppercase=number(block, "minimum-uppercase-letters"),
            minimum_lowercase=number(block, "minimum-lowercase-letters"),
            minimum_numbers=number(block, "minimum-numeric-letters"),
            minimum_special=number(block, "minimum-special-characters"),
            history_count=number(block, "password-history-count"),
            lockout_threshold=int(attempts) if attempts and attempts.strip().isdigit() else None,
            expiry_days=number(block, "password-change/expiration-period"),
            expiry_warning_days=number(block, "password-change/expiration-warning-period"),
        )

    def system_settings(self) -> SystemSettings:
        banner = _text(self.system, "login-banner")
        idle = _text(self.deviceconfig, "setting/management/idle-timeout")
        policy = self.password_policy()
        return SystemSettings(
            hostname=self.hostname,
            password_policy_settings=policy,
            password_expiry_days=policy.expiry_days,
            password_expiry_warning_days=policy.expiry_warning_days,
            pre_login_banner=banner,
            pre_login_banner_enabled=bool(banner),
            admin_timeout_minutes=int(idle) if idle and idle.isdigit() else None,
            timezone=_text(self.system, "timezone"),
            dns_servers=[
                value
                for value in (
                    _text(self.system, "dns-setting/servers/primary"),
                    _text(self.system, "dns-setting/servers/secondary"),
                )
                if value
            ],
        )

    # -- network ---------------------------------------------------------
    def management_profiles(self) -> dict[str, list[str]]:
        """``interface-management-profile`` name -> the services it permits."""
        profiles: dict[str, list[str]] = {}
        for entry in _entries(self.network, "profiles/interface-management-profile"):
            allowed = [
                child.tag
                for child in entry
                if child.tag in {"ping", "telnet", "ssh", "http", "https", "snmp", "http-ocsp", "userid-service"}
                and (child.text or "").strip().lower() != "no"
            ]
            profiles[entry.get("name", "")] = sorted(allowed)
        return profiles

    def interfaces(self) -> list[Interface]:
        profiles = self.management_profiles()
        interfaces: list[Interface] = []

        def read(entry: ET.Element, parent: str | None = None) -> None:
            name = entry.get("name", "")
            if not name:
                return
            # An empty ``<layer3/>`` is falsy as an element, so ``or`` would
            # silently fall back to the parent and read the wrong addresses.
            found = entry.find("layer3")
            layer3 = found if found is not None else entry
            addresses = [
                child.get("name", "")
                for child in _entries(layer3, "ip")
                if child.get("name")
            ]
            profile = _text(layer3, "interface-management-profile") or _text(
                entry, "interface-management-profile"
            )
            tag = _text(entry, "tag")
            # A port given to an aggregate carries no address and no zone of its
            # own -- the aggregate holds both -- so without reading
            # ``aggregate-group`` it looks exactly like an unused port.  On one
            # export four of seven apparently idle ports were members of ae4 and
            # ae6.
            aggregate = _text(entry, "aggregate-group")
            # ``tap`` and ``ha`` ports are deliberately address-less: a tap port
            # monitors a span session and an HA port carries cluster traffic.
            role = next(
                (
                    kind
                    for kind in ("tap", "ha", "log-card", "decrypt-mirror", "virtual-wire")
                    if entry.find(kind) is not None
                ),
                None,
            )
            interfaces.append(
                Interface(
                    name=name,
                    parent_interface=parent or aggregate,
                    ip_address=addresses[0] if addresses else None,
                    network_prefixes=addresses,
                    enabled=(_text(entry, "link-state") or "up").lower() != "down",
                    management_services=profiles.get(profile or "", []),
                    interface_type=(
                        role
                        or ("vlan" if tag else ("logical" if parent else "physical"))
                    ),
                    vlan_id=int(tag) if tag and tag.isdigit() else None,
                )
            )
            for unit in _entries(layer3, "units") + _entries(entry, "units"):
                read(unit, parent=name)

        for family in ("ethernet", "aggregate-ethernet", "vlan", "loopback", "tunnel"):
            container = self.network.find(f"interface/{family}") if self.network is not None else None
            if container is None:
                continue
            for entry in container:
                if entry.tag == "entry":
                    read(entry)
                elif entry.tag == "units":
                    # ``<tunnel><units><entry name="tunnel.1"/>`` has no parent
                    # entry of its own.
                    for unit in entry:
                        if unit.tag == "entry":
                            read(unit, parent=family)
        return interfaces

    def routes(self) -> list[Route]:
        """Static routes from both routing engines.

        PAN-OS 11.1's advanced routing writes
        ``logical-router/entry/vrf/entry/routing-table``; only the classic
        ``virtual-router`` path was read, so one real 11.1 export published an
        empty routing table while declaring 94 static routes.
        """
        routes: list[Route] = []
        routers = list(_entries(self.network, "virtual-router"))
        for logical in _entries(self.network, "logical-router"):
            routers.extend(_entries(logical, "vrf"))
        for router in routers:
            for table in ("routing-table/ip/static-route", "routing-table/ipv6/static-route"):
                for entry in _entries(router, table):
                    destination = _text(entry, "destination")
                    if not destination:
                        continue
                    nexthop = (
                        _text(entry, "nexthop/ip-address")
                        or _text(entry, "nexthop/ipv6-address")
                        or _text(entry, "nexthop/next-vr")
                        or ("discard" if entry.find("nexthop/discard") is not None else None)
                    )
                    routes.append(
                        Route(
                            destination=destination,
                            gateway=nexthop,
                            interface=_text(entry, "interface"),
                        )
                    )
        return routes

    def vpn(self) -> tuple[list[VpnConfiguration], VpnCryptoSettings]:
        tunnels: list[VpnConfiguration] = []
        for entry in _entries(self.network, "ike/gateway"):
            tunnels.append(
                VpnConfiguration(
                    name=entry.get("name", ""),
                    enabled=not _yes(entry, "disabled"),
                    peer=_text(entry, "peer-address/ip") or _text(entry, "peer-address/fqdn"),
                )
            )
        crypto = VpnCryptoSettings()
        for entry in _entries(self.network, "ike/crypto-profiles/ike-crypto-profiles"):
            crypto.phase1_encryption = crypto.phase1_encryption or (_members(entry, "encryption") or [None])[0]
            crypto.phase1_hash = crypto.phase1_hash or (_members(entry, "hash") or [None])[0]
            group = (_members(entry, "dh-group") or [None])[0]
            crypto.phase1_dh_group = crypto.phase1_dh_group or (group.replace("group", "") if group else None)
            lifetime = _text(entry, "lifetime/hours") or _text(entry, "lifetime/seconds")
            if lifetime and lifetime.isdigit() and crypto.phase1_lifetime_seconds is None:
                crypto.phase1_lifetime_seconds = int(lifetime) * (3600 if _text(entry, "lifetime/hours") else 1)
        for entry in _entries(self.network, "ike/crypto-profiles/ipsec-crypto-profiles"):
            crypto.phase2_encryption = crypto.phase2_encryption or (_members(entry, "esp/encryption") or [None])[0]
            crypto.phase2_hash = crypto.phase2_hash or (_members(entry, "esp/authentication") or [None])[0]
            group = _text(entry, "dh-group")
            crypto.phase2_dh_group = crypto.phase2_dh_group or (group.replace("group", "") if group else None)
            if crypto.pfs_enabled is None:
                crypto.pfs_enabled = bool(group) and group.lower() != "no-pfs"
        return [tunnel for tunnel in tunnels if tunnel.name], crypto

    # -- objects and rules, per scope ------------------------------------
    def addresses(self, scope: ET.Element | None) -> list[AddressObject]:
        objects: list[AddressObject] = []
        for entry in _entries(scope, "address"):
            value = (
                _text(entry, "ip-netmask")
                or _text(entry, "ip-range")
                or _text(entry, "fqdn")
                or _text(entry, "ip-wildcard")
            )
            objects.append(
                AddressObject(
                    name=entry.get("name", ""),
                    value=value or "Address not extracted",
                    description=_text(entry, "description"),
                )
            )
        # An external dynamic list is an address source a rule can name, and
        # nothing read them: six EDLs used by 21 rules on one Palo Alto were
        # reported as "undefined address objects" because the parser only
        # looked at <address>.  Their contents are fetched from the URL and
        # are not in the export, which is a scope limit, not an undefined
        # reference.
        for entry in _entries(scope, "external-list"):
            kind = entry.find("type/ip") is not None and "ip" or "url"
            url = _text(entry, f"type/{kind}/url")
            objects.append(
                AddressObject(
                    name=entry.get("name", ""),
                    value=f"external dynamic list ({url})" if url else "external dynamic list",
                    description="Contents are fetched from the feed and are not in this export.",
                )
            )
        return [item for item in objects if item.name]

    def groups(self, scope: ET.Element | None) -> list[ObjectGroup]:
        groups: list[ObjectGroup] = []
        for entry in _entries(scope, "address-group"):
            members = _members(entry, "static")
            if not members and _text(entry, "dynamic/filter"):
                members = [f"dynamic: {_text(entry, 'dynamic/filter')}"]
            groups.append(ObjectGroup(name=entry.get("name", ""), members=members, kind="address"))
        for entry in _entries(scope, "service-group"):
            groups.append(
                ObjectGroup(name=entry.get("name", ""), members=_members(entry, "members"), kind="service")
            )
        return [group for group in groups if group.name]

    def services(self, scope: ET.Element | None) -> list[ServiceObject]:
        services: list[ServiceObject] = []
        for entry in _entries(scope, "service"):
            for protocol in ("tcp", "udp", "sctp"):
                block = entry.find(f"protocol/{protocol}")
                if block is None:
                    continue
                services.append(
                    ServiceObject(
                        name=entry.get("name", ""),
                        protocol=protocol,
                        port=_text(block, "port"),
                    )
                )
                break
            else:
                services.append(ServiceObject(name=entry.get("name", ""), protocol="unknown"))
        return [service for service in services if service.name]

    def zones(self, scope: ET.Element | None, members: dict[str, list[str]] | None = None) -> list[NetworkZone]:
        """``members`` receives zone name -> the interfaces it binds, which the
        zone model itself has no field for but interface scoping needs."""
        members = {} if members is None else members
        zones: list[NetworkZone] = []
        for entry in _entries(scope, "zone"):
            network = entry.find("network")
            interfaces: list[str] = []
            layer = None
            for candidate in ("layer3", "layer2", "virtual-wire", "tap", "external"):
                if network is not None and network.find(candidate) is not None:
                    layer = candidate
                    interfaces = _members(network, candidate)
                    break
            zones.append(NetworkZone(name=entry.get("name", ""), zone_type=layer))
            members[entry.get("name", "")] = interfaces
        return [zone for zone in zones if zone.name]

    def security_rules(self, scope: ET.Element | None) -> list[SecurityPolicy]:
        rules: list[SecurityPolicy] = []
        for rulebase in ("rulebase/security/rules", "pre-rulebase/security/rules", "post-rulebase/security/rules"):
            for index, entry in enumerate(_entries(scope, rulebase), start=1):
                action = (_text(entry, "action") or "deny").lower()
                profiles = entry.find("profile-setting")
                group = _members(profiles, "group") if profiles is not None else []
                rules.append(
                    SecurityPolicy(
                        id=entry.get("uuid") or f"panos-{rulebase}-{index}",
                        name=entry.get("name", f"Rule {index}"),
                        sources=_members(entry, "source"),
                        destinations=_members(entry, "destination"),
                        services=_panos_services(entry),
                        applications=_panos_applications(entry),
                        source_zones=_members(entry, "from"),
                        destination_zones=_members(entry, "to"),
                        action="allow" if action in {"allow", "permit"} else "deny",
                        # PAN-OS logs at session start, at session end, or both;
                        # the default is log-end on, so an absent element is not
                        # "no logging".
                        logging_enabled=(_text(entry, "log-end") or "yes").lower() == "yes"
                        or _yes(entry, "log-start"),
                        disabled=_yes(entry, "disabled"),
                        sequence=index,
                        rulebase_name=rulebase.split("/")[0],
                        inspection=PolicyInspection(
                            enabled=bool(group) or profiles is not None,
                            comment=f"profile group {group[0]}" if group else None,
                            antivirus=_panos_profile(profiles, group, "virus"),
                            intrusion_prevention=_panos_profile(profiles, group, "vulnerability"),
                            web_filter=_panos_profile(profiles, group, "url-filtering"),
                        ),
                        raw=ET.tostring(entry, encoding="unicode")[:4000],
                        description=(_text(entry, "description") or "").strip() or None,
                    )
                )
        return rules

    def nat_rules(self, scope: ET.Element | None) -> list[NatPolicy]:
        rules: list[NatPolicy] = []
        for rulebase in ("rulebase/nat/rules", "pre-rulebase/nat/rules", "post-rulebase/nat/rules"):
            for index, entry in enumerate(_entries(scope, rulebase), start=1):
                source_translation = None
                block = entry.find("source-translation")
                if block is not None:
                    for shape in ("dynamic-ip-and-port", "dynamic-ip", "static-ip"):
                        candidate = block.find(shape)
                        if candidate is None:
                            continue
                        values = _members(candidate, "translated-address") or [
                            _text(candidate, "translated-address") or ""
                        ]
                        interface = _text(candidate, "interface-address/interface")
                        source_translation = ", ".join(value for value in values if value) or interface
                        break
                destination_translation = _text(entry, "destination-translation/translated-address")
                rules.append(
                    NatPolicy(
                        id=entry.get("uuid") or f"panos-nat-{index}",
                        name=entry.get("name", f"NAT {index}"),
                        source=", ".join(_members(entry, "source")) or None,
                        destination=", ".join(_members(entry, "destination")) or None,
                        translated_source=source_translation,
                        translated_destination=destination_translation,
                    )
                )
        return rules


def parse_panos_xml(config_text: str, raw_hash: str = "") -> tuple[PanosXmlConfig, list[CommonFirewallModel]] | None:
    """One review context per vsys, each carrying the shared objects it can name."""
    try:
        root = ET.fromstring(config_text)
    except ET.ParseError:
        return None
    if root.tag != "config":
        return None
    config = PanosXmlConfig(root)

    shared_addresses = config.addresses(config.shared)
    shared_groups = config.groups(config.shared)
    shared_services = config.services(config.shared)
    shared_rules = config.security_rules(config.shared)
    shared_nat = config.nat_rules(config.shared)

    interfaces = config.interfaces()
    routes = config.routes()
    tunnels, crypto = config.vpn()
    # A firewall backup carries vsys entries; a Panorama backup carries
    # device-groups and no vsys.  Both hold their rules under the same
    # ``pre-``/``post-rulebase`` paths, so only the scope list differs.
    if config.vsys_entries:
        scopes, scope_kind = config.vsys_entries, "vsys"
    elif config.device_groups:
        populated = [entry for entry in config.device_groups if config.scope_declares_policy(entry)]
        scopes, scope_kind = (populated or [None]), "device-group"
    else:
        scopes, scope_kind = [None], "vsys"
    device_name = config.hostname or (config.device.get("name") if config.device is not None else None)
    contexts: list[CommonFirewallModel] = []
    for scope in scopes:
        name = scope.get("name") if scope is not None else (config.hostname or "vsys1")
        # Every device-group is a review target in its own right, including the
        # only one, because its rules belong to the managed firewalls rather
        # than to Panorama itself.
        is_child = scope is not None and (scope_kind == "device-group" or len(scopes) > 1)
        zone_members: dict[str, list[str]] = {}
        zones = config.zones(scope, zone_members)
        zone_of = {
            interface: zone_name for zone_name, names in zone_members.items() for interface in names
        }
        scoped_interfaces = [
            interface.model_copy(update={"zone": zone_of.get(interface.name)}) for interface in interfaces
        ]
        model = CommonFirewallModel(
            vendor=FirewallVendor.PALO_ALTO,
            raw_config_hash=raw_hash,
            device_name=device_name,
            device_type=(
                "Palo Alto Networks Panorama"
                if config.is_panorama
                else "Palo Alto Networks Firewall"
            ),
            os_name="PAN-OS",
            os_version=config.version,
            context_name=name,
            context_type=scope_kind if is_child else "device",
            is_virtual=is_child,
            parent_device_name=device_name if is_child else None,
            interfaces=scoped_interfaces,
            zones=sorted({zone.name for zone in zones}),
            zone_details=zones,
            address_objects=[*shared_addresses, *config.addresses(scope)],
            object_groups=[*shared_groups, *config.groups(scope)],
            service_objects=[*shared_services, *config.services(scope)],
            security_policies=[*shared_rules, *config.security_rules(scope)],
            nat_policies=[*shared_nat, *config.nat_rules(scope)],
            routes=routes,
            vpn_configuration=tunnels,
            vpn_crypto=crypto,
            local_users=config.local_users(),
            certificates=config.certificates(),
            management_services=config.management_services(),
            management_access=config.management_access(),
            system_settings=config.system_settings(),
            snmp=config.snmp(),
            ntp=config.ntp(),
            aaa=config.aaa(),
            logging=config.logging(),
            high_availability=config.high_availability(),
        )
        contexts.append(model)
    return config, contexts
