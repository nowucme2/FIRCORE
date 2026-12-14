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

Device-group ancestry is read from readonly device-group metadata. Inherited
pre-rules run ancestor first; post-rules run child first. Object definitions
resolve from shared through ancestors to the child. Invalid ancestry is refused.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from copy import deepcopy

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


#: ``protocol/version`` values, weakest first.  ``ikev2-preferred`` still
#: accepts an IKEv1 peer, so it sits between the two.
_IKE_VERSION_RANK = ("ikev1", "ikev2-preferred", "ikev2")


def weakest_ike_version(values) -> str | None:
    """The weakest IKE version any gateway states, or ``None`` if none states one.

    The responder accepts whatever its weakest gateway offers, so that is the
    version the baseline is judged on.  A gateway that writes no version is
    not counted: the export does not say, and guessing a default would put a
    claim in the report the configuration does not make.
    """
    stated = [value.strip().lower() for value in values if value and value.strip()]
    known = [value for value in stated if value in _IKE_VERSION_RANK]
    if known:
        return min(known, key=_IKE_VERSION_RANK.index)
    return stated[0] if stated else None


def _gateway_ike_version(gateway: ET.Element) -> str | None:
    """``protocol/version``, or the one protocol block a gateway configures."""
    stated = _text(gateway, "protocol/version")
    if stated:
        return stated
    blocks = [kind for kind in ("ikev1", "ikev2") if gateway.find(f"protocol/{kind}") is not None]
    return blocks[0] if len(blocks) == 1 else None


def _evaluation_sections(scope: ET.Element | None, shared: ET.Element | None):
    """``(element, list name)`` in the order PAN-OS evaluates rule lists.

    Shared pre-rules, the scope's pre-rules, its local rulebase, its post-rules,
    then shared post-rules.  A firewall's ``shared`` carries no local rulebase,
    but one is read if present, after the scope's own.
    """
    for node, section in (
        (shared, "pre-rulebase"),
        (scope, "pre-rulebase"),
        (scope, "rulebase"),
        (shared, "rulebase"),
        (scope, "post-rulebase"),
        (shared, "post-rulebase"),
    ):
        if node is not None:
            yield node, section


class PanoramaHierarchyError(ValueError):
    """The export cannot establish a reliable effective device-group policy."""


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
        self.group_by_name = {entry.get("name", ""): entry for entry in self.device_groups}
        self.group_parents: dict[str, str] = {}
        metadata = root.findall("./readonly/devices/entry/device-group/entry")
        metadata += root.findall("./readonly/dg-meta-data/dginfo/entry")
        for entry in [*self.device_groups, *metadata]:
            parent = _text(entry, "parent-dg")
            name = entry.get("name", "")
            if parent and parent != "shared":
                if name in self.group_parents and self.group_parents[name] != parent:
                    raise PanoramaHierarchyError(f"Conflicting Panorama parents for device-group {name!r}")
                self.group_parents[name] = parent

    def group_lineage(self, scope: ET.Element) -> list[ET.Element]:
        """Root-to-child lineage, refusing missing parents and cycles."""
        lineage: list[ET.Element] = []
        name = scope.get("name", "")
        seen: set[str] = set()
        while name:
            if name in seen:
                raise PanoramaHierarchyError(f"Cyclic Panorama device-group hierarchy at {name!r}")
            seen.add(name)
            if name not in self.group_by_name:
                raise PanoramaHierarchyError(f"Panorama parent device-group {name!r} is missing from the export")
            lineage.append(self.group_by_name[name])
            name = self.group_parents.get(name, "")
        return list(reversed(lineage))

    def effective_group(self, scope: ET.Element) -> ET.Element:
        """Build a private effective scope without modifying the source tree."""
        lineage = self.group_lineage(scope)
        effective = ET.Element("entry", dict(scope.attrib))
        # Both object kinds share a namespace: a child can replace an inherited
        # address with a group (and similarly a service with a service group).
        for kinds in (("address", "address-group"), ("service", "service-group")):
            objects: dict[str, tuple[str, ET.Element]] = {}
            for node in [self.shared, *lineage]:
                for kind in kinds:
                    for entry in _entries(node, kind):
                        objects[entry.get("name", "")] = (kind, entry)
            for kind in kinds:
                block = ET.SubElement(effective, kind)
                block.extend(deepcopy(entry) for tag, entry in objects.values() if tag == kind)
        for section, nodes in (
            ("pre-rulebase", lineage),
            ("rulebase", [scope]),
            ("post-rulebase", list(reversed(lineage))),
        ):
            block = ET.SubElement(effective, section)
            for kind in ("security", "nat"):
                rules = ET.SubElement(ET.SubElement(block, kind), "rules")
                for node in nodes:
                    rules.extend(deepcopy(entry) for entry in _entries(node, f"{section}/{kind}/rules"))
        return effective

    @property
    def is_panorama(self) -> bool:
        """A Panorama backup declares device-groups and no vsys of its own."""
        return bool(self.device_groups or _entries(self.device, "template")) and not self.vsys_entries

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
            # No ``<login-banner>`` means the export carries none, which is
            # "not stated" rather than "switched off": PAN-OS has no separate
            # off switch.  Recording it as ``False`` told FRR-BANNER-001 the
            # banner had been deliberately disabled, so the missing pre-login
            # banner was never reported.
            pre_login_banner_enabled=True if banner else None,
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
        gateways = _entries(self.network, "ike/gateway")
        for entry in gateways:
            tunnels.append(
                VpnConfiguration(
                    name=entry.get("name", ""),
                    enabled=not _yes(entry, "disabled"),
                    peer=_text(entry, "peer-address/ip") or _text(entry, "peer-address/fqdn"),
                )
            )
        # ``<protocol><version>`` was never read, so the IKE-version half of
        # the VPN baseline could not fire on any PAN-OS XML export.  Disabled
        # gateways negotiate nothing and are left out unless every one is.
        active = [entry for entry in gateways if not _yes(entry, "disabled")] or gateways
        crypto = VpnCryptoSettings(ike_version=weakest_ike_version(_gateway_ike_version(entry) for entry in active))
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

    def security_rules(self, scope: ET.Element | None, shared: ET.Element | None = None) -> list[SecurityPolicy]:
        """The rules ``scope`` evaluates, in the order the device evaluates them.

        PAN-OS checks one list: shared pre-rules, the scope's pre-rules, its
        local rulebase, its post-rules, then shared post-rules.  The three
        lists were read separately with each one numbered from 1, and the
        shared rules were placed ahead of all of them, so a shared post-rule
        sorted above the first pre-rule and two rules held the same number.
        The final-deny and shadowing checks then judged each list on its own
        and missed a pre-rule shadowing a local one.
        """
        rules: list[SecurityPolicy] = []
        for node, section in _evaluation_sections(scope, shared):
            for entry in _entries(node, f"{section}/security/rules"):
                sequence = len(rules) + 1
                action = (_text(entry, "action") or "deny").lower()
                profiles = entry.find("profile-setting")
                group = _members(profiles, "group") if profiles is not None else []
                rules.append(
                    SecurityPolicy(
                        id=entry.get("uuid") or f"panos-{section}-{sequence}",
                        name=entry.get("name", f"Rule {sequence}"),
                        sources=_members(entry, "source"),
                        destinations=_members(entry, "destination"),
                        services=_panos_services(entry),
                        applications=_panos_applications(entry),
                        # ``source-user`` narrows the rule to authenticated
                        # users; ``any`` is the default and narrows nothing.
                        matched_identities=[
                            user for user in _members(entry, "source-user") if user.lower() != "any"
                        ],
                        source_zones=_members(entry, "from"),
                        destination_zones=_members(entry, "to"),
                        action="allow" if action in {"allow", "permit"} else "deny",
                        # PAN-OS logs at session start, at session end, or both;
                        # the default is log-end on, so an absent element is not
                        # "no logging".
                        logging_enabled=(_text(entry, "log-end") or "yes").lower() == "yes"
                        or _yes(entry, "log-start"),
                        disabled=_yes(entry, "disabled"),
                        schedule=_text(entry, "schedule"),
                        sequence=sequence,
                        # One name for the whole sequence: pre-, local and
                        # post-rules are one list to the device.
                        rulebase_name="security",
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

    def nat_rules(self, scope: ET.Element | None, shared: ET.Element | None = None) -> list[NatPolicy]:
        """NAT rules in evaluation order, the same pre/local/post order as security."""
        rules: list[NatPolicy] = []
        for node, section in _evaluation_sections(scope, shared):
            for entry in _entries(node, f"{section}/nat/rules"):
                index = len(rules) + 1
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

    interfaces = config.interfaces()
    routes = config.routes()
    tunnels, crypto = config.vpn()
    # A firewall backup carries vsys entries; a Panorama backup carries
    # device-groups and no vsys.  Both hold their rules under the same
    # ``pre-``/``post-rulebase`` paths, so only the scope list differs.
    if config.vsys_entries:
        scopes, scope_kind = config.vsys_entries, "vsys"
    elif config.device_groups:
        populated = [
            entry for entry in config.device_groups
            if any(config.scope_declares_policy(node) for node in config.group_lineage(entry))
            or config.scope_declares_policy(config.shared)
        ]
        scopes, scope_kind = (populated or [None]), "device-group"
    else:
        scopes, scope_kind = [None], "vsys"
    device_name = config.hostname or (config.device.get("name") if config.device is not None else None)
    contexts: list[CommonFirewallModel] = []
    for scope in scopes:
        name = scope.get("name") if scope is not None else (config.hostname or "vsys1")
        if scope is not None and scope_kind == "device-group":
            scope = config.effective_group(scope)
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
            address_objects=([] if scope_kind == "device-group" else shared_addresses) + config.addresses(scope),
            object_groups=([] if scope_kind == "device-group" else shared_groups) + config.groups(scope),
            service_objects=([] if scope_kind == "device-group" else shared_services) + config.services(scope),
            security_policies=config.security_rules(scope, config.shared),
            nat_policies=config.nat_rules(scope, config.shared),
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
    for template in _entries(config.device, "template"):
        template_config = template.find("config")
        if template_config is None:
            continue
        parsed = parse_panos_xml(ET.tostring(template_config, encoding="unicode"), raw_hash)
        if parsed is None:
            continue
        for model in parsed[1]:
            model.device_name = device_name
            model.device_type = "Palo Alto Networks Panorama Template"
            model.context_name = f"{template.get('name', 'template')}/{model.context_name or 'device'}"
            model.context_type = "template"
            model.parent_device_name = device_name
            model.is_virtual = True
            model.os_version = model.os_version or config.version
            contexts.append(model)
    return config, contexts
