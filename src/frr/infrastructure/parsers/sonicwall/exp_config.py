"""Read a SonicWall ``.exp`` settings export.

``SonicWallParser`` expected the CLI text form, so every ``.exp`` the platform
actually produces -- fourteen of them in one intake batch -- parsed to nothing.
The format is **base64 over a URL-encoded ``key=value&`` list**, where a repeated
record is a family of keys suffixed with its index::

    checksumVersion=1&buildNum=6.5.5.1-6n&shortProdName=TZ%20600&...
    policyName_0=...&policySrcZone_0=LAN&policyDstZone_0=WAN&policyAction_0=2

Every coded value below was confirmed against Nipper's audit report for the
same device (``TZ 600``, SonicOS 6.5.5.1, Juinagar):

* ``policyAction`` ``2`` -> allow, ``0`` -> deny/reject, ``1`` -> discard/drop,
  agreeing on 84 of the 91 rules that could be matched by source, destination
  and service, with the remainder ambiguous only because several rules share
  the same triple.
* ``policyEnabled`` and ``policyLog`` agree with the report's *Active* and
  *Log* columns on **all** 91 matched rules.
* ``addrObjType`` ``1`` host, ``2`` range, ``4`` network, ``8`` group; and
  ``svcObjType`` ``1`` service, ``2`` group -- 316 services, matching the
  report's "Service Definition List: 316".
* ``addro_atomToGrp``/``addro_grpToGrp`` and ``so_atomToGrp``/``so_grpToGrp``
  are parallel arrays of member and owning group: 918 and 429 entries, matching
  the report's "Address Groups: 918 rows" and "Service Groups: 429 rows".
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import urllib.parse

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
    NetworkZone,
    NtpSettings,
    ObjectGroup,
    PasswordPolicy,
    Route,
    SecurityPolicy,
    ServiceObject,
    SnmpSettings,
    SystemSettings,
    VpnConfiguration,
)

#: Confirmed against the audit report's action icons.
_ACTIONS = {"0": "deny", "1": "deny", "2": "allow"}
#: ``policyAction`` 1 is discard (drop silently), 0 is reject; both deny the
#: flow, and the distinction is kept in the rule's own text.
_ACTION_WORDS = {"0": "reject", "1": "discard", "2": "allow"}
_ADDRESS_KINDS = {"1": "host", "2": "range", "4": "network", "8": "group"}
#: ``iface_<service>_mgmt`` -> the service name the checks use.
_INTERFACE_MANAGEMENT = {
    "https": "https",
    "http": "http",
    "ssh": "ssh",
    "snmp": "snmp",
    "ping": "ping",
}


def decode_exp(data: bytes | str) -> dict[str, str] | None:
    """The settings map an export holds, or ``None`` if this is not one."""
    raw = data.encode("utf-8", "replace") if isinstance(data, str) else data
    packed = bytes(byte for byte in raw if not chr(byte).isspace())
    if not packed:
        return None
    try:
        decoded = base64.b64decode(packed[: len(packed) // 4 * 4])
    except (binascii.Error, ValueError):
        return None
    text = decoded.decode("utf-8", "replace")
    # Both markers are written by every SonicOS version seen here, in the first
    # record; without one of them this is some other base64 payload.
    if "checksumVersion=" not in text[:512] and "buildNum=" not in text[:512]:
        return None
    settings: dict[str, str] = {}
    for item in text.split("&"):
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        settings[key] = urllib.parse.unquote(value)
    return settings or None


def looks_like_exp(data: bytes | str) -> bool:
    head = data[:512] if isinstance(data, bytes) else data[:512].encode("utf-8", "replace")
    stripped = bytes(byte for byte in head if not chr(byte).isspace())
    if len(stripped) < 32 or not re.fullmatch(rb"[A-Za-z0-9+/=]+", stripped):
        return False
    return decode_exp(head) is not None


class _Records:
    """Index ``key_<n>`` families so a record can be read as a row."""

    def __init__(self, settings: dict[str, str]) -> None:
        self.settings = settings
        self.sizes: dict[str, int] = {}
        for key in settings:
            match = re.fullmatch(r"(.+?)_(\d+)", key)
            if match:
                family, index = match.group(1), int(match.group(2))
                self.sizes[family] = max(self.sizes.get(family, -1), index)

    def count(self, family: str) -> int:
        return self.sizes.get(family, -1) + 1

    def get(self, family: str, index: int, default: str = "") -> str:
        return self.settings.get(f"{family}_{index}", default).strip()

    def value(self, key: str, default: str = "") -> str:
        return self.settings.get(key, default).strip()

    def flag(self, key: str) -> bool:
        return self.value(key).lower() in {"on", "1", "yes", "enable", "enabled"}


def _network(address: str, mask: str) -> str | None:
    if not address or address in {"0.0.0.0", "::"}:
        return None
    if not mask or mask == "0.0.0.0":
        return address
    try:
        return str(ipaddress.ip_interface(f"{address}/{mask}").with_prefixlen)
    except ValueError:
        return f"{address} {mask}"


def _address_value(records: _Records, index: int) -> str:
    kind = _ADDRESS_KINDS.get(records.get("addrObjType", index), "")
    first = records.get("addrObjIp1", index)
    second = records.get("addrObjIp2", index)
    if kind == "host":
        return first or "Address not extracted"
    if kind == "range":
        return f"{first}-{second}" if second and second != first else first
    if kind == "network":
        return _network(first, second) or first or "Address not extracted"
    # A group's own address fields are zero; its members are a separate family.
    return "Resolved at run time (address group)"


def _policies(records: _Records) -> list[SecurityPolicy]:
    policies: list[SecurityPolicy] = []
    for index in range(records.count("policyName")):
        source_zone = records.get("policySrcZone", index)
        destination_zone = records.get("policyDstZone", index)
        name = records.get("policyName", index)
        action = records.get("policyAction", index)
        if not name:
            # SonicOS writes its implicit per-zone-pair and management rules
            # with no name.  They are still enforced, and an implicit
            # "allow HTTPS Management from any" is exactly the kind of rule a
            # review must see, so they are kept and labelled for what they are.
            subject = records.get("policyDstSvc", index) or "any service"
            name = f"{source_zone or 'any'}->{destination_zone or 'any'} implicit ({subject})"
        sources = [value for value in [records.get("policySrcNet", index)] if value] or ["any"]
        destinations = [value for value in [records.get("policyDstNet", index)] if value] or ["any"]
        services = [value for value in [records.get("policyDstSvc", index)] if value] or ["any"]
        policies.append(
            SecurityPolicy(
                id=f"sonicwall-policy-{index}",
                name=name,
                sources=sources,
                destinations=destinations,
                services=services,
                source_zones=[source_zone] if source_zone else [],
                destination_zones=[destination_zone] if destination_zone else [],
                action=_ACTIONS.get(action, "deny"),
                logging_enabled=records.get("policyLog", index) == "1",
                disabled=records.get("policyEnabled", index) == "0",
                sequence=index + 1,
                rulebase_name=f"{source_zone or 'any'}->{destination_zone or 'any'}",
                raw=(
                    f"access rule {name}: from {source_zone or 'any'} to {destination_zone or 'any'}, "
                    f"source {sources[0]}, destination {destinations[0]}, service {services[0]}, "
                    f"action {_ACTION_WORDS.get(action, action)}"
                ),
            )
        )
    return policies


def _nat_policies(records: _Records) -> list[NatPolicy]:
    policies: list[NatPolicy] = []
    for index in range(records.count("natPolicyOrigSrc")):
        name = records.get("natPolicyName", index) or records.get("natPolicyComment", index)
        original_source = records.get("natPolicyOrigSrc", index)
        translated_source = records.get("natPolicyTransSrc", index)
        original_destination = records.get("natPolicyOrigDst", index)
        translated_destination = records.get("natPolicyTransDst", index)
        if not any((original_source, translated_source, original_destination, translated_destination)):
            continue
        policies.append(
            NatPolicy(
                id=f"sonicwall-nat-{index}",
                name=name or f"NAT policy {index + 1}",
                source=original_source or None,
                destination=original_destination or None,
                translated_source=translated_source or None,
                translated_destination=translated_destination or None,
            )
        )
    return policies


def _object_groups(records: _Records) -> list[ObjectGroup]:
    groups: dict[tuple[str, str], ObjectGroup] = {}
    for member_family, group_family, kind in (
        ("addro_atomToGrp", "addro_grpToGrp", "address"),
        ("so_atomToGrp", "so_grpToGrp", "service"),
    ):
        for index in range(records.count(member_family)):
            member = records.get(member_family, index)
            group_name = records.get(group_family, index)
            if not group_name:
                continue
            group = groups.setdefault((group_name, kind), ObjectGroup(name=group_name, kind=kind))
            if member and member not in group.members:
                group.members.append(member)
    return list(groups.values())


def _interfaces(records: _Records) -> list[Interface]:
    interfaces: list[Interface] = []
    for index in range(records.count("iface_name")):
        name = records.get("iface_name", index)
        if not name:
            continue
        address = _network(
            records.get("iface_lan_ip", index), records.get("iface_lan_mask", index)
        ) or _network(records.get("iface_static_ip", index), records.get("iface_static_mask", index))
        services = [
            service
            for element, service in _INTERFACE_MANAGEMENT.items()
            if records.get(f"iface_{element}_mgmt", index) == "1"
        ]
        vlan = records.get("iface_vlan_tag", index)
        parent = records.get("iface_vlan_parent", index)
        interfaces.append(
            Interface(
                name=name,
                ip_address=address,
                network_prefixes=[address] if address else [],
                management_services=sorted(services),
                interface_type="vlan" if vlan and vlan != "0" else "physical",
                vlan_id=int(vlan) if vlan.isdigit() and vlan != "0" else None,
                parent_interface=parent if parent and parent != "-1" else None,
                configured=bool(address),
            )
        )
    return interfaces


def _zones(records: _Records) -> list[NetworkZone]:
    zones: list[NetworkZone] = []
    for index in range(records.count("zoneObjId")):
        name = records.get("zoneObjId", index)
        if not name:
            continue
        zones.append(
            NetworkZone(
                name=name,
                zone_type="security-zone",
                # Intra-zone communication permitted is the security-relevant
                # setting on a SonicWall zone.
                admin_services=["intra-zone allow" if records.get("zoneObjIntraZoneCom", index) == "1" else "intra-zone deny"],
            )
        )
    return zones


def _local_users(records: _Records) -> list[LocalUser]:
    users: list[LocalUser] = []
    for index in range(records.count("userObjId")):
        name = records.get("userObjId", index)
        if not name:
            continue
        secret = records.get("userObjCryptPass", index)
        users.append(
            LocalUser(
                name=name,
                privilege=records.get("userObjPrivMask", index) or None,
                password_set=bool(secret),
                # The export carries the stored secret, so the file itself is a
                # credential store and says so.
                credentials_exported=bool(secret),
                authentication="local",
            )
        )
    return users


def build_model(settings: dict[str, str], raw_hash: str) -> CommonFirewallModel:
    records = _Records(settings)
    interfaces = _interfaces(records)
    addresses: list[AddressObject] = []
    for index in range(records.count("addrObjId")):
        name = records.get("addrObjId", index)
        if name and _ADDRESS_KINDS.get(records.get("addrObjType", index)) != "group":
            addresses.append(AddressObject(name=name, value=_address_value(records, index)))
    for index in range(records.count("addrObjFqdnId")):
        name = records.get("addrObjFqdnId", index)
        if name:
            addresses.append(
                AddressObject(name=name, value=records.get("addrObjFqdn", index) or name)
            )

    services: list[ServiceObject] = []
    for index in range(records.count("svcObjId")):
        name = records.get("svcObjId", index)
        if not name or records.get("svcObjType", index) == "2":
            continue
        protocol = records.get("svcObjIpType", index)
        start = records.get("svcObjPort1", index)
        end = records.get("svcObjPort2", index)
        port = start if start == end or not end else f"{start}-{end}"
        services.append(
            ServiceObject(
                name=name,
                protocol={"6": "tcp", "17": "udp", "1": "icmp"}.get(protocol, protocol or "unknown"),
                port=port or None,
            )
        )

    syslog = [
        value
        for value in (records.value("syslogServerName"), records.value("syslogStandbyServerName"))
        if value
    ]
    snmp_hosts = [records.value(f"snmp_HostIP{slot}") for slot in range(4)]
    community = records.value("snmp_GetCommunity")
    policies = _policies(records)
    model = CommonFirewallModel(
        vendor=FirewallVendor.SONICWALL,
        raw_config_hash=raw_hash,
        device_name=records.value("firewallName") or None,
        device_type=f"SonicWall {records.value('shortProdName')}".strip(),
        os_name="SonicOS",
        os_version=records.value("buildNum") or None,
        context_name=records.value("firewallName") or None,
        context_type="device",
        interfaces=interfaces,
        zones=sorted({zone.name for zone in _zones(records)}),
        zone_details=_zones(records),
        address_objects=addresses,
        object_groups=_object_groups(records),
        service_objects=services,
        security_policies=policies,
        nat_policies=_nat_policies(records),
        routes=_routes(records),
        local_users=_local_users(records),
        management_services=sorted(
            {service for interface in interfaces for service in interface.management_services}
        ),
        management_access=_management_access(policies),
        system_settings=SystemSettings(
            hostname=records.value("firewallName") or None,
            admin_timeout_minutes=int(records.value("adminLoginTimeout"))
            if records.value("adminLoginTimeout").isdigit()
            else None,
            pre_login_banner=records.value("userPolicyBannerText") or None,
            pre_login_banner_enabled=records.flag("userPolicyBannerEnable"),
            password_policy_settings=_password_policy(records),
        ),
        snmp=SnmpSettings(
            enabled=records.flag("snmp_Enable"),
            versions=["v3"] if records.value("Snmp_v3_EngineId") else (["v2c"] if community else []),
            communities=[community] if community else [],
            access_lists=[host for host in snmp_hosts if host],
        ),
        ntp=_ntp(records),
        aaa=AaaSettings(
            radius_servers=_radius_servers(records),
            authentication_methods=["local"] if records.count("userObjId") else [],
        ),
        logging=LoggingSettings(enabled=bool(syslog), destinations=syslog),
        vpn_configuration=_vpn(records),
    )
    return model


#: The services SonicOS creates for appliance management.  An access rule to
#: one of them is how SonicOS 6.5 states who may manage the device: there is
#: no separate trusted-host list.
_MANAGEMENT_SERVICES = {"https management", "http management", "ssh management"}


def _management_access(policies: list[SecurityPolicy]) -> ManagementAccess:
    """Who may reach the management services, read from the management rules.

    The source list used to be the SNMP trap/host addresses
    (``snmp_HostIP<n>``), which say where SNMP may come from and nothing about
    HTTPS or SSH administration -- so a device managed from anywhere could look
    restricted to two monitoring hosts.  The enabled allow rules whose service
    is a management service are what the device enforces; an empty source on
    one of them is ``any``.
    """
    sources: set[str] = set()
    for policy in policies:
        if policy.disabled or policy.action != "allow":
            continue
        if not any(service.lower() in _MANAGEMENT_SERVICES for service in policy.services):
            continue
        sources.update(policy.sources or ["any"])
    return ManagementAccess(allowed_sources=sorted(sources))


def _password_policy(records: _Records) -> PasswordPolicy:
    """Administrator password rules from the global settings.

    ``minPasswordLength``, ``passwordUniqueNum`` (history) and
    ``passwordUpdtPeriod`` (days before a change is forced, ``0`` = never) are
    plain values.  ``passwordComplexity`` is the GUI's "enforce password
    complexity" choice (``0`` none, ``1`` alphabetic and numeric, ``2``
    alphabetic, numeric and symbolic).  At ``0`` the per-class
    counts (``pwdUpperCaseNum``, ``pwdLowerCaseNum``, ``pwdDigitalNum``,
    ``pwdSymbolicNum``) are then not enforced, whatever they hold.  Lockout
    applies only while ``loginFailLockoutEnable`` is on, after
    ``loginFailMaxRate`` failures.
    """
    def number(key: str) -> int | None:
        value = records.value(key)
        return int(value) if value.isdigit() else None

    length = number("minPasswordLength")
    if length is None and not records.value("passwordComplexity"):
        return PasswordPolicy()
    complexity = records.value("passwordComplexity")
    classes = {
        "minimum_uppercase": "pwdUpperCaseNum",
        "minimum_lowercase": "pwdLowerCaseNum",
        "minimum_numbers": "pwdDigitalNum",
        "minimum_special": "pwdSymbolicNum",
    }
    counts = {field: (0 if complexity == "0" else number(key)) for field, key in classes.items()}
    if complexity == "1":
        # "Alphabetic and numeric": whether the symbol count still applies at
        # this level is not something the export settles, so it is left to the
        # assessor rather than read either way.
        counts["minimum_special"] = None
    expiry = number("passwordUpdtPeriod")
    return PasswordPolicy(
        exported=True,
        minimum_length=length,
        history_count=number("passwordUniqueNum"),
        expiry_days=expiry if expiry else None,
        lockout_threshold=number("loginFailMaxRate") if records.flag("loginFailLockoutEnable") else None,
        **counts,
    )


def _routes(records: _Records) -> list[Route]:
    routes: list[Route] = []
    for family in ("pbrObjDst", "routePolicyDst"):
        for index in range(records.count(family)):
            destination = records.get(family, index)
            if not destination:
                continue
            routes.append(
                Route(
                    destination=destination,
                    gateway=records.get(family.replace("Dst", "Gw"), index) or None,
                    interface=records.get(family.replace("Dst", "Iface"), index) or None,
                )
            )
    return routes


def _ntp(records: _Records) -> NtpSettings:
    """Time sources and whether each one binds an authentication key.

    SonicOS writes the server addresses as ``addCustomNTPServer_<n>`` and the
    key binding as ``NTPServerAuthType_<n>`` (``0`` = none).  Naming only the
    address left ``server_authentication_exported`` unset, and ``FRR-NTP-002``
    returns early without it -- so the control could not fire on any SonicWall,
    which is eight devices in the intake batch.
    """
    servers: list[str] = []
    authenticated: list[str] = []
    count = max(records.count("addCustomNTPServer"), records.count("NTPServerAuthType"))
    for index in range(count):
        address = records.get("addCustomNTPServer", index)
        if not address or address in {"0.0.0.0", "::"}:
            continue
        servers.append(address)
        if records.get("NTPServerAuthType", index) not in {"", "0"}:
            authenticated.append(address)
    return NtpSettings(
        enabled=records.flag("ntp_useNtp"),
        servers=sorted(set(servers)),
        authentication_enabled=bool(authenticated),
        authenticated_servers=sorted(set(authenticated)),
        server_authentication_exported=bool(servers),
    )


def _radius_servers(records: _Records) -> list[str]:
    servers = [records.get("radiusServerName", index) for index in range(records.count("radiusServerName"))]
    servers += [records.value(f"Radius_Server{slot}") for slot in range(1, 5)]
    return sorted({server for server in servers if server})


def _vpn(records: _Records) -> list[VpnConfiguration]:
    tunnels: list[VpnConfiguration] = []
    for family in ("vpnPolicyName", "spdName"):
        for index in range(records.count(family)):
            name = records.get(family, index)
            if not name:
                continue
            tunnels.append(
                VpnConfiguration(
                    name=name,
                    enabled=records.get(family.replace("Name", "Enable"), index) != "0",
                    peer=records.get("vpnPolicyGateway", index) or None,
                )
            )
    return tunnels
