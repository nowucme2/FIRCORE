from enum import StrEnum

from pydantic import BaseModel, Field


class FirewallVendor(StrEnum):
    CISCO_ASA = "cisco_asa"
    CISCO_IOS = "cisco_ios"
    CISCO_FIREPOWER = "cisco_firepower"
    FORTINET = "fortinet_fortigate"
    PALO_ALTO = "palo_alto_networks"
    CHECK_POINT = "check_point"
    JUNIPER_SRX = "juniper_srx"
    SOPHOS = "sophos_firewall"
    SONICWALL = "sonicwall"
    PFSENSE = "pfsense"
    OPNSENSE = "opnsense"
    #: Switch and router platforms (2026-12-10).  ``JUNIPER_JUNOS`` is Junos on
    #: EX switches and MX/ACX routers; an SRX stays ``JUNIPER_SRX``.  ``ARUBA``
    #: covers ArubaOS-Switch (HPE ProCurve) and AOS-CX.
    ARISTA_EOS = "arista_eos"
    HUAWEI_VRP = "huawei_vrp"
    ARUBA = "aruba_switch"
    JUNIPER_JUNOS = "juniper_junos"
    UNKNOWN = "unknown"


#: ``os_name`` of an FTD running-config. FTD speaks ASA syntax, so the ASA
#: parser reads it and the vendor stays ``cisco_asa`` for the checks, but its
#: firmware is numbered on its own train (7.4.2.1) with its own advisories.
FTD_OS_NAME = "Cisco Firepower Threat Defense"


def is_ftd(device_type: str | None) -> bool:
    """Whether an export read by the ASA parser came from an FTD device."""
    return device_type == FTD_OS_NAME


class Interface(BaseModel):
    name: str
    zone: str | None = None
    ip_address: str | None = None
    enabled: bool = True
    management_services: list[str] = Field(default_factory=list)
    parent_interface: str | None = None
    interface_type: str | None = None
    vlan_id: int | None = None
    vrf: str | None = None
    network_prefixes: list[str] = Field(default_factory=list)
    #: Layer-2 switch port attributes.  ``bpdu_guard_enabled`` records the
    #: effective state, so a global ``spanning-tree portfast edge bpduguard
    #: default`` counts for every edge port rather than only the ports that
    #: repeat the command.
    switchport_mode: str | None = None
    negotiation_disabled: bool = False
    portfast_enabled: bool = False
    bpdu_guard_enabled: bool = False
    port_security_enabled: bool = False
    #: ``spanning-tree guard root`` on this port.  Root guard is configured per
    #: interface with no device-wide default, so the device-scope check reads
    #: these flags rather than a global setting.
    root_guard_enabled: bool = False
    #: ``True`` once the interface block carried any setting at all.  An empty
    #: ``interface EthernetX/Y`` block on a switch is an unconfigured port, not
    #: a layer-3 interface missing its address.
    configured: bool = True


class AddressObject(BaseModel):
    name: str
    value: str


class ServiceObject(BaseModel):
    name: str
    protocol: str
    port: str | None = None
    #: Every protocol/port the object opens, where it opens more than
    #: ``protocol``/``port`` can say -- ``tcp/2049``, ``udp/53``, ``tcp/80-81``.
    #: A FortiOS object with ``set tcp-portrange 2049`` was read as
    #: ``tcp/udp/2049``, the same as one with ``set udp-portrange 2049``, so a
    #: TCP-only rule read as covering UDP; and only the first of several ranges
    #: was kept.  Empty where ``protocol``/``port`` is the whole story.
    entries: list[str] = Field(default_factory=list)


class ObjectGroup(BaseModel):
    name: str
    members: list[str] = Field(default_factory=list)
    #: ``address`` or ``service`` where the platform keeps the two in separate
    #: namespaces, ``None`` where it does not or the form does not say.  A real
    #: FortiGate export defines an address group and a service group both named
    #: ``Zabbix``; without this they are one entry and a rule naming the service
    #: group resolves to the address group's members.
    kind: str | None = None


class PolicyInspection(BaseModel):
    """The security processing a rule applies to the traffic it permits.

    A rule is not just an allow/deny decision. Two rules permitting the same
    flow are materially different if one decrypts and scans it and the other
    passes it through untouched, and the configuration says which. Reporting
    only what a rule permits leaves the reader unable to tell those apart.

    Every field is ``None`` when the platform does not state it, which is not
    the same as the feature being off.
    """

    #: Security profiles are applied at all (FortiOS ``utm-status``).
    enabled: bool | None = None
    #: How TLS is handled: ``deep`` decrypts, ``certificate`` reads only the
    #: certificate and SNI, ``none`` does neither. With ``certificate`` an IPS
    #: or AV profile cannot see inside an encrypted session at all.
    tls_inspection: str | None = None
    intrusion_prevention: str | None = None
    antivirus: str | None = None
    web_filter: str | None = None
    dns_filter: str | None = None
    application_control: str | None = None
    data_loss_prevention: str | None = None
    #: ``flow`` or ``proxy`` on FortiOS. Proxy mode supports inspection the
    #: flow engine cannot do.
    mode: str | None = None
    #: Source NAT applied to the permitted traffic. ``False`` means the
    #: destination sees the original address, which is what an audit trail
    #: needs.
    source_nat: bool | None = None
    #: The rule stops applying on a date the configuration names.
    expires: bool | None = None
    #: Free-text the operator attached -- commonly a change reference.
    comment: str | None = None


class RuleUsage(BaseModel):
    """How often the device matched this rule, from a hit-count export.

    A configuration never records this: it comes from a second file the
    consultant collects from the live device (``show access-list``, ``show
    rule-hit-count``, ``diagnose firewall iprope show``...).  A count means
    nothing without the period it covers -- counters reset on reboot, failover
    and ``clear`` -- so the period and how it was established travel with it.
    """

    hits: int
    #: ISO-8601 dates as the export states them, where it does.
    last_hit: str | None = None
    first_hit: str | None = None
    #: When this rule's counter started: its last reset or creation (PAN-OS),
    #: the device's boot time (uptime), or the date the consultant entered.
    counter_since: str | None = None
    #: Days the counter covers, up to the time the export was taken.
    window_days: int | None = None
    #: How ``window_days`` was established, in words for the evidence.
    window_basis: str | None = None
    #: The usage row as the export printed it.
    source_line: str | None = None
    #: How the row was tied to the rule: ``uid``, ``name``, ``acl text``, ``id``.
    matched_by: str | None = None


class RuleUsageSummary(BaseModel):
    """What the supplied rule-usage export covered, for one context."""

    source_format: str
    source_filename: str | None = None
    #: When the export was taken (ISO), and what said so.
    captured_at: str | None = None
    captured_basis: str | None = None
    #: The device-wide counter period, where one applies to every rule.
    window_days: int | None = None
    window_basis: str | None = None
    rows: int = 0
    matched_rows: int = 0
    matched_rules: int = 0
    #: Rules in this context that no usage row named.
    rules_without_data: int = 0
    #: Usage rows that named no rule in the configuration (sample).
    unmatched_rows: list[str] = Field(default_factory=list)
    unmatched_count: int = 0
    zero_hit_rules: int = 0
    notes: list[str] = Field(default_factory=list)


class SecurityPolicy(BaseModel):
    id: str
    name: str
    source_zones: list[str] = Field(default_factory=list)
    destination_zones: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    destinations: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    action: str
    logging_enabled: bool = False
    disabled: bool = False
    raw: str | None = None
    rulebase_name: str | None = None
    #: ``True`` when the rulebase name was synthesised for grouping (a zone
    #: pair, say) rather than naming a rule list the device evaluates
    #: independently.  Checks about rulebase structure must not treat a
    #: synthesised group as a separate rulebase.
    rulebase_derived: bool = False
    sequence: int | None = None
    #: The identity the device's own manager gives the rule an administrator
    #: wrote.  A manager expands one written rule into many config entries --
    #: an ASA ``rule-id`` covers up to 95 ACEs -- so a control that reports a
    #: property of the rule must report it once per ``rule_uid``, not once per
    #: entry.  ``None`` where one entry is one rule, which is the usual case.
    rule_uid: str | None = None
    #: ``False`` when the policy list this entry belongs to is not bound to a
    #: traffic path, so the device never evaluates it against traffic.  A
    #: route-map match list parses as a policy but filters routes, not packets,
    #: and controls about traffic handling do not apply to it.
    enforced: bool = True
    #: ``False`` when the export cannot show whether logging is on, because the
    #: setting lives in a central manager rather than in this file.  The
    #: absence of a logging keyword is then not evidence that logging is off,
    #: and the control must say it could not verify rather than that it failed.
    logging_observable: bool = True
    attached_interface: str | None = None
    direction: str | None = None
    vrf: str | None = None
    #: The ports traffic must come *from*, where the entry states them (Cisco
    #: `permit udp any eq 3544 any`).  Empty means any source port.  Not a
    #: service: a rule matching source port 3544 is narrower than one that
    #: does not, and without this two entries with opposite port directions
    #: read as one shadowing the other.
    source_ports: list[str] = Field(default_factory=list)
    #: The user or group the rule additionally matches on, where the vendor
    #: supports identity-based rules (Sophos ``MatchIdentity``, FortiOS
    #: ``set groups``, PAN-OS ``source-user``).  A rule that names no address
    #: reads as "any to any", which is true of the addresses and misleading
    #: about the rule: an identity rule applies only to members who have
    #: authenticated.  The evidence states them so the reader is not told the
    #: rule is broader than it is.
    matched_identities: list[str] = Field(default_factory=list)
    #: Applications, application categories and URL categories the rule
    #: additionally matches on (FortiOS NGFW policy-based ``set application``,
    #: ``set app-category``, ``set url-category``; PAN-OS ``application``).
    #: Empty means every application.  Two rules with the same addresses and
    #: ports but different applications match different traffic, so without
    #: this a rule for one application read as shadowed by a rule above it for
    #: another.
    applications: list[str] = Field(default_factory=list)
    #: The schedule the rule is active in; ``None`` or ``always`` is all the
    #: time.  A rule active only in a window does not cover a later rule that is
    #: always active.
    schedule: str | None = None
    #: Where the device evaluates the rule, where that differs from
    #: ``sequence``.  A FortiGate policy id is a handle, not a position: rules
    #: are evaluated in the order listed, and on a 1,434-rule export 560 of them
    #: sat out of id order -- so sorting on the id reversed "earlier" and
    #: "later" for shadowing and picked the wrong last rule.  ``sequence`` stays
    #: the id, which is what the export and the proof lookup name.
    evaluation_order: int | None = None
    #: 1-based place in its rulebase in the order the device evaluates rules
    #: (set by ``assign_positions``).  This, not ``sequence``, is what "#N" means
    #: everywhere the tool prints a rule: on FortiGate ``sequence`` is the
    #: policy id, and ``#21`` above ``#19`` read as a contradiction.
    position: int | None = None
    inspection: PolicyInspection = Field(default_factory=PolicyInspection)
    #: The operator's own note on the rule (FortiOS `comments`, PAN-OS
    #: `<description>`, ASA `remark`): where a rule's business reason is kept.
    #: ``None`` where the platform's export has nowhere to put one.
    description: str | None = None
    #: Hit count and last use, where a rule-usage export was supplied.
    usage: RuleUsage | None = None

    def order_key(self) -> tuple[bool, int]:
        """Sort key for the order the device evaluates rules in."""
        position = self.evaluation_order if self.evaluation_order is not None else self.sequence
        return (position is None, position or 0)


class ScheduleObject(BaseModel):
    """A named time window a rule can be limited to."""

    name: str
    #: ``onetime`` (a start and end date), ``recurring`` (days and hours) or ``group``.
    kind: str = "recurring"
    #: ``YYYY-MM-DD HH:MM`` as the export states them (onetime only).
    start: str | None = None
    end: str | None = None
    days: list[str] = Field(default_factory=list)
    members: list[str] = Field(default_factory=list)


class NatPolicy(BaseModel):
    id: str
    name: str
    source: str | None = None
    destination: str | None = None
    translated_source: str | None = None
    translated_destination: str | None = None
    #: The security policy this translation is attached to, where the vendor
    #: states it (SFOS ``LinkedFirewallrule``).  A NAT rule that names its rule
    #: is not orphaned, even when address matching cannot correlate the two.
    linked_policy_name: str | None = None


class VpnConfiguration(BaseModel):
    name: str
    enabled: bool = True
    peer: str | None = None


class Route(BaseModel):
    destination: str
    #: ``None`` where the platform states no next-hop address.  A FortiOS
    #: route bound to a tunnel or point-to-point interface, and a blackhole
    #: route, carry a device and no gateway; requiring one dropped them from
    #: the table entirely, which understated the route count and hid the
    #: VPN-routed destinations from every route-based check.
    gateway: str | None = None
    interface: str | None = None


class LoggingSettings(BaseModel):
    enabled: bool = False
    destinations: list[str] = Field(default_factory=list)
    #: Event types the device records traffic with, which it has been told not
    #: to emit.  A device can have logging switched on and a collector
    #: configured, and still record no traffic at all, because suppression is
    #: configured separately from the destination -- an ASA writes it as `no
    #: logging message 302013`.  Each entry is the vendor's own identifier.
    suppressed_traffic_events: list[str] = Field(default_factory=list)
    #: Name resolution left enabled on an infrastructure device.  Recorded here
    #: because it is a device service, not a logging setting, and there is no
    #: better home until a services model exists.
    dns_lookup_enabled: bool | None = None


class PasswordPolicy(BaseModel):
    """What the export states about how administrator passwords must be formed.

    Every field is ``None`` when the export does not state it.  That is not the
    same as zero: FortiOS writing ``set min-number 0`` is a device that requires
    no digits, while an export with no ``config system password-policy`` block
    at all is a device whose policy this file cannot settle.  The first is a
    finding, the second is a question for the assessor, and a check that reads
    silence as zero turns every quiet export into a false positive.

    ``exported`` records which of those two situations applies.
    """

    #: ``True`` when the export carries a password-policy block at all.
    exported: bool = False
    #: ``True``/``False`` when the platform can switch the policy off wholesale
    #: -- FortiOS ``set status disable``, PAN-OS ``<enabled>no</enabled>``.
    enabled: bool | None = None
    minimum_length: int | None = None
    #: How many characters of each class a password must contain.  ``0`` means
    #: the class is explicitly not required.
    minimum_uppercase: int | None = None
    minimum_lowercase: int | None = None
    minimum_numbers: int | None = None
    minimum_special: int | None = None
    #: How many previous passwords may not be reused.
    history_count: int | None = None
    #: Failed attempts before the account locks.
    lockout_threshold: int | None = None
    expiry_days: int | None = None
    expiry_warning_days: int | None = None


class SystemSettings(BaseModel):
    hostname: str | None = None
    #: Administrator password formation rules, as the export states them.
    password_policy_settings: PasswordPolicy = Field(default_factory=PasswordPolicy)
    admin_timeout_minutes: int | None = None
    password_policy: str | None = None
    password_expiry_days: int | None = None
    #: Days of warning an administrator is given before a password expires.
    #: ``None`` means the export did not state it, which is not the same as
    #: zero: a check must not read silence as "no warning is configured".
    password_expiry_warning_days: int | None = None
    #: ``False`` when the appliance is configured never to log an idle
    #: administrator out.  ``None`` when the export does not say.
    admin_session_logout_enabled: bool | None = None
    #: The banner text or the statement that configures it. ``None`` means the
    #: export does not carry one, which includes the case where the platform
    #: names the banner only to switch it off.
    pre_login_banner: str | None = None
    post_login_banner: str | None = None
    #: ``True`` enabled, ``False`` explicitly switched off, ``None`` not stated.
    #: FortiOS writes ``set post-login-banner disable``, and storing that line
    #: as the banner made a disabled banner read as a configured one -- so the
    #: "banner not confirmed" control could never fire on a FortiGate.
    pre_login_banner_enabled: bool | None = None
    post_login_banner_enabled: bool | None = None
    #: Administrative lines (``line console``, ``line vty 0 4``) that configure
    #: no idle timeout.  Held per line because a device commonly sets one on
    #: ``vty`` and forgets ``console``: a single device-wide
    #: ``admin_timeout_minutes`` reads that device as compliant.
    admin_lines_without_timeout: list[str] = Field(default_factory=list)


class Layer2Settings(BaseModel):
    """Device-wide spanning-tree and switching defaults."""

    portfast_default: bool = False
    bpdu_guard_default: bool = False
    bpdu_filter_default: bool = False
    #: ``spanning-tree loopguard default``.  Unlike BPDU guard there is no
    #: per-port form in common use, so the device-wide setting is the whole
    #: state.
    loop_guard_default: bool = False
    #: ``True`` when the export is from a platform that runs spanning tree at
    #: all.  A firewall has no STP, so the STP checks stay silent rather than
    #: reporting every appliance as missing guards it cannot configure.
    spanning_tree_capable: bool = False


class NetworkZone(BaseModel):
    """A named zone and the appliance services reachable from it."""

    name: str
    zone_type: str | None = None
    admin_services: list[str] = Field(default_factory=list)
    other_services: list[str] = Field(default_factory=list)

    @property
    def is_untrusted(self) -> bool:
        return (self.zone_type or "").upper() in {"WAN", "DMZ", "VPN", "WIFI"}

    @property
    def is_internet_facing(self) -> bool:
        return (self.zone_type or "").upper() == "WAN"


class Certificate(BaseModel):
    name: str
    issuer: str | None = None
    expires_on: str | None = None


class HighAvailability(BaseModel):
    enabled: bool = False
    mode: str | None = None


class ManagementAccess(BaseModel):
    allowed_sources: list[str] = Field(default_factory=list)
    #: Sources permitted to administer the device that are broader than a
    #: single host.  Held separately because the finding is about the shape of
    #: the entry, not about the list being present.
    subnet_sources: list[str] = Field(default_factory=list)


class SnmpSettings(BaseModel):
    enabled: bool = False
    versions: list[str] = Field(default_factory=list)
    communities: list[str] = Field(default_factory=list)
    views: list[str] = Field(default_factory=list)
    access_lists: list[str] = Field(default_factory=list)
    #: v3 trap or inform targets that negotiate below ``priv``.  A v3 target at
    #: ``auth`` authenticates the message and sends it in clear text; at
    #: ``noauth`` it does neither.  Recorded as ``(target, level)``.
    v3_targets_without_privacy: list[str] = Field(default_factory=list)
    #: ``True`` when the device restricts the servers it will exchange
    #: configuration files with (``snmp-server tftp-server-list``).
    file_transfer_restricted: bool = False
    #: ``True`` only where the platform has an SNMP file-transfer restriction
    #: to read.  It is a Cisco construct; on a vendor without it the absence of
    #: a restriction is not a finding.
    file_transfer_control_exported: bool = False


class SyslogSettings(BaseModel):
    """Severity thresholds a device applies to its log destinations."""

    #: Per-destination severity, e.g. ``{"monitor": 6}``.  Cisco numbers run 0
    #: (emergency) to 7 (debug) and a destination logs everything at or below
    #: its number, so a *lower* number discards more.
    severities: dict[str, int] = Field(default_factory=dict)


class NtpSettings(BaseModel):
    enabled: bool = False
    servers: list[str] = Field(default_factory=list)
    authentication_enabled: bool = False
    #: Servers that bind an authentication key of their own.  Enabling
    #: authentication device-wide and defining a trusted key does nothing for a
    #: server that does not reference one, so the device-wide flag alone reads
    #: an unauthenticated time source as protected.
    authenticated_servers: list[str] = Field(default_factory=list)
    #: ``True`` only where a parser actually reads per-server key bindings.  A
    #: format nobody reads them from leaves ``authenticated_servers`` empty,
    #: and treating that as "no server is authenticated" would report every
    #: other vendor for a setting that was never examined -- the same mistake
    #: ``LocalUser.credentials_exported`` exists to prevent.
    server_authentication_exported: bool = False


class LocalUser(BaseModel):
    """A locally defined administrator or user account.

    ``password_set`` records only what the export shows. A vendor that omits
    credentials from an export leaves every account looking passwordless, so a
    parser sets ``credentials_exported`` to ``False`` for that format and the
    check stays silent rather than reporting the whole account list.
    """

    name: str
    authentication: str = "local"  # local | remote | certificate | key
    password_set: bool = False
    credentials_exported: bool = True
    privilege: str | None = None
    #: The algorithm the export names for the stored secret, normalised to a
    #: vendor-neutral token ("type5", "type7", "md5", "sha256", "bcrypt",
    #: "plaintext").  ``None`` means the export did not say, which a check must
    #: not read as "strong": silence and a known-weak algorithm are different
    #: findings.
    password_hash_type: str | None = None


class OspfSettings(BaseModel):
    """OSPF instances and the limits that bound their link-state database.

    Without a database limit a device accepts as many LSAs as a neighbour
    sends, so a misconfigured or hostile peer can exhaust its memory.
    """

    enabled: bool = False
    instances: list[str] = Field(default_factory=list)
    #: Maximum LSAs the device will actually hold. ``None`` means no limit is
    #: in force, which includes the case where one is written but the feature
    #: that applies it is switched off.
    lsa_limit: int | None = None
    #: The limit the configuration names, whether or not it is in force.
    #: FortiOS writes ``set database-overflow-max-lsas 10000`` alongside
    #: ``set database-overflow disable``: the number is there and enforces
    #: nothing, so reading it alone reports the control as met when it is not.
    lsa_limit_declared: int | None = None


class CentralAuthParameter(BaseModel):
    """One setting centralised administrator login depends on, as the export has it.

    A server list alone answered "is AAA configured" with a yes or no, and both
    were wrong on a real multi-VDOM FortiGate: the TACACS+ servers sit in the
    ``root`` VDOM and the admin account in ``config global``, so the global
    context saw no server and reported none, while a plain "yes" would have hidden
    that every TACACS+ login fell back to ``super_admin``.  Each parameter is
    therefore recorded on its own, with the line that sets it -- or, where it is
    missing, the line of the block it belongs in.
    """

    key: str
    label: str
    #: ``enabled`` | ``missing`` | ``weak``
    status: str
    #: Part of what makes central login work at all, as opposed to hardening it.
    required: bool
    detail: str
    #: The line that sets it, or for a missing setting the block to add it to.
    line_number: int | None = None
    line: str | None = None
    #: The block path, ``config user tacacs+ > edit "jlb-ise"``.
    context: str | None = None
    #: What to add or change, where the parameter is not met.
    hint: str | None = None


class AaaSettings(BaseModel):
    radius_servers: list[str] = Field(default_factory=list)
    tacacs_servers: list[str] = Field(default_factory=list)
    #: Directory servers the device authenticates administrators against.
    #: Kept apart from ``authentication_methods``, which also carries the
    #: names of authentication *profiles* -- a profile may be local-only, so
    #: its presence is not evidence of a centralised server.
    ldap_servers: list[str] = Field(default_factory=list)
    authentication_methods: list[str] = Field(default_factory=list)
    #: Parameter-by-parameter reading of centralised administrator login, where
    #: the parser can read it across the whole export.  Empty where it cannot,
    #: and the server lists above are all there is to go on.
    central_auth: list[CentralAuthParameter] = Field(default_factory=list)


class VpnCryptoSettings(BaseModel):
    ike_version: str | None = None
    phase1_encryption: str | None = None
    phase1_hash: str | None = None
    phase1_dh_group: str | None = None
    phase1_lifetime_seconds: int | None = None
    phase2_encryption: str | None = None
    phase2_hash: str | None = None
    phase2_dh_group: str | None = None
    pfs_enabled: bool | None = None
    tls_min_version: str | None = None
    split_tunnel_enabled: bool | None = None


class HardeningItem(BaseModel):
    """One hardening setting the export states, or the place it is missing.

    ``line_number``/``line`` are the export line the value was read from, or,
    for a setting that is absent, the declaration it belongs under (the
    interface, zone or protocol block) -- what a reader opens to see it.
    """

    subject: str
    detail: str
    line_number: int | None = None
    line: str | None = None
    #: What the title names, where that differs from ``subject`` (which keys
    #: the finding id and must stay stable across releases).
    label: str | None = None


class HardeningSettings(BaseModel):
    """Device-protection and management-plane settings, per vendor.

    Read from the raw export by ``parsers.hardening`` so the checks for them
    stay vendor-neutral. A list is empty both when the setting is fine and
    when the vendor is not read; the ``*_assessed`` flags say which.
    """

    #: Interface / zone names, as rules name them, that face the internet.
    internet_zones: list[str] = Field(default_factory=list)
    spoofing_assessed: bool = False
    #: Internet-facing interfaces that do not verify source addresses.
    spoofing: list[HardeningItem] = Field(default_factory=list)
    weak_admin_crypto: list[HardeningItem] = Field(default_factory=list)
    dos_assessed: bool = False
    #: Internet-facing interfaces or zones with no DoS / flood protection.
    dos: list[HardeningItem] = Field(default_factory=list)
    #: Routing adjacencies with no authentication.
    routing_auth: list[HardeningItem] = Field(default_factory=list)
    aaa_assessed: bool = False
    #: Missing command accounting / authorization while TACACS+ is in use.
    aaa_accounting: list[HardeningItem] = Field(default_factory=list)
    #: Zones that pass traffic between their own members unfiltered.
    intrazone: list[HardeningItem] = Field(default_factory=list)
    #: Vendor-specific hardening items (Tier 2), keyed by the control that
    #: reports them: ``{"FRR-VPN-004": [...]}``. A control whose key is absent
    #: was not assessed for this vendor; an empty list means it was and passed.
    vendor_items: dict[str, list[HardeningItem]] = Field(default_factory=dict)


class CommonFirewallModel(BaseModel):
    vendor: FirewallVendor
    raw_config_hash: str
    device_name: str | None = None
    device_type: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    context_name: str | None = None
    #: ``"device"`` when the export contains the appliance-wide configuration,
    #: ``"context-only"`` when it was taken from inside a single virtual context
    #: and therefore carries none of the device-global settings.
    export_scope: str = "device"
    zone_details: list[NetworkZone] = Field(default_factory=list)
    layer2: Layer2Settings = Field(default_factory=Layer2Settings)
    context_type: str | None = None
    parent_device_name: str | None = None
    is_virtual: bool = False
    interfaces: list[Interface] = Field(default_factory=list)
    zones: list[str] = Field(default_factory=list)
    address_objects: list[AddressObject] = Field(default_factory=list)
    service_objects: list[ServiceObject] = Field(default_factory=list)
    object_groups: list[ObjectGroup] = Field(default_factory=list)
    security_policies: list[SecurityPolicy] = Field(default_factory=list)
    schedules: list[ScheduleObject] = Field(default_factory=list)
    nat_policies: list[NatPolicy] = Field(default_factory=list)
    vpn_configuration: list[VpnConfiguration] = Field(default_factory=list)
    routes: list[Route] = Field(default_factory=list)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    management_services: list[str] = Field(default_factory=list)
    management_access: ManagementAccess = Field(default_factory=ManagementAccess)
    system_settings: SystemSettings = Field(default_factory=SystemSettings)
    snmp: SnmpSettings = Field(default_factory=SnmpSettings)
    ntp: NtpSettings = Field(default_factory=NtpSettings)
    syslog: SyslogSettings = Field(default_factory=SyslogSettings)
    #: Rule ids whose condition holds only because the platform default says
    #: so and the export never stated otherwise.  Held as ids plus the command
    #: that settles each, so a check can report the assertion as an assertion.
    platform_default_states: list[dict] = Field(default_factory=list)
    aaa: AaaSettings = Field(default_factory=AaaSettings)
    local_users: list[LocalUser] = Field(default_factory=list)
    ospf: OspfSettings = Field(default_factory=OspfSettings)
    vpn_crypto: VpnCryptoSettings = Field(default_factory=VpnCryptoSettings)
    certificates: list[Certificate] = Field(default_factory=list)
    high_availability: HighAvailability = Field(default_factory=HighAvailability)
    hardening: HardeningSettings = Field(default_factory=HardeningSettings)
    #: Present when a rule-usage (hit-count) export was supplied with the config.
    rule_usage: RuleUsageSummary | None = None


class ParsedFirewallInventory(BaseModel):
    vendor: FirewallVendor
    raw_config_hash: str
    device_name: str | None = None
    device_type: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    contexts: list[CommonFirewallModel] = Field(default_factory=list)

    @property
    def primary(self) -> CommonFirewallModel:
        if self.contexts:
            return self.contexts[0]
        return CommonFirewallModel(vendor=self.vendor, raw_config_hash=self.raw_config_hash)
