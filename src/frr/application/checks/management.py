"""Management plane: admin services, sessions, banners, time sources, export scope, HA."""

from frr.application.checks.base import DeterministicCheck, _join, service_statements
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


class InsecureManagementServiceCheck(DeterministicCheck):
    id = "FRR-MGMT-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        # Telnet and HTTP were the only cleartext services recognised.  A
        # Junos firewall in the supplied audit runs FTP, and finger and the
        # BSD r-services are equally cleartext, so the control missed a
        # condition a comparable assessor tool reports.
        insecure = sorted(
            {"telnet", "http", "ftp", "tftp", "finger", "rsh", "rlogin", "xnm-clear-text"}.intersection(
                {service.lower() for service in model.management_services}
            )
        )
        if not insecure:
            return []
        # The title said "(telnet or HTTP)" whatever was found, so a Junos
        # firewall running only FTP was reported under a title naming two
        # services it does not run.
        named = _join([service.upper() if service in {"http", "ftp", "rsh"} else service for service in insecure])
        return [
            self.finding(
                finding_id=self.id,
                title_values={"services": named},
                target_values={
                    "description": (
                        f"The appliance answers {named} on its management plane. "
                        + (
                            "The protocol carries "
                            if len(insecure) == 1
                            else "These protocols carry "
                        )
                        + "the administrator's credentials and everything the "
                        "session does without encryption, so anyone able to "
                        "observe the management network can read both and replay "
                        "the credential."
                    )
                },
                evidence=[
                    Evidence(
                        location="management_services",
                        detail=", ".join(insecure),
                        config_anchor=[
                            statement for service in insecure for statement in service_statements(service)
                        ],
                    )
                ],
            )
        ]


class MissingHighAvailabilityCheck(DeterministicCheck):
    id = "FRR-RESILIENCE-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        if model.high_availability.enabled:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="high_availability", detail="HA not detected")],
            )
        ]


class NoAdminTimeoutCheck(DeterministicCheck):
    """Report an administrative timeout that could not be read from the export.

    A timeout that *was* read but is longer than the baseline is a different,
    confirmable condition and is reported by :class:`LongAdminTimeoutCheck`.
    Keeping the two apart stops a known-but-weak value from being described to
    the assessor as unverifiable.
    """

    id = "FRR-ADMIN-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        if model.system_settings.admin_timeout_minutes is not None:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.admin_timeout_minutes",
                        detail="No admin timeout extracted",
                        config_anchor=['set admintimeout', 'console timeout', 'ssh timeout', 'exec-timeout'],
                    )
                ],
            )
        ]


class IncompleteExportScopeCheck(DeterministicCheck):
    """State plainly that device-global settings are absent from the file.

    A per-context export carries none of the appliance-wide configuration.
    Reporting each of those controls as "not confirmed" tells the assessor
    nothing about why, and treating the settings as absent would invent
    findings about a device the file does not describe.
    """

    id = "FRR-SCOPE-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or model.export_scope != "context-only":
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="export_scope",
                        detail="No device-wide configuration block is present in this export; "
                        "it was taken from inside a single virtual context.",
                    )
                ],
            )
        ]


class AdminAccessFromUntrustedZoneCheck(DeterministicCheck):
    """Report appliance administration reachable from a zone that is not trusted.

    Vendor hardening guidance puts administrative exposure first: the control
    plane should be reachable only from the management network.  A zone typed
    WAN is reported separately because internet-facing administration is a
    materially different risk from administration reachable within a DMZ.
    """

    id = "FRR-MGMT-007"
    internet_facing_id = "FRR-MGMT-006"
    also_emits = ("FRR-MGMT-006",)

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for zone in model.zone_details:
            if not zone.admin_services or not zone.is_untrusted:
                continue
            rule_id = self.internet_facing_id if zone.is_internet_facing else self.id
            rule = self.catalog.get(rule_id)
            if not rule.enabled:
                continue
            services = ", ".join(zone.admin_services)
            findings.append(
                Finding(
                    id=f"{rule_id}:{zone.name}",
                    title=rule.title.format(zone=zone.name),
                    severity=rule.severity,
                    description=rule.description,
                    evidence=[
                        Evidence(
                            location=f"zones.{zone.name}.admin_services",
                            detail=f"Zone '{zone.name}' is typed {zone.zone_type} and permits "
                            f"appliance administration over {services}.",
                        )
                    ],
                    benchmark_basis=rule.benchmarks,
                    compliance=rule.compliance,
                    references=rule.references,
                    device_name=model.device_name,
                    context_name=model.context_name,
                )
            )
        return findings


class AdminLineWithoutTimeoutCheck(DeterministicCheck):
    """Report an administrative line that never logs an idle session out.

    Separate from ``FRR-ADMIN-001``/``FRR-ADMIN-003``, which read one
    device-wide timeout.  A Cisco device configures a timeout per line, and the
    common defect is ``line vty`` carrying ``exec-timeout`` while ``line
    console`` carries none -- a device the device-wide check reports as
    compliant while an unattended console session stays authenticated
    indefinitely.
    """

    id = "FRR-ADMIN-005"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for line_name in model.system_settings.admin_lines_without_timeout:
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{line_name}",
                    evidence=[
                        Evidence(
                            location=f"system_settings.lines.{line_name}",
                            detail=f"'{line_name}' configures no idle timeout (exec-timeout / idle-timeout), so an idle "
                            "administrative session is never closed.",
                        )
                    ],
                    title_values={"line": line_name},
                )
            )
        return findings


class UnauthenticatedTimeSourceCheck(DeterministicCheck):
    """Report time sources that bind no authentication key.

    Distinct from a device-wide "NTP authentication is off" reading.  A device
    commonly enables ``ntp authenticate``, defines a trusted key and then omits
    ``key N`` from the server statements themselves, which leaves the clock
    trusting an unauthenticated source while every device-wide indicator says
    authentication is configured.  Time drives certificate validity, log
    correlation and key lifetimes, so a forged source is not a cosmetic issue.
    """

    id = "FRR-NTP-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.ntp.enabled or not model.ntp.servers:
            return []
        if not model.ntp.server_authentication_exported:
            return []
        unauthenticated = [
            server
            for server in model.ntp.servers
            if server not in model.ntp.authenticated_servers
        ]
        if not unauthenticated:
            return []
        detail = (
            f"{len(unauthenticated)} of {len(model.ntp.servers)} time source(s) bind no "
            f"authentication key: {', '.join(unauthenticated)}."
        )
        if model.ntp.authentication_enabled:
            detail += (
                "  Authentication is enabled device-wide and a trusted key is defined, "
                "so the omission is on the server statements themselves."
            )
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="ntp.authenticated_servers", detail=detail)],
            )
        ]


class AdminAccessFromSubnetCheck(DeterministicCheck):
    """Report administrative access permitted from a range rather than hosts.

    Only fires where the same list also names individual hosts: that mix is
    what shows the intent was per-host and that the range is an exception.  A
    list built entirely from ranges is a different decision and is covered by
    the management-access restriction control.
    """

    id = "FRR-MGMT-008"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.management_access.subnet_sources:
            return []
        host_entries = [
            source
            for source in model.management_access.allowed_sources
            if "/32" in source
        ]
        if not host_entries:
            return []
        ranges = ", ".join(model.management_access.subnet_sources)
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="management_access.subnet_sources",
                        detail=f"Administrative access is restricted to {len(host_entries)} "
                        f"individual host(s) and to the range(s) {ranges}.  Every address in "
                        "those ranges may attempt to administer the device.",
                    )
                ],
            )
        ]


class NameResolutionEnabledCheck(DeterministicCheck):
    """Report name resolution left enabled on an infrastructure device.

    A mistyped command is treated as a hostname and the device blocks while it
    queries DNS, and the resolver's answer decides where management traffic
    the device originates is sent.  Neither is wanted on a switch or router
    that is configured by address.
    """

    id = "FRR-SERVICE-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or model.logging.dns_lookup_enabled is not True:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="services.dns_lookup",
                        detail="'ip domain-lookup' is enabled; 'no ip domain-lookup' disables it.",
                    )
                ],
            )
        ]


class PlatformDefaultServiceCheck(DeterministicCheck):
    """Report a service the platform runs unless told otherwise.

    Ships **disabled** in the catalog.  Enabling it changes what a report
    claims: every finding it produces is an assertion about the device drawn
    from vendor documentation, not a reading of the file, and the evidence says
    so in those words.  ``evidence_basis`` routes them to manual validation, so
    they can never be counted as confirmed weaknesses.

    Written after a third-party report on `NXOS-SW-02` claimed "CDP Was
    Enabled" while its own evidence table listed CDP as ``Off`` on all 124
    interfaces of a config that mentions CDP nowhere.  An asserted default is
    worth reporting; an asserted default presented as an observation is how
    that contradiction happens.
    """

    id = "FRR-SERVICE-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for state in model.platform_default_states:
            if state.get("rule_id") != self.id or not state.get("asserted_from_default"):
                continue
            finding = self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="platform_defaults",
                        detail=f"The export does not mention this setting anywhere, so its "
                        f"state is the platform default for {model.os_name or 'this platform'}, "
                        f"which is enabled.  This is inferred from vendor documentation, not "
                        f"read from the file.  Confirm on the device with "
                        f"'{state.get('verify_command')}'.",
                    )
                ],
            )
            findings.append(finding.model_copy(update={"evidence_basis": "platform_default"}))
        return findings


class AdminSessionLogoutDisabledCheck(DeterministicCheck):
    id = "FRR-ADMIN-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        if model.system_settings.admin_session_logout_enabled is not False:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.admin_session_logout_enabled",
                        detail="Idle administrative sessions are configured never to be logged out.",
                        config_anchor=['set admin-console-timeout', 'set admintimeout',
                                       "<logoutsession>", "<idle-timeout>"],
                    )
                ],
            )
        ]


class LongAdminTimeoutCheck(DeterministicCheck):
    id = "FRR-ADMIN-003"
    scope = "device"
    baseline_minutes = 10

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        minutes = model.system_settings.admin_timeout_minutes
        if minutes is None or minutes <= self.baseline_minutes:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.admin_timeout_minutes",
                        detail=f"Configured administrative idle timeout is {minutes} minutes "
                        f"(baseline {self.baseline_minutes} minutes)",
                        config_anchor=['set admintimeout', 'console timeout', 'ssh timeout', 'exec-timeout'],
                    )
                ],
                title_values={"minutes": str(minutes)},
            )
        ]


class PostLoginBannerDisabledCheck(DeterministicCheck):
    id = "FRR-BANNER-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        # Explicitly switched off, which is a different finding from the
        # export simply not saying -- that is FRR-BANNER-001.
        if model.system_settings.post_login_banner_enabled is not False:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.post_login_banner",
                        detail="The post-login banner is present in the configuration and switched off.",
                        config_anchor=['set post-login-banner', 'banner exec', 'banner motd',
                                       "<logindisclaimer>", "<login-banner>"],
                    )
                ],
            )
        ]


class MissingSecureManagementCheck(DeterministicCheck):
    id = "FRR-MGMT-003"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        services = {service.lower() for service in model.management_services}
        if {"ssh", "https"}.intersection(services):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="management_services",
                        detail=", ".join(sorted(services)) or "No secure management service extracted",
                    )
                ],
            )
        ]


class InterfaceCleartextManagementCheck(DeterministicCheck):
    id = "FRR-MGMT-004"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            insecure = sorted({"http", "telnet"}.intersection({service.lower() for service in interface.management_services}))
            if insecure:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{interface.name}",
                        evidence=[
                            Evidence(
                                location=f"interfaces.{interface.name}.management_services",
                                detail=", ".join(insecure),
                                config_anchor=[
                                    statement
                                    for service in insecure
                                    for statement in service_statements(service)
                                ],
                            )
                        ],
                        target_values=self.interface_target(interface),
                    )
                )
        return findings


class CertificateExpiryNotExtractedCheck(DeterministicCheck):
    id = "FRR-CERT-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for certificate in model.certificates:
            if not certificate.expires_on:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{certificate.name}",
                        evidence=[Evidence(location=f"certificates.{certificate.name}.expires_on", detail="Expiry not extracted")],
                    )
                )
        return findings


class HostnameNotConfiguredCheck(DeterministicCheck):
    id = "FRR-ADMIN-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or model.system_settings.hostname or model.device_name:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="system_settings.hostname", detail="Hostname not extracted")],
            )
        ]


class ManagementAccessRestrictionCheck(DeterministicCheck):
    id = "FRR-MGMT-005"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        sources = model.management_access.allowed_sources
        if not sources:
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[Evidence(location="management_access.allowed_sources", detail="No management source restriction extracted")],
                )
            ]
        broad = {"any", "all", "0.0.0.0", "0.0.0.0/0", "::/0"}
        if any(source.lower() in broad for source in sources):
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[Evidence(location="management_access.allowed_sources", detail=", ".join(sources))],
                )
            ]
        return []


class BannerNotConfirmedCheck(DeterministicCheck):
    id = "FRR-BANNER-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        settings = model.system_settings
        missing = []
        # A banner the export switches off is reported by FRR-BANNER-002; this
        # control is about the export not saying either way.
        if not settings.pre_login_banner and settings.pre_login_banner_enabled is None:
            missing.append("pre-login banner")
        if not settings.post_login_banner and settings.post_login_banner_enabled is None:
            missing.append("post-login banner")
        if not missing:
            return []
        return [
            self.finding(
                finding_id=self.id,
                title_values={"missing": _join(missing)},
                evidence=[Evidence(location="system_settings.banner", detail=f"Missing or not extracted: {', '.join(missing)}")],
            )
        ]


class NtpConfigurationCheck(DeterministicCheck):
    """The gaps in this device's time synchronisation, named in the title.

    The control reports three separate conditions -- no NTP at all, a single
    source, and unauthenticated time -- and every one of them arrived under
    the fixed title "No time synchronisation configured".  A Palo Alto with
    ``<ntp-servers>`` naming 10.3.2.14 and 10.6.1.14 was reported as having no
    time synchronisation because its export does not state whether the servers
    are authenticated, which is a claim the configuration flatly contradicts
    and the first thing a consultant checking the evidence would reject.
    """

    id = "FRR-NTP-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        ntp = model.ntp
        count = len(ntp.servers)
        gaps: list[str] = []
        if not ntp.enabled or not count:
            gaps.append("no NTP server configured")
        elif count < 2:
            gaps.append(f"a single source ({ntp.servers[0]}), with no second server")
        if ntp.enabled and count and not ntp.authentication_enabled:
            gaps.append("authentication not confirmed")
        if not gaps:
            return []

        if count:
            measured = (
                f"{count} time {'source' if count == 1 else 'sources'} configured "
                f"({_join(ntp.servers)}). "
            )
        else:
            measured = "No time source was found in the export. "
        return [
            self.finding(
                finding_id=self.id,
                title_values={"gaps": _join(gaps)},
                target_values={
                    "description": (
                        measured
                        + "A device should take time from at least two sources and "
                        "authenticate them where the platform supports it, because log "
                        "timestamps, certificate validity and key lifetimes are all read "
                        "against this clock."
                    )
                },
                evidence=[Evidence(location="ntp", detail="; ".join(gaps))],
            )
        ]
