"""Inspection posture on allow rules: file transfer, certificate-only inspection, IPS, documentation."""

from frr.application.checks.base import DeterministicCheck, describe_policy
from frr.application.flow_semantics import service_shape
from frr.domain.common_model import CommonFirewallModel, FirewallVendor
from frr.domain.findings import Evidence, Finding

#: Port -> the name a reader recognises, for the file-transfer control.
_PORT_NAMES = {20: "ftp-data (tcp/20)", 21: "ftp (tcp/21)", 69: "tftp (udp/69)",
               80: "http (tcp/80)", 443: "https (tcp/443)", 445: "smb (tcp/445)",
               873: "rsync (tcp/873)"}


class _InspectionPostureCheck(DeterministicCheck):
    """One finding per context for an inspection setting nothing on it uses.

    Measured on a real FortiGate: **no rule at all** carried an antivirus
    profile and 402 of 411 used certificate inspection. Reporting those per
    rule produced 199 and 148 instances of what is one decision each -- "this
    firewall does not run antivirus" -- and buried it in the same list as
    genuine per-rule problems. One finding per context, with the affected rules
    as evidence rows, is what an engineer acts on.
    """

    #: Most affected rules listed individually.
    SAMPLE = 25

    def affected(self, policy) -> str | None:
        """Why this rule is affected, or ``None`` when it is not."""
        raise NotImplementedError

    def summary(self, count: int, total: int) -> str:
        raise NotImplementedError

    anchor: list[str] = []

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        candidates = [
            policy
            for policy in model.security_policies
            if policy.action == "allow" and not policy.disabled
        ]
        hits = [(policy, reason) for policy in candidates if (reason := self.affected(policy))]
        if not hits:
            return []
        evidence = [
            Evidence(
                location=policy.id,
                detail=f"{reason} {describe_policy(policy)}",
                config_anchor=self.anchor,
            )
            for policy, reason in hits[: self.SAMPLE]
        ]
        if len(hits) > self.SAMPLE:
            evidence.append(
                Evidence(
                    location="security_policies",
                    detail=f"and {len(hits) - self.SAMPLE} further rules in the same condition.",
                )
            )
        return [
            self.finding(
                finding_id=f"{self.id}:{model.context_name or 'default'}",
                evidence=[
                    # No `config_anchor` here on purpose. This row is a count
                    # across many rules, and one line cannot prove a count --
                    # with an anchor the prover fell back to a file-wide search
                    # and returned the first `set av-profile` in the export,
                    # which sits in a profile-group where a profile *is* set.
                    # "203 rules have no antivirus profile" was being proved by
                    # a line showing one attached. The per-rule rows below
                    # carry the anchor, and they are what can be proved.
                    Evidence(
                        location="security_policies",
                        detail=self.summary(len(hits), len(candidates)),
                    ),
                    *evidence,
                ],
                title_values={"count": str(len(hits))},
                target_values={"description": self.summary(len(hits), len(candidates))},
            )
        ]


class UninspectedFileTransferCheck(_InspectionPostureCheck):
    """Rules that carry files across a boundary with nothing scanning them.

    Raised by reading a real bastion rule: five named PAM hosts to a management
    subnet on RDP, SSH and SMB, correctly scoped, IPS attached -- and
    ``set av-profile ''``. Every finding on that rule was about what it
    permitted; none said the file sharing it permits is unscanned, which was
    the one thing on it with an attack path behind it.
    """

    id = "FRR-POLICY-020"
    #: A FortiGate declines scanning two ways, and only one of them writes an
    #: `av-profile` line. `FROM-BUILD_TO-INTERNET` on a real device carries
    #: `set utm-status enable` and `set profile-group "BLANK-PROFILE"` --
    #: a profile group defined as `edit ... next` with nothing in it. Scanning
    #: reads as on and nothing is scanned. Without the group in the anchor the
    #: proof fell back to the rule's name line, which demonstrates nothing.
    anchor = ["set av-profile", "set profile-group"]

    #: Protocols that move file content. HTTP and HTTPS are included because a
    #: download is a file transfer whatever the port is called.
    _FILE_TRANSFER = frozenset({"ftp", "ftp-data", "tftp", "microsoft-ds", "smb", "http", "https", "rsync"})
    _FILE_PORTS = ((20, 21), (69, 69), (80, 80), (443, 443), (445, 445), (873, 873))

    def affected(self, policy) -> str | None:
        inspection = policy.inspection
        # Silence where the platform does not state the profile at all -- an
        # absent field is not an absent control.
        if inspection.antivirus or inspection.enabled is None:
            return None
        carried = self._file_services(policy)
        return f"Permits {', '.join(carried)} unscanned." if carried else None

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules permit a file-transfer protocol with no "
            "antivirus profile attached, so content crosses the boundary unscanned."
        )

    def _file_services(self, policy) -> list[str]:
        found: set[str] = set()
        for value in policy.services:
            shape = service_shape(value)
            if shape.is_any or shape.permits_every_protocol:
                found.add("every service, including file transfer")
                continue
            found.update(sorted(shape.names & self._FILE_TRANSFER))
            for low, high in self._FILE_PORTS:
                if any(port_low <= high and port_high >= low for port_low, port_high in shape.ports):
                    found.add(_PORT_NAMES.get(low, f"tcp/{low}"))
        return sorted(found)


class CertificateOnlyInspectionCheck(_InspectionPostureCheck):
    """Encrypted traffic with a profile attached that cannot see inside it."""

    id = "FRR-POLICY-021"
    anchor = ["set ssl-ssh-profile"]

    _ENCRYPTED = frozenset({"https", "ssh", "ldaps", "smtps", "imaps", "pop3s", "ftps"})
    _ENCRYPTED_PORTS = ((443, 443), (636, 636), (993, 993), (995, 995), (465, 465))

    def affected(self, policy) -> str | None:
        inspection = policy.inspection
        if inspection.tls_inspection != "certificate":
            return None
        # Only worth stating where a profile is attached that the depth limits.
        # Certificate inspection with no profile is simply a rule with no
        # inspection, which is reported elsewhere.
        attached = [
            name
            for name in (
                inspection.intrusion_prevention,
                inspection.antivirus,
                inspection.application_control,
                inspection.data_loss_prevention,
            )
            if name
        ]
        if not attached or not self._carries_encrypted(policy):
            return None
        return f"{', '.join(attached)} attached but cannot read the session."

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules permit encrypted traffic with a security "
            "profile attached while TLS is inspected at certificate level only, so those profiles "
            "read the certificate and server name and nothing inside the session."
        )

    def _carries_encrypted(self, policy) -> bool:
        for value in policy.services:
            shape = service_shape(value)
            if shape.is_any or shape.permits_every_protocol:
                return True
            if shape.names & self._ENCRYPTED:
                return True
            for low, high in self._ENCRYPTED_PORTS:
                if any(port_low <= high and port_high >= low for port_low, port_high in shape.ports):
                    return True
        return False


class InternetRuleWithoutIpsCheck(_InspectionPostureCheck):
    """Rules to or from the internet with no intrusion prevention attached.

    FortiOS attaches an ``ips-sensor`` per rule; PAN-OS a vulnerability
    protection profile or a group holding one. Other platforms do intrusion
    prevention outside the rule, so the question is not asked of them.
    """

    id = "FRR-POLICY-025"
    anchor = ["set ips-sensor", "set utm-status", "<profile-setting>"]
    _VENDORS = {FirewallVendor.FORTINET, FirewallVendor.PALO_ALTO}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if model.vendor not in self._VENDORS or not model.hardening.internet_zones:
            return []
        self._internet = {zone.lower() for zone in model.hardening.internet_zones}
        return super().run(model)

    def affected(self, policy) -> str | None:
        zones = {zone.lower() for zone in [*policy.source_zones, *policy.destination_zones]}
        if not zones & self._internet or policy.inspection.intrusion_prevention:
            return None
        direction = "from" if {z.lower() for z in policy.source_zones} & self._internet else "to"
        return f"Traffic {direction} the internet passes with no intrusion prevention profile."

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules carry traffic to or from an internet-facing "
            "interface with no intrusion prevention profile, so known exploits in that traffic are not blocked."
        )


class UndocumentedRuleCheck(_InspectionPostureCheck):
    """Allow rules with no description: the business justification is unrecorded."""

    id = "FRR-POLICY-026"
    anchor: list[str] = []
    _VENDORS = {FirewallVendor.FORTINET, FirewallVendor.PALO_ALTO, FirewallVendor.CISCO_ASA}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if model.vendor not in self._VENDORS:
            return []
        return super().run(model)

    def affected(self, policy) -> str | None:
        # A manager-generated entry (FMC / CSM rule-id) keeps its notes in the
        # manager, not in the export; its absence here proves nothing.
        if policy.rule_uid or policy.description:
            return None
        return "No description or remark states why this rule exists."

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules carry no description, so the business reason "
            "for the access they grant is not recorded where the next reviewer will look."
        )


class InternetRuleWithoutWebControlCheck(_InspectionPostureCheck):
    """FortiGate rules to the internet with neither web filtering nor application control.

    Outbound internet traffic is where a web filter and application control
    decide what users and compromised hosts can reach; with neither, the rule
    is a port-based permit. A policy-based NGFW rule that names applications
    is application control in itself.
    """

    id = "FRR-POLICY-028"
    anchor = ["set webfilter-profile", "set application-list", "set utm-status"]

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if model.vendor != FirewallVendor.FORTINET or not model.hardening.internet_zones:
            return []
        self._internet = {zone.lower() for zone in model.hardening.internet_zones}
        return super().run(model)

    def affected(self, policy) -> str | None:
        if not {zone.lower() for zone in policy.destination_zones} & self._internet:
            return None
        inspection = policy.inspection
        if inspection.web_filter or inspection.application_control or inspection.dns_filter or policy.applications:
            return None
        return "Traffic to the internet passes with no web filter, DNS filter or application control."

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules send traffic to an internet-facing interface with no "
            "web filter, DNS filter or application control, so what is reached is decided by port alone."
        )


class AnyApplicationAllowCheck(_InspectionPostureCheck):
    """PAN-OS allow rules with application ``any``: App-ID is not used to restrict them."""

    id = "FRR-POLICY-029"
    anchor = ["<application>"]

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if model.vendor != FirewallVendor.PALO_ALTO:
            return []
        return super().run(model)

    def affected(self, policy) -> str | None:
        # A URL category narrows web destinations, not the application.
        if any(not app.startswith("url-category:") for app in policy.applications):
            return None
        return "The rule allows application 'any'."

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules permit application 'any', so App-ID does not limit "
            "what runs over the ports they open."
        )


class ApplicationOnAnyServiceCheck(_InspectionPostureCheck):
    """PAN-OS allow rules naming applications on service ``any`` instead of ``application-default``."""

    id = "FRR-POLICY-030"
    anchor = ["<service>"]

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if model.vendor != FirewallVendor.PALO_ALTO:
            return []
        return super().run(model)

    #: App-IDs that are not carried on a TCP/UDP port, so "any port" means nothing for them.
    PORTLESS = {"icmp", "ping", "traceroute", "ipv6-icmp", "icmp6", "gre", "ipsec-esp", "ipsec-ah",
                "ospf", "eigrp", "vrrp", "igmp", "pim", "sctp"}

    def affected(self, policy) -> str | None:
        if [value.lower() for value in policy.services] != ["any"]:
            return None
        ported = [
            app for app in policy.applications
            if app.lower() not in self.PORTLESS and not app.startswith("url-category:")
        ]
        if not ported:
            return None
        return f"Applications {', '.join(ported[:4])} are allowed on any port (service 'any')."

    def summary(self, count: int, total: int) -> str:
        return (
            f"{count} of {total} enabled allow rules name applications but set service 'any', so those "
            "applications are allowed on every port rather than their standard ones (application-default)."
        )
