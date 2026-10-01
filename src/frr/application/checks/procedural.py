"""Tier 3: controls no configuration can settle, raised as assessor tasks.

A six-monthly rule review, the integrity of the running image, the emergency
account, the SSH host key and segmentation testing are real requirements (PCI
DSS, CIS, DISA SRG) that live outside the export. Each is raised once, as
manual validation with the commands that settle it (``manual_validation.py``),
and states what the export *does* show so the assessor starts from facts.
"""

import re

from frr.application.checks.base import DeterministicCheck
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


def _note(location: str, detail: str) -> Evidence:
    return Evidence(location=location, detail=detail)


class RulebaseReviewEvidenceCheck(DeterministicCheck):
    """PCI DSS 1.2.7: rule sets reviewed at least every six months."""

    id = "FRR-REVIEW-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        allow = [p for p in model.security_policies if p.action == "allow" and not p.disabled]
        if not allow:
            return []
        undocumented = sum(1 for p in allow if not (p.description or p.rule_uid))
        detail = (
            f"{len(allow)} enabled allow rules. The export records no review date or approver for them"
            + (f", and {undocumented} carry no description of their business need." if undocumented else ".")
        )
        return [
            self.finding(
                finding_id=f"{self.id}:{model.context_name or 'device'}",
                evidence=[_note("security_policies", detail)],
            )
        ]


class FirmwareIntegrityCheck(DeterministicCheck):
    """The running image is genuine and verified (CIS, DISA SRG)."""

    id = "FRR-FIRMWARE-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        version = " ".join(part for part in (model.os_name, model.os_version) if part)
        detail = (
            f"The export states {version}. A configuration file cannot show whether the image on flash "
            "matches the vendor's published hash."
            if version
            else "The export does not state the software version, and cannot show the image's integrity."
        )
        return [self.finding(finding_id=f"{self.id}:device", evidence=[_note("system", detail)])]


class EmergencyAccountCheck(DeterministicCheck):
    """A local break-glass account exists, is controlled, and its use is alerted."""

    id = "FRR-ADMIN-006"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.local_users:
            return []
        names = [user.name for user in model.local_users]
        aaa = model.aaa
        central = [*aaa.radius_servers, *aaa.tacacs_servers, *aaa.ldap_servers]
        shown = ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")
        detail = (
            f"{len(names)} local account(s): {shown}. "
            + (
                f"Central authentication is configured ({len(central)} server(s)), so a local account is the "
                "fallback when it is unreachable."
                if central
                else "No central authentication server is configured, so every administrator logs in locally."
            )
        )
        return [self.finding(finding_id=f"{self.id}:device", evidence=[_note("local_users", detail)])]


class SshHostKeyCheck(DeterministicCheck):
    """The SSH host key is at least 2048-bit RSA (or ECDSA/Ed25519)."""

    id = "FRR-MGMT-012"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        where = sorted({i.name for i in model.interfaces if "ssh" in [s.lower() for s in i.management_services]})
        if "ssh" not in [s.lower() for s in model.management_services] and not where:
            return []
        detail = (
            "SSH administration is enabled"
            + (f" on {', '.join(where[:6])}" + (f" and {len(where) - 6} more" if len(where) > 6 else "") if where else "")
            + ". The host key is generated on the device and is not part of the configuration export."
        )
        return [self.finding(finding_id=f"{self.id}:device", evidence=[_note("management_services", detail)])]


#: Names that mark a cardholder-data segment.
_CDE = re.compile(r"(^|[^a-z])(pci|cde|cardholder)([^a-z]|$)", re.IGNORECASE)
#: ...and the ones marked as the out-of-scope side ("SSNON_PCI_DMZ", "Non-PCI").
_NON_CDE = re.compile(r"non[-_ ]?(pci|cde)", re.IGNORECASE)


class SegmentationTestCheck(DeterministicCheck):
    """PCI DSS 11.4.5: segmentation controls are penetration-tested."""

    id = "FRR-SCOPE-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        names = sorted(
            {
                name
                for name in [*model.zones, *(i.name for i in model.interfaces), *(i.zone or "" for i in model.interfaces)]
                if name and _CDE.search(name)
            }
        )
        if not names:
            return []
        outside = [name for name in names if _NON_CDE.search(name)]
        inside = [name for name in names if name not in outside]

        def listed(values: list[str]) -> str:
            return ", ".join(values[:6]) + (f" and {len(values) - 6} more" if len(values) > 6 else "")

        parts = []
        if inside:
            parts.append(f"named for cardholder data: {listed(inside)}")
        if outside:
            parts.append(f"marked out of PCI scope: {listed(outside)}")
        detail = (
            f"Segments {'; '.join(parts)}. Whether the boundary isolates the cardholder data environment "
            "is proven by a segmentation test, not by the rules alone."
        )
        return [
            self.finding(
                finding_id=f"{self.id}:{model.context_name or 'device'}",
                evidence=[_note("zones", detail)],
            )
        ]
