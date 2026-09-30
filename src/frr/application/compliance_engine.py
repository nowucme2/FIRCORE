from frr.domain.findings import (
    ComplianceControlResult,
    ComplianceSummary,
    ExplainedFinding,
    Severity,
)


class ComplianceEngine:
    baseline_controls = [
        ("PCI DSS", "1.2.1", "Restrict inbound and outbound traffic to what is necessary."),
        ("PCI DSS", "10.6.1", "Review logs and security events."),
        ("NIST SP 800-53", "AU-2", "Identify and log auditable events."),
        ("CIS Controls", "12.8", "Manage network infrastructure securely."),
        ("Internal Standard", "FRR-HA-1", "Document firewall resilience design."),
        ("Internal Standard", "FRR-VULN-1", "Review known software vulnerabilities."),
    ]
    severity_order = {
        Severity.CRITICAL: 5,
        Severity.HIGH: 4,
        Severity.MEDIUM: 3,
        Severity.LOW: 2,
        Severity.INFO: 1,
    }

    #: A control is only failed by a finding the export actually proves.
    #: ``status="fail"`` used to be hardcoded for every mapped control, so a
    #: control backed solely by "Password policy not extracted" was published
    #: as **PCI DSS 8.3.6: FAIL** -- telling a client they fail a requirement
    #: because the tool could not read the setting. The report says two pages
    #: earlier that MANUAL is "not a pass and not a fail", so the deliverable
    #: also contradicted itself.
    def _control_status(self, findings: list[ExplainedFinding]) -> str:
        statuses = {finding.assessment_status for finding in findings}
        if "confirmed" in statuses:
            return "fail"
        if "manual_validation" in statuses:
            return "manual"
        if statuses <= {"informational"}:
            return "informational"
        return "manual"

    def summarize(self, findings: list[ExplainedFinding]) -> ComplianceSummary:
        grouped: dict[tuple[str, str], list[tuple[ExplainedFinding, str]]] = {}
        for finding in findings:
            for mapping in finding.compliance:
                key = (mapping.framework, mapping.control)
                grouped.setdefault(key, []).append((finding, mapping.description))

        controls = [
            ComplianceControlResult(
                framework=framework,
                control=control,
                description=self._description(items),
                status=self._control_status([finding for finding, _ in items]),
                devices=sorted(
                    {
                        finding.context_name or finding.device_name or "Unknown"
                        for finding, _ in items
                    }
                ),
                finding_ids=[finding.id for finding, _ in items],
                finding_titles=[finding.title for finding, _ in items],
                highest_severity=self._highest_severity([finding for finding, _ in items]),
                finding_count=len(items),
            )
            for (framework, control), items in grouped.items()
        ]
        present = {(control.framework, control.control) for control in controls}
        for framework, control, description in self.baseline_controls:
            if (framework, control) not in present:
                controls.append(
                    ComplianceControlResult(
                        framework=framework,
                        control=control,
                        description=description,
                        status="pass",
                        devices=[],
                        finding_ids=[],
                        finding_titles=[],
                        highest_severity=Severity.INFO,
                        finding_count=0,
                    )
                )
        controls.sort(
            key=lambda item: (
                item.framework.lower(),
                -self.severity_order[item.highest_severity],
                item.control,
            )
        )
        framework_counts: dict[str, int] = {}
        status_counts: dict[str, int] = {}
        for control in controls:
            framework_counts[control.framework] = framework_counts.get(control.framework, 0) + 1
            status_counts[control.status] = status_counts.get(control.status, 0) + 1
        return ComplianceSummary(
            controls=controls,
            framework_counts=framework_counts,
            status_counts=status_counts,
        )

    def _description(self, items: list[tuple[ExplainedFinding, str]]) -> str:
        for _, description in items:
            if description:
                return description
        return "No compliance description provided."

    def _highest_severity(self, findings: list[ExplainedFinding]) -> Severity:
        return max(findings, key=lambda finding: self.severity_order[finding.severity]).severity
