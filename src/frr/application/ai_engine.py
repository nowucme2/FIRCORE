import re

from frr.application.knowledge import KnowledgeRepository
from frr.application.rule_catalog import RuleCatalog
from frr.domain.findings import ExplainedFinding, Finding


class AiExplanationEngine:
    """Controlled AI boundary: enriches deterministic findings without creating new ones."""

    def __init__(
        self,
        knowledge: KnowledgeRepository | None = None,
        rule_catalog: RuleCatalog | None = None,
    ) -> None:
        self.knowledge = knowledge or KnowledgeRepository()
        self._rule_catalog = rule_catalog

    def explain(self, findings: list[Finding]) -> list[ExplainedFinding]:
        explained: list[ExplainedFinding] = []
        for finding in findings:
            references = finding.references + self.knowledge.find_references(finding)
            explained.append(
                ExplainedFinding(
                    **finding.model_dump(exclude={"references"}),
                    references=references,
                    impact=self._impact(finding),
                    recommendation=self._recommend(finding),
                    executive_summary=self._summarize(finding),
                )
            )
        return explained

    def _catalog_impact(self, finding: Finding) -> str | None:
        """The impact written for this control, where the catalog has one.

        Keyed on the control id for the same reason as the recommendation: the
        keyword cascade below reads words out of the title, and words travel.
        "OSPF runs without a link-state database limit" matched ``database``
        and was published with the impact of an exposed database service;
        "VPN cryptographic baseline deviation" matched ``time`` inside
        ``lifetime`` and was published with the impact of unsynchronised
        clocks. An impact paragraph that describes a different weakness than
        the finding above it is worse than none, because a reader who spots one
        stops trusting the rest of the report.
        """
        match = re.search(r"(FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*)", finding.id)
        if not match:
            return None
        try:
            return self._catalog().rules[match.group(1)].impact
        except KeyError:
            return None

    def _impact(self, finding: Finding) -> str:
        # A check that could not read the condition from the export states its
        # own impact, because the control's paragraph describes a weakness that
        # has not been shown to exist.
        if finding.impact_override:
            return finding.impact_override
        catalog_impact = self._catalog_impact(finding)
        if catalog_impact:
            return catalog_impact
        title = finding.title.lower()
        description = finding.description.lower()
        text = f"{title} {description}"
        if "permissive" in text or "broad source" in text or "broad destination" in text or "broad service" in text:
            return (
                "Overly broad access can allow unauthorized traffic, increase attack surface, "
                "and make segmentation controls ineffective if a source, destination, or service is abused."
            )
        if "clear-text" in text or "cleartext" in text or "telnet" in text or "ftp" in text or "http" in text:
            return (
                "Cleartext services can expose credentials or sensitive session data to interception, "
                "and may allow attackers to reuse captured access for lateral movement."
            )
        if "rdp" in text:
            return (
                "Exposed RDP can become a direct remote-access path for brute force, credential stuffing, "
                "ransomware staging, or unauthorized administrative access."
            )
        if "database" in text:
            return (
                "Exposed database services can allow unauthorized data access, data modification, "
                "or application compromise if the database host or credentials are attacked."
            )
        if "logging" in text:
            return (
                "Missing logging reduces investigation visibility, makes rule usage difficult to validate, "
                "and can delay detection of misuse or compromise."
            )
        if "snmp" in text:
            return (
                "Weak or unrestricted SNMP can disclose device details and configuration metadata, "
                "and insecure community strings may allow unauthorized monitoring access."
            )
        if "management" in text:
            return (
                "Unrestricted or insecure management access can expose administrative interfaces to "
                "unauthorized users and increase the chance of device takeover."
            )
        if "aaa" in text or "password" in text:
            return (
                "Weak authentication controls can make administrator access harder to govern, "
                "reduce accountability, and increase the risk of unauthorized configuration changes."
            )
        if "ntp" in text or "time" in text:
            return (
                "Weak time synchronization can make logs unreliable, complicate incident timelines, "
                "and reduce confidence in forensic evidence."
            )
        if "vpn" in text or "crypto" in text:
            return (
                "Weak VPN configuration or cryptography can expose protected traffic, weaken peer trust, "
                "or allow tunnel misuse if obsolete algorithms or broad access are accepted."
            )
        if "vulnerability" in text or "advisory" in text or "cve" in text:
            return (
                "Known vulnerable software may be exploitable depending on enabled features and exposure, "
                "so affected systems can remain open to publicly documented attack paths."
            )
        if "ha" in text or "availability" in text:
            return (
                "Missing or unconfirmed high availability can increase outage risk during device failure, "
                "maintenance, or software issues."
            )
        if "certificate" in text:
            return (
                "Untracked certificates can expire unexpectedly or rely on unverified trust chains, "
                "causing service disruption or weakening encrypted management access."
            )
        if "route" in text or "nat" in text:
            return (
                "Unreviewed routing or NAT can create unintended exposure paths, bypass expected controls, "
                "or send traffic through unapproved network segments."
            )
        if "banner" in text:
            return (
                "Missing login notices can weaken administrative-use warning and legal notification posture "
                "where banners are part of the organization policy."
            )
        if "duplicate" in text or "shadowed" in text or "disabled policy" in text:
            return (
                "Rulebase hygiene issues increase operational complexity and can hide ineffective, stale, "
                "or unintended access rules."
            )
        return (
            "The condition can increase firewall operational risk or reduce assurance that the configuration "
            "matches approved security standards."
        )

    def _catalog_recommendation(self, finding: Finding) -> str | None:
        """The recommendation written for this control, where the catalog has one.

        Keyed on the control id rather than on words in the title, so a control
        whose wording changes keeps its advice, and a control nobody wrote for
        falls through to the vendor-shaped fallback below rather than silently
        getting somebody else's.
        """
        match = re.search(r"(FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*)", finding.id)
        if not match:
            return None
        try:
            return self._catalog().rules[match.group(1)].recommendation
        except KeyError:
            return None

    def _catalog(self) -> "RuleCatalog":
        if self._rule_catalog is None:
            self._rule_catalog = RuleCatalog.load()
        return self._rule_catalog

    def _recommend(self, finding: Finding) -> str:
        if finding.recommendation_override:
            return finding.recommendation_override
        vendor_hint = f"{finding.device_type or ''} {finding.context_type or ''}".lower()
        catalog_recommendation = self._catalog_recommendation(finding)
        if catalog_recommendation:
            return vendor_clauses_only(catalog_recommendation, vendor_hint)
        if "permissive" in finding.title.lower():
            if "fortinet" in vendor_hint:
                return (
                    "In the affected VDOM, edit the FortiOS firewall policy and replace broad "
                    "`all`/`ALL` objects with approved source, destination, and service objects. "
                    "Use `config firewall policy`, `edit <policy-id>`, then update `set srcaddr`, "
                    "`set dstaddr`, and `set service` after confirming business ownership."
                )
            if "palo" in vendor_hint:
                return (
                    "In the affected VSYS/device group, replace `any` source, destination, or "
                    "application/service values with approved address groups and App-ID/service "
                    "objects, then commit after peer review."
                )
            if "cisco" in vendor_hint:
                return (
                    "Replace the broad ACE with narrower object-groups for source, destination, "
                    "and service. Apply the change in the affected ASA context and validate hit "
                    "counts before removing the old entry."
                )
            return (
                "Replace the broad allow rule with narrowly scoped source, destination, and "
                "service objects. Confirm business ownership before disabling production access."
            )
        if "logging" in finding.title.lower():
            if "fortinet" in vendor_hint:
                return "Enable FortiOS policy logging with `set logtraffic all` on the affected policy."
            if "palo" in vendor_hint:
                return "Enable log at session end/start on the affected PAN-OS security policy and forward logs to the approved collector."
            return (
                "Enable logging for the policy and forward events to the approved log destination "
                "so review teams can validate rule usage and investigate allowed traffic."
            )
        if "management" in finding.title.lower():
            if "fortinet" in vendor_hint:
                return "Restrict FortiOS `allowaccess` to SSH/HTTPS from approved administrator networks only."
            if "cisco" in vendor_hint:
                return "Remove cleartext `telnet`/`http` management exposure and restrict SSH/HTTPS to approved management ACLs."
            return (
                "Disable cleartext management services and use SSH or HTTPS restricted to approved "
                "administrator networks."
            )
        if "vulnerability" in finding.title.lower() or "advisory" in finding.title.lower():
            return (
                "Validate the exact software build, review vendor advisory/NVD details, confirm "
                "whether the vulnerable feature is enabled, and plan an approved upgrade or mitigation."
            )
        return "Review the evidence, confirm business need, and remediate according to approved firewall standards."

    def _summarize(self, finding: Finding) -> str:
        return f"{finding.severity.value.title()} finding: {finding.title}."


#: Words a multi-vendor recommendation clause starts with, per vendor family.
_CLAUSE_VENDORS = {
    "cisco": ("asa", "ftd", "cisco", "ios"),
    "firepower": ("asa", "ftd", "cisco"),
    "fortinet": ("fortigate", "fortios"),
    "forti": ("fortigate", "fortios"),
    "palo": ("pan-os", "palo alto"),
    "pan-os": ("pan-os", "palo alto"),
    "sophos": ("sophos", "sfos"),
    "check point": ("check point", "gaia"),
    "juniper": ("junos", "srx", "juniper"),
    "sonicwall": ("sonicwall", "sonicos"),
}
_ALL_CLAUSE_WORDS = tuple({word for words in _CLAUSE_VENDORS.values() for word in words})


def vendor_clauses_only(text: str, vendor_hint: str) -> str:
    """Keep only this device's clause of a recommendation written for every vendor.

    "...interface: ASA 'ip verify ...'; FortiGate 'set src-check enable'." on
    a Cisco device put FortiGate and PAN-OS steps in the client's tracker.
    Text without such a list, or with no clause for this vendor, is unchanged.
    """
    words = next((value for key, value in _CLAUSE_VENDORS.items() if key in vendor_hint), None)
    if not words or ": " not in text:
        return text
    lead, rest = text.split(": ", 1)
    end = rest.find(". ")
    listed, tail = (rest, "") if end < 0 else (rest[:end], rest[end + 1 :])
    clauses = [clause.strip() for clause in listed.split(";")]
    if len(clauses) < 2 or not all(clause.lower().startswith(_ALL_CLAUSE_WORDS) for clause in clauses):
        return text
    kept = [clause for clause in clauses if clause.lower().startswith(words)]
    if not kept:
        return text
    body = "; ".join(kept).rstrip(".")
    return f"{lead}: {body}.{tail}" if tail else f"{lead}: {body}."
