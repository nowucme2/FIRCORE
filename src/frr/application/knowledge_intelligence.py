from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from hashlib import sha256
from uuid import uuid4


class KnowledgeSourceType(StrEnum):
    STANDARD = "standard"
    VENDOR = "vendor"
    VULNERABILITY = "vulnerability"
    INTERNAL = "internal"


class ApprovalMode(StrEnum):
    AUTOMATIC = "automatic"
    MANUAL = "manual"


class UpdateStatus(StrEnum):
    DISCOVERED = "discovered"
    APPROVED = "approved"
    REJECTED = "rejected"
    PUBLISHED = "published"


@dataclass(frozen=True)
class TrustedKnowledgeSource:
    id: str
    name: str
    source_type: KnowledgeSourceType
    url: str
    approval_mode: ApprovalMode
    trust_level: str
    enabled: bool = True
    import_mode: str = "manual/local"
    update_status: str = "not connected"
    access_notes: str = "Local seeded reference. Official connector is not configured."


@dataclass(frozen=True)
class KnowledgeVersion:
    id: str
    source_id: str
    title: str
    version: str
    content_hash: str
    published_at: datetime
    summary: str
    keywords: tuple[str, ...]


@dataclass
class KnowledgeUpdate:
    id: str
    source_id: str
    document_title: str
    previous_version: str | None
    new_version: str
    status: UpdateStatus
    discovered_at: datetime
    change_summary: str
    impact_summary: str
    added_controls: int
    modified_controls: int
    removed_controls: int
    keywords: tuple[str, ...]


@dataclass(frozen=True)
class KnowledgeRunResult:
    scanned_sources: int
    updates_detected: int
    auto_published: int
    pending_approval: int
    updates: list[KnowledgeUpdate]


@dataclass(frozen=True)
class KnowledgeDashboard:
    sources: list[TrustedKnowledgeSource]
    versions: list[KnowledgeVersion]
    pending_updates: list[KnowledgeUpdate]
    published_updates: list[KnowledgeUpdate]
    engine_summary: str


@dataclass(frozen=True)
class CandidateDocument:
    source_id: str
    title: str
    version: str
    body: str
    summary: str
    keywords: tuple[str, ...]
    added_controls: int
    modified_controls: int
    removed_controls: int


class KnowledgeDiscoveryEngine:
    """Deterministic AKIE source scanner.

    This local scanner models the AKIE workflow without network access. Real RSS, API, and
    repository connectors can replace the candidate feed while preserving the service contract.
    """

    def discover(self, sources: list[TrustedKnowledgeSource]) -> list[CandidateDocument]:
        enabled = {source.id for source in sources if source.enabled}
        candidates = [
            CandidateDocument(
                source_id="pci-dss",
                title="PCI DSS firewall configuration requirements",
                version="4.0.1",
                body=(
                    "Firewall and router configurations must restrict inbound and outbound "
                    "traffic to what is necessary, document business justification, and review "
                    "rule usage logs."
                ),
                summary="Updated firewall traffic restriction and rule review guidance.",
                keywords=("pci", "firewall", "traffic", "rule", "logging"),
                added_controls=1,
                modified_controls=2,
                removed_controls=0,
            ),
            CandidateDocument(
                source_id="nist-800-53",
                title="NIST audit event and network boundary guidance",
                version="rev5-2026.07",
                body=(
                    "Organizations should identify auditable network security events, retain "
                    "logs, and monitor boundary protection controls."
                ),
                summary="Refined audit event language for network security devices.",
                keywords=("nist", "logging", "audit", "boundary"),
                added_controls=0,
                modified_controls=1,
                removed_controls=0,
            ),
            CandidateDocument(
                source_id="internal-sop",
                title="Internal firewall review operating procedure",
                version="2026.07",
                body=(
                    "Analysts must validate business ownership before disabling production "
                    "rules and record remediation evidence in the review package."
                ),
                summary="Adds business owner validation to remediation workflow.",
                keywords=("internal", "remediation", "ownership", "evidence"),
                added_controls=1,
                modified_controls=1,
                removed_controls=0,
            ),
            CandidateDocument(
                source_id="fortinet-hardening",
                title="Fortinet FortiOS firewall and VDOM hardening guidance",
                version="2026.07",
                body=(
                    "FortiOS reviews should evaluate global settings separately from each "
                    "VDOM, including administrator access, policy logging, broad source or "
                    "destination objects, and service exposure."
                ),
                summary="Adds Fortinet VDOM-aware policy and administration review guidance.",
                keywords=("fortinet", "fortios", "vdom", "policy", "logging"),
                added_controls=3,
                modified_controls=0,
                removed_controls=0,
            ),
            CandidateDocument(
                source_id="paloalto-hardening",
                title="Palo Alto PAN-OS firewall hardening guidance",
                version="2026.07",
                body=(
                    "PAN-OS reviews should evaluate security policies, zones, VSYS, virtual "
                    "routers, management profiles, logging, and administrative access."
                ),
                summary="Adds PAN-OS VSYS and virtual-router review guidance.",
                keywords=("paloalto", "pan-os", "vsys", "virtual-router", "policy"),
                added_controls=2,
                modified_controls=0,
                removed_controls=0,
            ),
            CandidateDocument(
                source_id="nvd",
                title="NIST NVD software vulnerability audit data",
                version="2026.07",
                body=(
                    "Software vulnerability review should compare extracted vendor, product, "
                    "model, and operating system version against known CVE data and mark "
                    "configuration-dependent exposure for analyst validation."
                ),
                summary="Adds software-version vulnerability review workflow guidance.",
                keywords=("nvd", "cve", "vulnerability", "software-version"),
                added_controls=1,
                modified_controls=1,
                removed_controls=0,
            ),
        ]
        return [candidate for candidate in candidates if candidate.source_id in enabled]


class KnowledgeValidationEngine:
    def validate(
        self, candidate: CandidateDocument, source: TrustedKnowledgeSource
    ) -> tuple[bool, str]:
        if not source.enabled:
            return False, "Source is disabled."
        if not candidate.body.strip():
            return False, "Document content is empty."
        if candidate.source_id != source.id:
            return False, "Candidate source does not match trusted source."
        return True, "Trusted source and document integrity checks passed."


class KnowledgeDifferenceAnalyzer:
    def summarize(
        self,
        candidate: CandidateDocument,
        previous: KnowledgeVersion | None,
    ) -> tuple[str, str]:
        if previous is None:
            return (
                f"New knowledge document {candidate.title} version {candidate.version} discovered.",
                "Adds a new trusted reference for firewall review recommendations.",
            )
        return (
            (
                f"{candidate.title} changed from {previous.version} to {candidate.version}: "
                f"{candidate.added_controls} added, {candidate.modified_controls} modified, "
                f"{candidate.removed_controls} removed control(s)."
            ),
            "AI explanations and report references can now use the latest validated guidance.",
        )


class KnowledgeIntelligenceService:
    def __init__(self) -> None:
        self.sources: list[TrustedKnowledgeSource] = [
            TrustedKnowledgeSource(
                id="frr-benchmark-catalog",
                name="FICORE Benchmark Catalog",
                source_type=KnowledgeSourceType.INTERNAL,
                url="local://src/frr/data/akie/benchmark_catalog.json",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="approved-local",
                import_mode="local curated",
                update_status="active",
                access_notes="This is the active executable control database. Updates are manually approved and archived by version.",
            ),
            TrustedKnowledgeSource(
                id="pci-dss",
                name="PCI Security Standards Council",
                source_type=KnowledgeSourceType.STANDARD,
                url="https://www.pcisecuritystandards.org/",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="authoritative",
                import_mode="official document/manual import",
                update_status="manual access required",
                access_notes="PCI DSS is available through the PCI SSC document library, but we need approved download/use terms before importing it as executable controls.",
            ),
            TrustedKnowledgeSource(
                id="nist-800-53",
                name="NIST SP 800-53",
                source_type=KnowledgeSourceType.STANDARD,
                url="https://csrc.nist.gov/",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="authoritative",
                import_mode="official free OSCAL",
                update_status="connector not built",
                access_notes="NIST publishes machine-readable OSCAL JSON. This can be automated for free once the connector is implemented.",
            ),
            TrustedKnowledgeSource(
                id="cis-benchmarks",
                name="CIS Benchmarks",
                source_type=KnowledgeSourceType.STANDARD,
                url="https://www.cisecurity.org/cis-benchmarks",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="authoritative",
                import_mode="licensed/manual",
                update_status="requires access",
                access_notes="CIS Benchmarks require accepted CIS terms and may require CIS WorkBench/SecureSuite access depending on content.",
            ),
            TrustedKnowledgeSource(
                id="disa-stig",
                name="DISA STIG Benchmarks",
                source_type=KnowledgeSourceType.STANDARD,
                url="https://public.cyber.mil/stigs/downloads/",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="authoritative",
                import_mode="official free STIG/XCCDF",
                update_status="connector not built",
                access_notes="DISA STIG packages are public and structured. We can automate import after building an XCCDF parser.",
            ),
            TrustedKnowledgeSource(
                id="cisco-hardening",
                name="Cisco Secure Firewall Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://www.cisco.com/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="fortinet-hardening",
                name="Fortinet FortiOS Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://docs.fortinet.com/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="paloalto-hardening",
                name="Palo Alto Networks PAN-OS Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://docs.paloaltonetworks.com/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="checkpoint-hardening",
                name="Check Point Security Gateway Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://sc1.checkpoint.com/documents/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="juniper-hardening",
                name="Juniper SRX Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://www.juniper.net/documentation/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="sophos-hardening",
                name="Sophos Firewall Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://docs.sophos.com/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="sonicwall-hardening",
                name="SonicWall SonicOS Documentation",
                source_type=KnowledgeSourceType.VENDOR,
                url="https://www.sonicwall.com/support/technical-documentation/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="vendor",
            ),
            TrustedKnowledgeSource(
                id="nvd",
                name="NIST National Vulnerability Database",
                source_type=KnowledgeSourceType.VULNERABILITY,
                url="https://nvd.nist.gov/",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="authoritative",
                import_mode="official free API/feed",
                update_status="connector not built",
                access_notes="NVD has official data feeds/API. We need to build the connector and retain approved snapshots.",
            ),
            TrustedKnowledgeSource(
                id="mitre-attack",
                name="MITRE ATT&CK",
                source_type=KnowledgeSourceType.VULNERABILITY,
                url="https://attack.mitre.org/",
                approval_mode=ApprovalMode.AUTOMATIC,
                trust_level="authoritative",
            ),
            TrustedKnowledgeSource(
                id="internal-sop",
                name="Internal Company SOPs",
                source_type=KnowledgeSourceType.INTERNAL,
                url="internal://firewall-review-sops",
                approval_mode=ApprovalMode.MANUAL,
                trust_level="organization",
            ),
        ]
        self.versions: list[KnowledgeVersion] = []
        self.updates: list[KnowledgeUpdate] = []
        self.discovery = KnowledgeDiscoveryEngine()
        self.validation = KnowledgeValidationEngine()
        self.difference = KnowledgeDifferenceAnalyzer()
        self._seed_versions()

    def dashboard(self) -> KnowledgeDashboard:
        pending = [update for update in self.updates if update.status == UpdateStatus.DISCOVERED]
        published = [
            update
            for update in self.updates
            if update.status in {UpdateStatus.APPROVED, UpdateStatus.PUBLISHED}
        ]
        return KnowledgeDashboard(
            sources=self.sources,
            versions=sorted(self.versions, key=lambda version: version.published_at, reverse=True),
            pending_updates=sorted(pending, key=lambda update: update.discovered_at, reverse=True),
            published_updates=sorted(published, key=lambda update: update.discovered_at, reverse=True),
            engine_summary=(
                "AKIE uses the approved local knowledge database for review decisions. "
                "For vulnerability checks, the engine matches extracted vendor, product, and "
                "software version against the AKIE vulnerability catalog, then raises findings "
                "with advisory references and remediation context."
            ),
        )

    def scan(self) -> KnowledgeRunResult:
        detected: list[KnowledgeUpdate] = []
        auto_published = 0
        pending = 0
        source_by_id = {source.id: source for source in self.sources}
        existing_update_keys = {
            (update.source_id, update.new_version)
            for update in self.updates
            if update.status != UpdateStatus.REJECTED
        }
        for candidate in self.discovery.discover(self.sources):
            source = source_by_id[candidate.source_id]
            is_valid, _ = self.validation.validate(candidate, source)
            if not is_valid or (candidate.source_id, candidate.version) in existing_update_keys:
                continue
            previous = self._latest_version(candidate.source_id)
            candidate_hash = self._hash(candidate.body)
            if previous and previous.content_hash == candidate_hash:
                continue
            change_summary, impact_summary = self.difference.summarize(candidate, previous)
            status = (
                UpdateStatus.PUBLISHED
                if source.approval_mode == ApprovalMode.AUTOMATIC
                else UpdateStatus.DISCOVERED
            )
            update = KnowledgeUpdate(
                id=str(uuid4()),
                source_id=candidate.source_id,
                document_title=candidate.title,
                previous_version=previous.version if previous else None,
                new_version=candidate.version,
                status=status,
                discovered_at=self._now(),
                change_summary=change_summary,
                impact_summary=impact_summary,
                added_controls=candidate.added_controls,
                modified_controls=candidate.modified_controls,
                removed_controls=candidate.removed_controls,
                keywords=candidate.keywords,
            )
            self.updates.append(update)
            detected.append(update)
            if status == UpdateStatus.PUBLISHED:
                self._publish(candidate, update)
                auto_published += 1
            else:
                pending += 1
        return KnowledgeRunResult(
            scanned_sources=len([source for source in self.sources if source.enabled]),
            updates_detected=len(detected),
            auto_published=auto_published,
            pending_approval=pending,
            updates=detected,
        )

    def approve(self, update_id: str) -> KnowledgeUpdate:
        update = self._find_update(update_id)
        if update.status == UpdateStatus.REJECTED:
            raise ValueError("Rejected updates cannot be approved.")
        if update.status == UpdateStatus.DISCOVERED:
            update.status = UpdateStatus.APPROVED
            self._publish_update_record(update)
        return update

    def reject(self, update_id: str) -> KnowledgeUpdate:
        update = self._find_update(update_id)
        if update.status in {UpdateStatus.APPROVED, UpdateStatus.PUBLISHED}:
            raise ValueError("Published updates cannot be rejected.")
        update.status = UpdateStatus.REJECTED
        return update

    def _publish_update_record(self, update: KnowledgeUpdate) -> None:
        content = f"{update.document_title} {update.change_summary} {update.impact_summary}"
        self.versions.append(
            KnowledgeVersion(
                id=str(uuid4()),
                source_id=update.source_id,
                title=update.document_title,
                version=update.new_version,
                content_hash=self._hash(content),
                published_at=self._now(),
                summary=update.change_summary,
                keywords=update.keywords,
            )
        )

    def _publish(self, candidate: CandidateDocument, update: KnowledgeUpdate) -> None:
        self.versions.append(
            KnowledgeVersion(
                id=str(uuid4()),
                source_id=candidate.source_id,
                title=candidate.title,
                version=candidate.version,
                content_hash=self._hash(candidate.body),
                published_at=update.discovered_at,
                summary=update.change_summary,
                keywords=candidate.keywords,
            )
        )

    def _latest_version(self, source_id: str) -> KnowledgeVersion | None:
        source_versions = [version for version in self.versions if version.source_id == source_id]
        if not source_versions:
            return None
        return max(source_versions, key=lambda version: version.published_at)

    def _find_update(self, update_id: str) -> KnowledgeUpdate:
        for update in self.updates:
            if update.id == update_id:
                return update
        raise KeyError(update_id)

    def _seed_versions(self) -> None:
        seed = [
            (
                "frr-benchmark-catalog",
                "FICORE benchmark database",
                "2026.07",
                "Active benchmark controls used by the deterministic review engine.",
            ),
            ("pci-dss", "PCI DSS firewall configuration requirements", "4.0.0", "Baseline PCI DSS firewall guidance."),
            ("nist-800-53", "NIST audit event guidance", "rev5", "Baseline NIST audit logging guidance."),
            ("nvd", "NIST NVD software vulnerability audit", "2026.02", "Baseline NVD vulnerability matching guidance."),
            (
                "cisco-hardening",
                "Cisco firewall hardening guide",
                "2026.01",
                "Baseline Cisco management-plane hardening guidance.",
            ),
            (
                "fortinet-hardening",
                "Fortinet FortiOS hardening guide",
                "2026.01",
                "Baseline FortiOS and VDOM hardening guidance.",
            ),
            (
                "paloalto-hardening",
                "Palo Alto PAN-OS hardening guide",
                "2026.01",
                "Baseline PAN-OS VSYS and virtual-router guidance.",
            ),
            (
                "checkpoint-hardening",
                "Check Point gateway hardening guide",
                "2026.01",
                "Baseline Check Point gateway and policy package guidance.",
            ),
            (
                "juniper-hardening",
                "Juniper SRX hardening guide",
                "2026.01",
                "Baseline Junos logical-system and routing-instance guidance.",
            ),
            (
                "sophos-hardening",
                "Sophos Firewall hardening guide",
                "2026.01",
                "Baseline Sophos Firewall hardening guidance.",
            ),
            (
                "sonicwall-hardening",
                "SonicWall SonicOS hardening guide",
                "2026.01",
                "Baseline SonicOS hardening guidance.",
            ),
        ]
        for source_id, title, version, summary in seed:
            self.versions.append(
                KnowledgeVersion(
                    id=str(uuid4()),
                    source_id=source_id,
                    title=title,
                    version=version,
                    content_hash=self._hash(summary),
                    published_at=self._now(),
                    summary=summary,
                    keywords=tuple(summary.lower().replace(".", "").split()),
                )
            )

    def _hash(self, value: str) -> str:
        return sha256(value.encode("utf-8")).hexdigest()

    def _now(self) -> datetime:
        return datetime.now(timezone.utc)


knowledge_intelligence_service = KnowledgeIntelligenceService()
