from enum import StrEnum

from pydantic import BaseModel, Field

from frr.domain.common_model import CommonFirewallModel


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ExcerptLine(BaseModel):
    """One line of a proof excerpt. ``number`` is 0 for a ``gap`` marker."""

    number: int
    text: str
    #: ``proof`` -- the line the finding rests on; ``header`` -- a block it
    #: sits in; ``context`` -- a neighbouring line; ``gap`` -- lines skipped.
    role: str = "context"


class ProofStep(BaseModel):
    """One link from a rule's own reference to the line that opens a port.

    ``set service "MV-SIPN-Swift"`` proves the rule uses a group, not that the
    group opens tcp/80; the steps after it -- the group's member line, the
    member's port line -- are what show it.
    """

    line_number: int
    snippet: str
    note: str
    excerpt: list[ExcerptLine] = Field(default_factory=list)


class Evidence(BaseModel):
    location: str
    detail: str
    device_name: str | None = None
    context_name: str | None = None
    context_type: str | None = None
    raw_line_number: int | None = None
    raw_snippet: str | None = None
    #: First and last line of the rule the finding is about, where it is about a
    #: rule. The proof line alone names a condition without showing what the
    #: rule does with it: a clear-text finding on a Sophos rule pointed at
    #: `<Name>ANDROID_POS_UROVO_UPDATES</Name>` while the action, the zones and
    #: `<Service>HTTP</Service>` sat in the 60 lines around it.
    rule_start_line: int | None = None
    rule_end_line: int | None = None
    #: The configuration block the proof line sits in, as the export nests it --
    #: ``config system interface > edit "port10"``. A bare ``set allowaccess
    #: ping http telnet`` is the right line and still does not say which
    #: interface it belongs to, which is most of what a reader needs.
    raw_context: str | None = None
    #: The configuration statement the check actually read, as its leading
    #: tokens -- ``set admintimeout``, ``snmp-server community``. The check
    #: knows which line it based the finding on; a downstream scorer can only
    #: guess, and a guess that reads as proof is worse than no proof at all.
    config_anchor: list[str] = Field(default_factory=list)
    #: ``config_statement``  the export line the check read.
    #: ``rule_declaration``  the line declaring the rule the finding is about.
    #: ``absent_from_export``  the finding *is* the absence of a statement, so
    #:                         no line can prove it and none is shown.
    #: ``derived``  computed across several statements (an overlap, a count),
    #:              so no single line states it.
    #: ``usage_export``  read from the rule-usage (hit-count) export supplied
    #:                   with the configuration, which no config line states.
    proof_status: str = "normalized"
    #: The export around the proof line -- enclosing block headers, a few
    #: lines of context, the rule block where the finding is about a rule --
    #: cut at review time so a report can show the proof as it sits in the file.
    raw_excerpt: list[ExcerptLine] = Field(default_factory=list)
    #: The rule's resolved values that raised the finding (``tcp/80``), set by a
    #: check whose condition is a port, so the proof can follow the objects to it.
    matched_values: list[str] = Field(default_factory=list)
    #: From the rule's own reference to the line stating each matched port.
    proof_chain: list[ProofStep] = Field(default_factory=list)


class RuleSide(BaseModel):
    """One of the two rules in a shadow or conflict, as the export names it."""

    policy_id: str
    name: str
    #: The id the export writes (``edit 292``); not the evaluation position.
    sequence: int | None = None
    #: Where the device evaluates it, and out of how many in that rulebase.
    position: int | None = None
    total: int | None = None
    action: str
    start_line: int | None = None
    end_line: int | None = None


class RuleFieldComparison(BaseModel):
    field: str
    earlier: str
    later: str
    #: ``same`` -- identical; ``inside`` -- the later rule's value is within
    #: the earlier's; ``opposite`` -- the actions differ.
    relation: str


class RuleRelation(BaseModel):
    """Which rule shadows which, why, and what to do about it.

    A shadow finding named only the rule that never matches; the rule that
    takes its traffic sat in one sentence of evidence with no line to open, and
    the advice -- "remove it, or reorder the pair" -- did not say which.
    """

    #: ``full-shadow`` | ``action-conflict``
    kind: str
    earlier: RuleSide
    later: RuleSide
    fields: list[RuleFieldComparison] = Field(default_factory=list)
    #: ``narrow_earlier`` | ``delete_later`` | ``conflict_blocks`` | ``conflict_permits``
    verdict_kind: str
    verdict: str
    #: Further earlier rules that also cover the later one, by name.
    also_covered_by: list[str] = Field(default_factory=list)
    #: One line saying why, for the findings list: "Interns already allowed by
    #: #105 (ID 73), which is always on".
    summary: str | None = None


class ComplianceMapping(BaseModel):
    framework: str
    control: str
    description: str


class Reference(BaseModel):
    title: str
    source: str
    url: str | None = None


class BenchmarkProfile(BaseModel):
    name: str
    category: str
    applies_to: list[str] = Field(default_factory=list)
    description: str
    virtual_constructs: list[str] = Field(default_factory=list)
    version: str | None = None
    status: str = "active"
    control_count: int = 0
    executable_control_count: int = 0
    source: str | None = None
    source_url: str | None = None
    source_status: str = "internal-mapping"
    coverage_status: str = "mapped-executable"
    coverage_note: str | None = None


class KnowledgeVersions(BaseModel):
    """Which rule and advisory catalogs a review ran against.

    A finding can change between two reviews of the same configuration only
    because the catalog changed, and a report that does not say which catalog
    it used cannot show that.  The version is what the catalog file declares;
    the fingerprint is a hash of the file itself, so a hand edit that did not
    bump the version is still visible.
    """

    rule_catalog_version: str | None = None
    rule_catalog_fingerprint: str | None = None
    vulnerability_catalog_version: str | None = None
    vulnerability_catalog_fingerprint: str | None = None
    vulnerability_record_count: int = 0


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    description: str
    evidence: list[Evidence]
    device_name: str | None = None
    device_type: str | None = None
    context_name: str | None = None
    context_type: str | None = None
    parent_device_name: str | None = None
    vlan_id: int | None = None
    interface_name: str | None = None
    zone: str | None = None
    rulebase_name: str | None = None
    policy_sequence: int | None = None
    #: The rule's place in evaluation order; ``policy_sequence`` is the export's
    #: own number, which on FortiGate is an id, not a place.
    policy_position: int | None = None
    direction: str | None = None
    attribution_confidence: str = "context"
    # Distinguishes a proven weakness from an absence of extractable evidence.
    # Severity remains the deterministic rule rating for backward compatibility.
    assessment_status: str = "confirmed"  # confirmed | manual_validation | informational
    #: How the condition was established.  ``observed`` means the export states
    #: it.  ``platform_default`` means the export is silent and the platform's
    #: documented default was asserted instead -- a claim about the device that
    #: the file does not itself make, so it is routed to manual validation and
    #: says so in its evidence.
    evidence_basis: str = "observed"  # observed | platform_default
    #: Why the fix-by priority is one band lower than the severity would give,
    #: while the severity itself stays the vendor's: an advisory whose
    #: vulnerable feature is installed but not enabled ("" = not lowered).
    priority_reduced_because: str = ""
    #: Set by a check that has observed the condition but cannot show from the
    #: export whether it is reachable -- a VPN proposal set while every tunnel
    #: is disabled, say.  Distinct from ``platform_default``, where the
    #: condition itself is asserted rather than observed, and from an
    #: informational finding, where the condition is proven inert.
    requires_manual_validation: bool = False
    #: How much of a multi-part control the export shows in place.
    #: ``partially_enabled`` -- some of it is configured and the finding is
    #: still open for the rest; the evidence says which part is which.
    configuration_state: str | None = None
    #: For a shadow or conflict: the rule that wins, the rule that loses, and
    #: the verdict.
    rule_relation: RuleRelation | None = None
    #: What to do about this one rule, written from the rule itself -- the
    #: services, sources and destinations it names. ``recommendation`` keeps the
    #: control's general advice, which report groups and tracker rows need.
    rule_advice: str | None = None
    #: Impact and remediation text a check supplies for itself, used in place of
    #: the wording the catalog holds for its control.  A control whose condition
    #: was observed and one whose condition could not be read from the export
    #: need different paragraphs -- the first states what the weakness costs,
    #: the second states what to go and check -- and a catalog keyed on the
    #: control id alone cannot tell them apart.  Left ``None`` by every check
    #: that is content with its control's wording, which is nearly all of them.
    impact_override: str | None = None
    recommendation_override: str | None = None
    benchmark_basis: list[str] = Field(default_factory=list)
    compliance: list[ComplianceMapping] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)


class FindingRisk(BaseModel):
    """The priority of one finding instance, and why it got it.

    Severity is the control's rating and never varies; risk is that severity
    placed where the subject actually sits, which is what lets a report say
    what to fix first rather than listing 231 equal Highs.
    """

    band: str  # P1 | P2 | P3 | P4
    score: int
    meaning: str
    severity: str
    #: internet | untrusted | internal | undetermined
    exposure: str = "undetermined"
    #: inbound | outbound | both | internal | unknown
    exposure_direction: str = "unknown"
    ease: str = "moderate"
    fix: str = "planned"
    rationale: list[str] = Field(default_factory=list)


class RemediationPlan(BaseModel):
    """How to fix one finding: the action, the risk in business terms, the
    steps, where on this vendor, how to verify and what can break."""

    control: str
    action: str
    business_risk: str
    steps: list[str] = Field(default_factory=list)
    where: str = ""
    vendor: str = ""
    verify: str = ""
    caution: str = ""
    standards: list[ComplianceMapping] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    #: ``False`` when no playbook covers the control and the plan was made from
    #: the finding's own recommendation.
    specific: bool = True


class UnderstandingFamily(BaseModel):
    """One kind of statement in the configuration and whether the tool read it."""

    key: str
    signature: str
    #: The block the statement sits in ("interface", "config system global");
    #: empty for a top-level statement.
    block: str = ""
    #: understood | not_understood | not_measured
    status: str
    line_count: int = 0
    lines: list[int] = Field(default_factory=list)
    samples: list[str] = Field(default_factory=list)
    #: The assessors' decision for this vendor: not_relevant | needs_check | "".
    decision: str = ""
    decision_note: str = ""
    decided_by: str = ""
    decided_at: str = ""


class ConfigUnderstanding(BaseModel):
    """The configuration the tool did not understand, measured family by family."""

    measured: bool = False
    syntax: str = ""
    statement_lines: int = 0
    understood_lines: int = 0
    not_understood_lines: int = 0
    family_count: int = 0
    not_understood_count: int = 0
    families: list[UnderstandingFamily] = Field(default_factory=list)
    note: str = ""


class FindingExplanation(BaseModel):
    """The finding in plain words, built from what the review proved.

    ``summary`` says what was found on this device; ``chain`` walks the proof
    lines as sentences; ``notes`` carries the points a reader would otherwise
    have to work out (port syntax, a name that contradicts its ports, objects
    shared with other rules, why a file cannot settle it); ``fix_at`` names
    where the change is made.
    """

    summary: str
    chain: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    fix_at: str | None = None
    #: ``rules`` (deterministic, always produced) or ``ai`` (a reviewed rewrite).
    generated_by: str = "rules"


class ExplainedFinding(Finding):
    impact: str = (
        "The condition can increase firewall operational risk or reduce assurance that the configuration "
        "matches approved security standards."
    )
    recommendation: str
    executive_summary: str
    #: Assigned after explanation, once the subject's exposure is known.
    risk: FindingRisk | None = None
    remediation: RemediationPlan | None = None
    #: Plain-language explanation of this instance; see ``finding_explainer``.
    explanation: FindingExplanation | None = None


class CustomCheckResult(BaseModel):
    id: str
    title: str
    expected: str
    operator: str
    passed: bool
    evidence: str
    #: What the row actually resolved to. `passed` alone cannot say "the row
    #: could not be interpreted" or "nothing here checks that", and a checklist
    #: that answers those with False is claiming a failure it did not observe.
    #: One of: pass | fail | confirm_mapping | unmapped | unreadable.
    status: str = "pass"
    #: The client's own reference for the row, where their sheet carried one.
    reference: str = ""
    #: The control this row was answered by, and how the mapping was reached.
    matched_control: str | None = None
    match_score: float | None = None
    #: `pinned` (the row named the control), `confirmed` (an assessor agreed
    #: earlier) or `proposed` (neither -- so it is not an answer yet).
    match_basis: str = ""
    #: The controls offered when the mapping is not settled, best first.
    candidates: list[str] = Field(default_factory=list)
    #: How the row was read back to the reader, so a wrong reading is visible.
    interpreted_as: str = ""


class ManualValidationTask(BaseModel):
    id: str
    finding_id: str
    title: str
    device_name: str | None = None
    context_name: str | None = None
    #: Why the configuration file cannot settle this control. Without it the
    #: item reads as a parser failure rather than a genuine evidence gap.
    why_manual: str = ""
    instructions: list[str] = Field(default_factory=list)
    evidence_required: list[str] = Field(default_factory=list)
    #: Platform commands that answer the question, as ``Vendor: command``.
    commands: list[str] = Field(default_factory=list)
    pass_criteria: str
    fail_criteria: str
    status: str = "open"  # open | pass | fail | not_applicable | unable_to_verify
    assessor_notes: str = ""
    evidence_record: str = ""


class ComplianceControlResult(BaseModel):
    framework: str
    control: str
    description: str
    status: str = "fail"
    devices: list[str] = Field(default_factory=list)
    finding_ids: list[str]
    finding_titles: list[str]
    highest_severity: Severity
    finding_count: int


class ComplianceSummary(BaseModel):
    controls: list[ComplianceControlResult] = Field(default_factory=list)
    framework_counts: dict[str, int] = Field(default_factory=dict)
    status_counts: dict[str, int] = Field(default_factory=dict)


class RelationshipLink(BaseModel):
    link_type: str
    name: str
    detail: str


class PolicyRelationship(BaseModel):
    policy_id: str
    policy_name: str
    action: str
    #: The relationship view is an inventory of what the rulebase declares, not
    #: a list of findings, so a dormant rule belongs in it -- labelled, so the
    #: reader is not left to assume every path shown is live.
    disabled: bool = False
    device_name: str | None = None
    context_name: str | None = None
    context_type: str | None = None
    rulebase_name: str | None = None
    sequence: int | None = None
    attached_interface: str | None = None
    direction: str | None = None
    source_zones: list[RelationshipLink] = Field(default_factory=list)
    destination_zones: list[RelationshipLink] = Field(default_factory=list)
    source_interfaces: list[RelationshipLink] = Field(default_factory=list)
    destination_interfaces: list[RelationshipLink] = Field(default_factory=list)
    source_objects: list[RelationshipLink] = Field(default_factory=list)
    destination_objects: list[RelationshipLink] = Field(default_factory=list)
    services: list[RelationshipLink] = Field(default_factory=list)
    nat_policies: list[RelationshipLink] = Field(default_factory=list)
    vpn: list[RelationshipLink] = Field(default_factory=list)
    routes: list[RelationshipLink] = Field(default_factory=list)


class TopologySegment(BaseModel):
    id: str
    label: str
    device_name: str | None = None
    context_name: str | None = None
    interface_name: str
    parent_interface: str | None = None
    vlan_id: int | None = None
    zone: str | None = None
    ip_address: str | None = None
    network_prefixes: list[str] = Field(default_factory=list)
    evidence_status: str = "normalized"


class TopologyTrafficPath(BaseModel):
    id: str
    policy_id: str
    policy_name: str
    action: str
    services: list[str] = Field(default_factory=list)
    source_segment_ids: list[str] = Field(default_factory=list)
    destination_segment_ids: list[str] = Field(default_factory=list)
    source_labels: list[str] = Field(default_factory=list)
    destination_labels: list[str] = Field(default_factory=list)
    rulebase_name: str | None = None
    sequence: int | None = None
    evidence_status: str = "partial"
    gaps: list[str] = Field(default_factory=list)


class RelationshipSummary(BaseModel):
    policies: list[PolicyRelationship] = Field(default_factory=list)
    total_links: int = 0
    topology_segments: list[TopologySegment] = Field(default_factory=list)
    topology_paths: list[TopologyTrafficPath] = Field(default_factory=list)
    unresolved_path_count: int = 0


class CoverageMatrixItem(BaseModel):
    area: str
    status: str
    automation_level: str
    evidence_basis: str
    manual_review: str
    supported_vendors: list[str] = Field(default_factory=list)


class CoverageMatrix(BaseModel):
    items: list[CoverageMatrixItem] = Field(default_factory=list)
    status_counts: dict[str, int] = Field(default_factory=dict)


class PolicyConflict(BaseModel):
    id: str
    conflict_type: str
    earlier_policy_id: str
    earlier_policy_name: str
    later_policy_id: str
    later_policy_name: str
    earlier_sequence: int | None = None
    later_sequence: int | None = None
    #: Places in evaluation order ("#N" everywhere); the sequences are ids.
    earlier_position: int | None = None
    later_position: int | None = None
    #: The time windows the two rules are limited to, as described for a reader
    #: ("always", "schedule “X” (ended 30 Nov 2025)").
    earlier_schedule: str | None = None
    later_schedule: str | None = None
    rulebase_name: str | None = None
    scope: str
    source_overlap: list[str] = Field(default_factory=list)
    destination_overlap: list[str] = Field(default_factory=list)
    service_overlap: list[str] = Field(default_factory=list)
    earlier_action: str
    later_action: str
    confidence: str = "confirmed"
    explanation: str
    device_name: str | None = None
    context_name: str | None = None


class PolicyConflictSummary(BaseModel):
    conflicts: list[PolicyConflict] = Field(default_factory=list)
    type_counts: dict[str, int] = Field(default_factory=dict)
    #: Rulebases whose ordering was **not** compared, and why.  Shadow analysis
    #: compares every rule against every earlier rule in the same scope, so an
    #: 8,842-rule ACL is 39 million comparisons and the review never returns.
    #: A scope that is skipped is recorded here rather than silently producing
    #: "no conflicts", which would read as a clean result.
    not_analysed: list[str] = Field(default_factory=list)


class ReachabilityEvidence(BaseModel):
    stage: str
    detail: str
    status: str = "confirmed"


class ReachabilityPath(BaseModel):
    id: str
    policy_id: str
    policy_name: str
    action: str
    original_sources: list[str] = Field(default_factory=list)
    original_destinations: list[str] = Field(default_factory=list)
    effective_sources: list[str] = Field(default_factory=list)
    effective_destinations: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    nat_policy_ids: list[str] = Field(default_factory=list)
    route_destination: str | None = None
    route_gateway: str | None = None
    egress_interface: str | None = None
    destination_vlan_id: int | None = None
    destination_zone: str | None = None
    status: str = "unresolved"
    confidence: str = "limited"
    evidence: list[ReachabilityEvidence] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    device_name: str | None = None
    context_name: str | None = None


class ReachabilitySummary(BaseModel):
    paths: list[ReachabilityPath] = Field(default_factory=list)
    status_counts: dict[str, int] = Field(default_factory=dict)
    orphan_nat_policy_ids: list[str] = Field(default_factory=list)
    ambiguous_nat_path_count: int = 0
    #: Rulebases whose per-rule path was not traced, and why.  A rulebase too
    #: large to trace must say so: an empty path list would otherwise read as
    #: "nothing was unreachable".
    not_analysed: list[str] = Field(default_factory=list)


class ExpandedObjectValue(BaseModel):
    value: str
    value_type: str
    provenance: list[str] = Field(default_factory=list)


class PolicyObjectExpansion(BaseModel):
    policy_id: str
    policy_name: str
    sources: list[ExpandedObjectValue] = Field(default_factory=list)
    destinations: list[ExpandedObjectValue] = Field(default_factory=list)
    services: list[ExpandedObjectValue] = Field(default_factory=list)
    diagnostics: list[str] = Field(default_factory=list)


class ObjectExpansionSummary(BaseModel):
    policies: list[PolicyObjectExpansion] = Field(default_factory=list)
    expanded_reference_count: int = 0
    unresolved_reference_count: int = 0
    circular_reference_count: int = 0
    diagnostics: list[str] = Field(default_factory=list)


class AnalysisCoverageArea(BaseModel):
    area: str
    status: str
    score: int
    max_score: int
    evidence: str
    gap: str | None = None


class AnalysisCoverage(BaseModel):
    score: int = 0
    confidence: str = "limited"
    status: str = "limited-evidence"
    detected_format: str = "unknown"
    summary: str = "Analysis coverage has not been assessed."
    evidence_counts: dict[str, int] = Field(default_factory=dict)
    areas: list[AnalysisCoverageArea] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    unsupported_capabilities: list[str] = Field(default_factory=list)


class FlowRuleReference(BaseModel):
    """One rule a network-flow test case matched, named so it can be found."""

    policy_id: str
    policy_name: str
    sequence: int | None = None
    #: Place in evaluation order ("#N"); ``sequence`` is the export's own number.
    position: int | None = None
    rulebase_name: str | None = None
    action: str = "allow"
    detail: str
    #: Proof of configuration: the line in the supplied export that declares
    #: this rule, so a reader can go straight to it rather than searching a
    #: 60,000-line file by rule name.
    raw_line_number: int | None = None
    raw_snippet: str | None = None
    #: The rule text the parser captured. For an ACL, whose rule is a single
    #: config line, this matches the export verbatim and locates it exactly.
    raw_rule_line: str | None = None
    #: The rule's block and the export around its declaration, as a finding's
    #: evidence carries them, so a test case can be shown the same way.
    rule_start_line: int | None = None
    rule_end_line: int | None = None
    raw_excerpt: list[ExcerptLine] = Field(default_factory=list)
    #: ``explicit`` when the rule names the condition.  ``implied`` when it
    #: permits the condition only because a dimension is unrestricted -- true,
    #: but remediated by fixing the unrestricted dimension, not this rule.
    basis: str = "explicit"


class FlowTestResult(BaseModel):
    """The outcome of one network-flow test case on one device or context.

    Carries ``pass`` as well as ``fail`` so that a clean rulebase is reported as
    having been tested rather than as silence.
    """

    id: str
    title: str
    question: str
    #: The finding in plain words, and why it matters (the report's Impact).
    statement: str = ""
    impact: str = ""
    nipper_issue: str | None = None
    category: str
    severity: Severity
    status: str = "not_assessed"  # fail | pass | not_assessed
    device_name: str | None = None
    context_name: str | None = None
    evaluated_rules: int = 0
    matched_rules: int = 0
    implied_rules: int = 0
    matches: list[FlowRuleReference] = Field(default_factory=list)
    truncated_matches: int = 0
    #: The first matched rule in plain words; see ``finding_explainer``.
    explanation: FindingExplanation | None = None
    #: Disabled rules that would match if re-enabled.  They never change the
    #: status -- a rule that is off permits no traffic -- but reporting them
    #: keeps a pass from being read as "nothing here to look at".
    disabled_matches: int = 0
    disabled_rules: list[FlowRuleReference] = Field(default_factory=list)
    rationale: str = ""
    remediation: str = ""
    scope_note: str = ""
    #: Exactly what the test case looked for, as ``service (proto/port)``.
    #: The list is the definition of the test; publishing it is what lets a
    #: reader tell whether their own concern was covered.
    definition: list[str] = Field(default_factory=list)


class FlowAssessmentSummary(BaseModel):
    results: list[FlowTestResult] = Field(default_factory=list)
    status_counts: dict[str, int] = Field(default_factory=dict)
    evaluated_rule_count: int = 0
    #: Disabled allow rules held out of the population, stated in the report so
    #: the exclusion is disclosed rather than silent.
    excluded_disabled_rule_count: int = 0
    test_case_count: int = 0


class ObservationRow(BaseModel):
    label: str
    value: str
    #: ``True`` where the value is the thing worth noticing -- no antivirus
    #: profile, TLS not decrypted -- so the surface can mark it without the
    #: reader hunting for it.
    concern: bool = False


class SubjectObservation(BaseModel):
    """What the tool examined on the thing a finding is about.

    Keyed on the evidence location so any finding can find its own working. A
    finding whose location is more specific than the subject -- evidence on
    ``interfaces.port10.management_services`` against a subject of
    ``interfaces.port10`` -- resolves by longest matching prefix.
    """

    subject_id: str
    subject_kind: str  # rule | interface | account | service | object | route | vpn | device | ...
    subject_name: str
    rows: list[ObservationRow] = Field(default_factory=list)


class RescanVerification(BaseModel):
    finding_id: str
    title: str
    severity: Severity
    #: ``not_verified``: a rule-usage finding the rescan could not check
    #: because no hit-count export was supplied with it.
    status: str  # still_present | resolved | not_verified
    fingerprint: str | None = None


class RiskMatrixCell(BaseModel):
    """One cell of the Impact x Ease matrix."""

    severity: str
    ease: str
    count: int


class RiskPriorityItem(BaseModel):
    """One row of the "fix these first" table."""

    finding_id: str
    title: str
    band: str
    score: int
    severity: str
    exposure: str
    exposure_direction: str
    fix: str
    #: Every instance of this control in the review.
    instances: int
    #: How many of them share the band shown, so "x152" next to an
    #: internet-facing P1 cannot be read as 152 internet-facing rules.
    instances_at_band: int = 0
    where: str = ""


class RiskSummary(BaseModel):
    """What to fix first, and the matrix the ordering comes from."""

    band_counts: dict[str, int] = Field(default_factory=dict)
    exposure_counts: dict[str, int] = Field(default_factory=dict)
    matrix: list[RiskMatrixCell] = Field(default_factory=list)
    priorities: list[RiskPriorityItem] = Field(default_factory=list)
    #: Stated in the report so a reader knows what the ordering does and does
    #: not account for.
    basis: str = ""


class TopologyNode(BaseModel):
    """One thing on the network map: the device, a segment, a router, a peer."""

    id: str
    #: device | segment | router | internet | vpn
    kind: str
    label: str
    sublabel: str = ""
    #: internet | untrusted | internal | unclassified -- segments only.  A
    #: segment the export does not type is ``unclassified``, never assumed
    #: internal.
    exposure: str = ""
    zone_type: str | None = None
    interfaces: list[dict] = Field(default_factory=list)
    #: Networks the node holds: a segment's connected prefixes, or the
    #: destinations a router is the next hop for.
    networks: list[str] = Field(default_factory=list)


class TopologyLink(BaseModel):
    source: str
    target: str
    #: interface | route | default-route | vpn
    kind: str
    label: str = ""


class TopologyFlow(BaseModel):
    """The allow rules from one segment to another, and what they carry."""

    source: str
    target: str
    rule_count: int
    rule_names: list[str] = Field(default_factory=list)
    #: Every rule in the flow, so the map can list and open them all.
    rule_ids: list[str] = Field(default_factory=list)
    finding_count: int = 0
    #: Highest priority band among those findings, P1 highest.
    top_band: str | None = None


class ContextTopology(BaseModel):
    context_name: str
    device_label: str
    nodes: list[TopologyNode] = Field(default_factory=list)
    links: list[TopologyLink] = Field(default_factory=list)
    flows: list[TopologyFlow] = Field(default_factory=list)
    #: What the map leaves out and why, so an empty area is not read as an
    #: empty network.
    notes: list[str] = Field(default_factory=list)


class NetworkTopology(BaseModel):
    contexts: list[ContextTopology] = Field(default_factory=list)


class ReviewResult(BaseModel):
    review_type: str = "scan"
    baseline_review_id: str | None = None
    rescan_verifications: list[RescanVerification] = Field(default_factory=list)
    vendor: str
    inventory: CommonFirewallModel
    inventory_contexts: list[CommonFirewallModel] = Field(default_factory=list)
    applied_benchmarks: list[BenchmarkProfile] = Field(default_factory=list)
    #: ``None`` on reviews stored before catalogs were stamped.
    knowledge_versions: KnowledgeVersions | None = None
    findings: list[ExplainedFinding]
    finding_status_counts: dict[str, int] = Field(default_factory=dict)
    manual_validation_tasks: list[ManualValidationTask] = Field(default_factory=list)
    custom_checks: list[CustomCheckResult] = Field(default_factory=list)
    compliance_summary: ComplianceSummary = Field(default_factory=ComplianceSummary)
    relationship_summary: RelationshipSummary = Field(default_factory=RelationshipSummary)
    coverage_matrix: CoverageMatrix = Field(default_factory=CoverageMatrix)
    analysis_coverage: AnalysisCoverage = Field(default_factory=AnalysisCoverage)
    object_expansion: ObjectExpansionSummary = Field(default_factory=ObjectExpansionSummary)
    reachability_summary: ReachabilitySummary = Field(default_factory=ReachabilitySummary)
    policy_conflict_summary: PolicyConflictSummary = Field(default_factory=PolicyConflictSummary)
    flow_assessment: FlowAssessmentSummary = Field(default_factory=FlowAssessmentSummary)
    observations: list[SubjectObservation] = Field(default_factory=list)
    risk_summary: RiskSummary = Field(default_factory=RiskSummary)
    #: ``None`` on reviews stored before the map existed; built on read.
    topology: NetworkTopology | None = None
    #: What the device is -- firewall, router, switch -- and what its platform
    #: calls a virtual context (VDOM, VSYS). Filled on review and on read.
    device_kind: str | None = None
    context_word: str | None = None
    #: Set when the configuration was extracted from a Word or PDF document:
    #: what was extracted, from where, and what was removed or rejoined.
    source_document: dict | None = None
    config_understanding: ConfigUnderstanding = Field(default_factory=ConfigUnderstanding)
    summary: str
