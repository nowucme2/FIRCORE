from datetime import datetime
import ipaddress
import re
from abc import ABC, abstractmethod

from frr.application.rule_positions import describe_schedule, is_always, is_never, policy_ref, schedule_end
from frr.application.flow_assessment import (
    WIDE_RANGE_REPORT,
    category_match,
    matched_test_cases,
    notable_services_in,
    wide_port_spans,
)
from frr.application.flow_catalog import CLEAR_TEXT, DATABASE, REMOTE_DESKTOP, ServiceCategory
from frr.application.exposure import ContextExposure, ExposureEngine
from frr.application.flow_semantics import address_shape, display_value, flatten_address_values, is_negated, service_shape
from frr.application.rule_advice import rule_advice
from frr.application.rule_catalog import RuleCatalog, RuleDefinition
from frr.application.rule_qualifiers import qualifier_relation, qualifier_signature
from frr.domain.common_model import CommonFirewallModel, FirewallVendor, SecurityPolicy
from frr.domain.findings import Evidence, Finding, Severity
from frr.application.text import plural


def is_layer2_port(interface) -> bool:
    """True for a switchport, which has no address, zone or policy binding.

    An access port assigned to a VLAN is complete as it stands; assessing it
    against layer-3 interface expectations turns every port on a switch into a
    finding.
    """
    return interface.interface_type == "switchport"


#: Configuration statements that declare a management service, per vendor form.
#: A check names the statement it read so the report can quote that line rather
#: than the best-scoring line that happens to share a word with the finding.
_SERVICE_STATEMENTS = {
    "telnet": ["set admin-telnet", "telnet", "transport input", "set allowaccess"],
    "http": ["set admin-http", "ip http server", "http server", "http", "set allowaccess"],
    "https": ["set admin-https", "ip http secure-server", "http server", "set allowaccess"],
    "ssh": ["set admin-ssh", "ssh", "ip ssh", "set allowaccess"],
    "snmp": ["snmp-server", "set allowaccess", "config system snmp"],
    "ftp": ["ftp", "set allowaccess"],
    "tftp": ["tftp-server", "set allowaccess"],
    "finger": ["finger", "set allowaccess"],
    "rsh": ["rsh", "set allowaccess"],
    "rlogin": ["rlogin", "set allowaccess"],
    "xnm-clear-text": ["xnm-clear-text", "set allowaccess"],
}


def service_value_anchors(values: list[str]) -> list[str]:
    """The service values a rule's own lines could carry, most specific first.

    A check offers the value it read so the proof can be the line that states
    it. The expanded model rewrites a service as what it resolved to, and on
    PAN-OS that reads `application-default (smtp)` -- a string no line in the
    export contains. The rule writes `<member>smtp</member>`, so the resolved
    name is offered after the whole value.
    """
    anchors: list[str] = []
    for value in values:
        text = (value or "").strip()
        if not text or text.lower() == "any":
            continue
        anchors.append(text)
        if "(" not in text:
            continue
        for part in re.findall(r"[A-Za-z0-9_.:/-]+", text):
            if len(part) > 2 and part.lower() not in {"application-default", "tcp", "udp"}:
                anchors.append(part)
    return anchors


def service_statements(service: str) -> list[str]:
    key = (service or "").strip().lower()
    return _SERVICE_STATEMENTS.get(key, [key, "set allowaccess"])


#: Port -> the name a reader recognises, for the file-transfer control.
_PORT_NAMES = {20: "ftp-data (tcp/20)", 21: "ftp (tcp/21)", 69: "tftp (udp/69)",
               80: "http (tcp/80)", 443: "https (tcp/443)", 445: "smb (tcp/445)",
               873: "rsync (tcp/873)"}


def device_scope_control_ids() -> set[str]:
    """Controls configured once for the whole appliance, not per rule.

    Published so a deliverable can tell the difference between a control that
    failed and one that could not be reached because the supplied file is a
    single virtual context.
    """
    return {
        check.id
        for check in globals().values()
        if isinstance(check, type)
        and issubclass(check, DeterministicCheck)
        and getattr(check, "id", None)
        and getattr(check, "scope", "context") == "device"
    }


def describe_policy(policy, limit: int = 3) -> str:
    """A rule in one readable line, for the evidence column.

    Evidence used to carry ``policy.raw`` -- the whole rule block joined with
    semicolons, UUIDs and all -- so a reader had to parse vendor syntax to
    learn what the rule permitted:

        Broad service: set status enable; set name "ISO-RULE to MANAGEMENT-VDOM";
        set uuid 67fd0528-80ba-51ef-bf15-25f...

    The evidence table is what a reader looks at first, so it states the rule in
    the terms the finding is about: who, to what, over which service. The exact
    export line is still available as config proof.
    """

    def summarize(values: list[str], addresses: bool = False) -> str:
        if addresses:
            # Count and show individual addresses.  One element can be a whole
            # expanded group, so "and 75 more" used to mean 75 *objects* while
            # the line already showed 207 addresses -- and a single cell reached
            # 3,191 characters in the Word report.
            values = flatten_address_values(values)
        negated = [value for value in values if is_negated(value)]
        if negated and len(negated) == len(values):
            # `dstaddr-negate`: one "any except" for the whole list, not one per value.
            names = [display_value(value)[len("any except "):] for value in negated]
            shown = ", ".join(names[:limit])
            return f"any except {shown}" + (f" and {len(names) - limit} more" if len(names) > limit else "")
        if not values:
            # An empty match list is how every vendor in scope writes "any":
            # Sophos omits <SourceNetworks>, pf omits <source>, FortiOS never
            # leaves it blank at all.  Every check reads it that way -- the
            # broad-scope checks fire *because* the list is empty -- so the
            # evidence has to say the same thing.  Printing "not extracted"
            # here made a finding contradict itself in its own evidence row
            # ("Unrestricted source. Rule ... allows not extracted to ..."),
            # which reads as a parser failure rather than as a real exposure.
            return "any"
        # `10.211.53.11 255.255.255.255` is how FortiOS stores a host and is
        # not how anybody reads one.
        rendered = [address_shape(value).label for value in values] if addresses else [display_value(value) for value in values]
        shown = ", ".join(rendered[:limit])
        extra = len(rendered) - limit
        return f"{shown} and {extra} more" if extra > 0 else shown

    where = ""
    if policy.source_zones or policy.destination_zones:
        where = f" [{summarize(policy.source_zones)} to {summarize(policy.destination_zones)}]"
    number = policy_ref(policy)
    sequence = f" {number}" if number else ""
    state = "" if not policy.disabled else " (disabled)"
    verb = {"allow": "allows", "deny": "denies", "drop": "drops", "reject": "rejects"}.get(
        policy.action, f"{policy.action}s"
    )
    identities = getattr(policy, "matched_identities", None) or []
    who = f", for {summarize(list(identities))}" if identities else ""
    return (
        f'Rule "{policy.name}"{sequence}{state}{where} {verb} '
        f"{summarize(policy.sources, addresses=True)} to "
        f"{summarize(policy.destinations, addresses=True)} on {summarize(policy.services)}{who}"
    )


class DeterministicCheck(ABC):
    id: str

    #: ``"device"`` marks a control that is configured once for the whole
    #: appliance (FortiOS ``config global``, an ASA system context, a PAN-OS
    #: shared device setting).  Those checks run only against the physical
    #: target: evaluating them again for every virtual context repeats one
    #: device-wide condition N times and, when the virtual context simply does
    #: not carry the setting, reports it as unverifiable.  ``"context"`` marks
    #: a control that is genuinely configured per virtual context.
    scope: str = "context"

    #: ``"expanded"`` receives the model after object expansion, where a policy's
    #: sources and destinations hold resolved addresses -- what almost every
    #: check wants to reason about.  ``"raw"`` receives the parsed model, where
    #: they still hold the object names the operator wrote.  A check about the
    #: object references themselves cannot use the expanded form: a name that
    #: resolved has been replaced by its value and would read as unreferenced.
    model_form: str = "expanded"

    def __init__(self, catalog: RuleCatalog | None = None) -> None:
        self.catalog = catalog or RuleCatalog.load()

    @property
    def rule(self) -> RuleDefinition:
        return self.catalog.get(self.id)

    @property
    def enabled(self) -> bool:
        return self.rule.enabled

    @abstractmethod
    def run(self, model: CommonFirewallModel) -> list[Finding]:
        raise NotImplementedError

    def policy_target(self, policy) -> dict:
        """Attribution that lets a reader find the rule this finding is about.

        Without the rulebase and sequence a policy finding names a condition but
        not where to fix it, which on a 1,434-rule export means searching by
        name.  Every policy-derived finding carries them.
        """
        return {
            "rulebase_name": policy.rulebase_name,
            "policy_sequence": policy.sequence,
            "interface_name": policy.attached_interface,
            "direction": policy.direction,
        }

    def interface_target(self, interface) -> dict:
        return {
            "interface_name": interface.name,
            "zone": interface.zone,
            "vlan_id": interface.vlan_id,
        }

    def finding(
        self,
        finding_id: str,
        evidence: list[Evidence],
        title_values: dict[str, str] | None = None,
        target_values: dict[str, object] | None = None,
    ) -> Finding:
        rule = self.rule
        # A control that reports the absence of a setting from the export says
        # so in the catalog rather than leaving it to be read out of its own
        # title.  A check that has already decided for this instance -- a rule
        # whose logging setting a manager holds, say -- keeps its own answer.
        fields = dict(target_values or {})
        if rule.assessment == "manual_validation":
            fields.setdefault("requires_manual_validation", True)
            fields.setdefault("evidence_basis", "not_observable")
        return Finding(
            id=finding_id,
            severity=rule.severity,
            # A catalog description states the condition in general. Where a
            # check has measured this particular object -- which protocol,
            # which ports, how many rules use it -- it says that instead, the
            # way `impact_override` already replaces the general impact.
            title=fields.pop("title", None) or rule.title.format(**(title_values or {})),
            description=fields.pop("description", rule.description),
            evidence=evidence,
            benchmark_basis=rule.benchmarks,
            compliance=rule.compliance,
            references=rule.references,
            **fields,
        )


def _join(values: list[str]) -> str:
    """``[a, b, c]`` -> ``"a, b and c"``, for a sentence rather than a list."""
    if not values:
        return ""
    if len(values) == 1:
        return values[0]
    return f"{', '.join(values[:-1])} and {values[-1]}"


#: Address values that place no limit on a policy dimension.
_ANY_ADDRESS = {"any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"}


def _is_any_address(values: list[str]) -> bool:
    """True when the dimension is unrestricted, including when it is empty.

    A parser that extracted no value for a dimension has not shown a
    restriction, and the vendors write the unrestricted case as `any`, `all` or
    the default route.
    """
    lowered = {value.strip().lower() for value in values}
    return not lowered or bool(_ANY_ADDRESS.intersection(lowered))


class AnyAnyAllowCheck(DeterministicCheck):
    id = "FRR-POLICY-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            any_source = not policy.sources or "any" in [value.lower() for value in policy.sources]
            any_destination = not policy.destinations or "any" in [value.lower() for value in policy.destinations]
            any_service = not policy.services or "any" in [value.lower() for value in policy.services]
            if any_source and any_destination and any_service:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{policy.id}",
                        evidence=[Evidence(location=policy.id, detail=describe_policy(policy))],
                        title_values={"policy_name": policy.name},
                        target_values=self.policy_target(policy),
                    )
                )
        return findings


#: A rule a manager expanded into hundreds of entries would otherwise carry
#: hundreds of evidence lines.  Enough are listed to prove the finding and to
#: locate it in the config; the rest are counted.
_LOGGING_EVIDENCE_LIMIT = 5


class _RuleLoggingCheck(DeterministicCheck):
    """A rule the device evaluates that records nothing about what it matched.

    Two controls are this shape -- FRR-LOG-001 for allow rules, FRR-POLICY-005
    for deny rules -- and a Firepower-managed ASA shows why neither can simply
    look for a missing keyword.  That chassis parsed into 3358 permit entries
    and 48 deny entries without one, and almost none was a demonstrated
    failure: 88 belonged to route-map match lists that filter routes rather
    than packets, the permit entries were generated from 1154 written rules
    whose logging setting the manager holds and does not export, and 26 of the
    deny entries state their setting outright in ``event-log``.

    So three conditions separate a rule that fails from an entry that merely
    lacks a keyword: the list must be bound to a traffic path, the rule is
    reported once however many entries a manager expanded it into, and where
    the export cannot show the setting the finding says it could not verify
    rather than that the rule failed.

    A fourth judgement decides what each finding is worth.  A rule the export
    places wholly inside the network is rated low: the condition is identical,
    but it is a record-keeping gap rather than an unrecorded path across a
    trust boundary, and a reader handed 1,132 of the first at the priority of
    the 8 of the second cannot tell which to start with.

    Where one entry is one rule and the export states the setting -- FortiOS,
    PAN-OS, Junos, Sophos, a hand-written ACL -- only that last judgement
    applies and the controls report what they always reported.
    """

    #: The rule actions this control assesses.
    actions: frozenset[str] = frozenset()
    #: What the finding says the rule does, where the export states the setting.
    condition: str = ""
    #: What follows "If it does not, ..." where the export does not state it.
    unverified_consequence: str = ""

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        exposure_engine = ExposureEngine()
        context_exposure = exposure_engine.context_exposure(model)
        findings: list[Finding] = []
        #: Entries a manager expanded from one written rule, keyed by that
        #: rule, so the rule is reported once however many entries it became.
        grouped: dict[str, list[SecurityPolicy]] = {}
        for policy in model.security_policies:
            if policy.disabled or policy.action not in self.actions:
                continue
            # A list the device does not bind to a traffic path never sees a
            # packet, so it has no traffic to record.
            if not policy.enforced:
                continue
            if policy.logging_enabled:
                continue
            if policy.rule_uid:
                grouped.setdefault(policy.rule_uid, []).append(policy)
                continue
            findings.append(
                self._finding_for(policy, [policy], exposure_engine, context_exposure)
            )
        for entries in grouped.values():
            findings.append(
                self._finding_for(entries[0], entries, exposure_engine, context_exposure)
            )
        return findings

    def _exposure_level(
        self,
        entries: list["SecurityPolicy"],
        exposure_engine: ExposureEngine,
        context_exposure: ContextExposure,
    ) -> str:
        """Where the rule sits, taking the most exposed entry it expanded into.

        A rule reported once for 95 generated entries is only as contained as
        its least contained entry, and a rule the export cannot place is never
        treated as internal -- assuming containment would quietly downgrade a
        real exposure, which is the one mistake this rating must not make.
        """
        levels = {
            exposure_engine.rule_exposure(entry, context_exposure).level for entry in entries
        }
        for level in ("internet", "untrusted", "undetermined"):
            if level in levels:
                return level
        return "internal"

    def _finding_for(
        self,
        policy: SecurityPolicy,
        entries: list["SecurityPolicy"],
        exposure_engine: ExposureEngine,
        context_exposure: ContextExposure,
    ) -> Finding:
        evidence = [
            Evidence(location=entry.id, detail=describe_policy(entry))
            for entry in entries[:_LOGGING_EVIDENCE_LIMIT]
        ]
        if len(entries) > _LOGGING_EVIDENCE_LIMIT:
            evidence.append(
                Evidence(
                    location=policy.rule_uid or policy.id,
                    detail=(
                        f"{len(entries)} configuration entries were generated from this rule; "
                        f"the first {_LOGGING_EVIDENCE_LIMIT} are listed."
                    ),
                )
            )
        finding = self.finding(
            finding_id=f"{self.id}:{policy.rule_uid or policy.id}",
            evidence=evidence,
            title_values={"policy_name": policy.name},
            target_values=self.policy_target(policy),
        )
        containment = (
            " Both sides of this rule are inside the network, so the gap is a record-keeping "
            "one rather than an unrecorded path across a trust boundary."
            if self._exposure_level(entries, exposure_engine, context_exposure) == "internal"
            else ""
        )
        if containment:
            finding = finding.model_copy(
                update={
                    "severity": Severity.LOW,
                    "description": f"{self.condition}{containment}",
                }
            )
        if policy.logging_observable:
            return finding
        # The keyword is absent from every entry a manager generates, whether
        # the rule logs or not, so its absence proves nothing.  Saying the rule
        # fails would assert what the file cannot show.
        return finding.model_copy(
            update={
                "title": f"Rule logging could not be verified: {policy.name}",
                "description": (
                    "This rule was generated by a central manager, which holds the logging "
                    "setting and does not write it into the device export. Whether matching "
                    "traffic is recorded cannot be determined from this file." + containment
                ),
                "assessment_status": "manual_validation",
                "evidence_basis": "not_observable",
                "requires_manual_validation": True,
                "impact_override": (
                    "If the managing console records connections for this rule, the rule meets "
                    "the control and no change is needed. If it does not, "
                    f"{self.unverified_consequence} and an incident that travelled this path "
                    "cannot be reconstructed."
                ),
                "recommendation_override": (
                    "This is a verification step, not a change. Open the access control policy in "
                    "the managing console, select this rule, and read its logging setting: "
                    "connections must be logged at end of connection and sent to the approved "
                    "collector. One check settles every rule in the same policy. Change the "
                    "setting only where that check shows logging is off."
                ),
            }
        )


class MissingRuleLoggingCheck(_RuleLoggingCheck):
    id = "FRR-LOG-001"
    actions = frozenset({"allow"})
    condition = "An enabled allow rule does not record matching traffic."
    unverified_consequence = (
        "traffic the rule permits leaves no record, so its business need cannot be revalidated"
    )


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


class WeakSnmpManagementCheck(DeterministicCheck):
    """Clear-text SNMP: a v1/v2c version in use, or a community string set.

    This fired on the *presence* of SNMP alone.  Measured across the export
    corpus, 38 of the 148 devices running SNMP were reported as using it in
    clear text while their export said the opposite -- a FortiGate with an
    empty ``config system snmp community`` block and a v3 user at ``set
    security-level auth-priv``, an IOS switch whose only statements are
    ``snmp-server group Auth v3 priv`` and ``snmp-server host ... version 3
    priv``.  Both the version and the community strings are parsed, and they
    decide it.

    What makes SNMP clear-text is the community string, not the service: v1
    and v2c send it with every poll, and a community configured on a device
    that also speaks v3 still leaves the v1/v2c path open.  A v3-only device
    has no community to send, so it is not this finding.  Whether its
    monitoring access is otherwise restricted is ``FRR-SNMP-001``, and where
    the export does not settle the version that control raises it for manual
    validation rather than this one asserting a version it never read.
    """

    id = "FRR-MGMT-002"
    scope = "device"

    #: The line that carries a community string, per vendor form, most
    #: specific first.  A community is the proof; a host line is not, because
    #: `snmp-server host ... version 3 priv` is one too.
    _COMMUNITY_STATEMENTS = [
        "snmp-server community",
        "config system snmp community",
        "set snmp community",
        "snmp community",
        "set community",
    ]

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        snmp = model.snmp
        reachable = "snmp" in {service.lower() for service in model.management_services}
        if not reachable and not snmp.enabled:
            return []

        versions = {version.lower() for version in snmp.versions}
        clear_versions = sorted(versions & {"v1", "v2c"})
        if not clear_versions and not snmp.communities:
            # Either v3 only, or the export names no version at all.  Neither
            # is evidence of a community string crossing the network.
            return []

        measured: list[str] = []
        anchors: list[str] = []
        if snmp.communities:
            named = _join(sorted(snmp.communities))
            noun = "community string" if len(snmp.communities) == 1 else "community strings"
            measured.append(f"{len(snmp.communities)} {noun} configured ({named})")
            anchors.extend(self._COMMUNITY_STATEMENTS)
        if clear_versions:
            measured.append(f"{_join([version for version in clear_versions])} enabled")
            anchors.extend(["snmp-server host", "set snmp-v1-v2c", "set snmpv2c"])
        anchors.extend(service_statements("snmp"))

        return [
            self.finding(
                finding_id=self.id,
                target_values={
                    "description": (
                        f"SNMP is reachable on this device with {_join(measured)}. "
                        "A v1 or v2c community string is sent unencrypted with every "
                        "poll and every response, so anyone able to observe the "
                        "management traffic can capture it and replay it to read the "
                        "device configuration, its interfaces and its routing table."
                    )
                },
                evidence=[
                    Evidence(
                        location="snmp",
                        detail="; ".join(measured),
                        config_anchor=anchors,
                    )
                ],
            )
        ]


class DuplicateSecurityPolicyCheck(DeterministicCheck):
    id = "FRR-POLICY-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        seen: dict[tuple, list] = {}
        for policy in model.security_policies:
            if policy.disabled:
                continue
            seen.setdefault(self._signature(policy), []).append(policy)

        findings: list[Finding] = []
        for index, policies in enumerate(seen.values(), start=1):
            if len(policies) < 2:
                continue
            # Remediation is per rule: the reader has to know which rule to
            # delete and which one to keep.  Naming the policies alone meant
            # searching a large rulebase by name with no ordering to act on.
            ordered = sorted(
                policies,
                key=lambda item: (*item.order_key(), item.name),
            )
            keeper = ordered[0]
            evidence = []
            for position, policy in enumerate(ordered):
                role = (
                    "keep (first match wins)"
                    if position == 0
                    else f"redundant, duplicates {keeper.name} {policy_ref(keeper) or '#?'}"
                )
                evidence.append(
                    Evidence(
                        location=policy.id,
                        detail=f"{policy.name} {policy_ref(policy) or '#?'} - {role}",
                    )
                )
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{index}",
                    evidence=evidence,
                    target_values={
                        "rulebase_name": keeper.rulebase_name,
                        "policy_sequence": keeper.sequence,
                    },
                )
            )
        return findings

    def _signature(self, policy) -> tuple:
        return (
            policy.rulebase_name,
            policy.attached_interface,
            policy.direction,
            policy.vrf,
            tuple(sorted(value.lower() for value in policy.source_zones)),
            tuple(sorted(value.lower() for value in policy.destination_zones)),
            tuple(sorted(value.lower() for value in policy.sources)),
            tuple(sorted(value.lower() for value in policy.destinations)),
            tuple(sorted(value.lower() for value in policy.services)),
            policy.action.lower(),
            *qualifier_signature(policy),
        )


class ShadowedSecurityPolicyCheck(DeterministicCheck):
    id = "FRR-POLICY-003"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        enabled = [policy for policy in model.security_policies if not policy.disabled]
        for index, policy in enumerate(enabled):
            for previous in enabled[:index]:
                if not self._same_evaluation_domain(previous, policy):
                    continue
                if previous.action != policy.action:
                    continue
                if not qualifier_relation(previous, policy)[1]:
                    continue
                if self._covers(previous.sources, policy.sources) and self._covers(
                    previous.destinations, policy.destinations
                ) and self._covers(previous.services, policy.services):
                    findings.append(
                        self.finding(
                            finding_id=f"{self.id}:{policy.id}",
                            evidence=[
                                Evidence(
                                    location=policy.id,
                                    detail=f"Earlier policy {previous.name} covers this traffic.",
                                )
                            ],
                            title_values={"policy_name": policy.name},
                        )
                    )
                    break
        return findings

    def _same_evaluation_domain(self, earlier, later) -> bool:
        earlier_scope = (
            earlier.rulebase_name,
            earlier.attached_interface,
            earlier.direction,
            earlier.vrf,
        )
        later_scope = (
            later.rulebase_name,
            later.attached_interface,
            later.direction,
            later.vrf,
        )
        if any(earlier_scope) or any(later_scope):
            return earlier_scope == later_scope
        return True

    def _covers(self, earlier: list[str], later: list[str]) -> bool:
        earlier_values = {value.lower() for value in earlier}
        later_values = {value.lower() for value in later}
        if not earlier_values or "any" in earlier_values:
            return True
        if not later_values:
            return False
        return later_values.issubset(earlier_values)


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


class NoFilteringRulesCheck(DeterministicCheck):
    id = "FRR-FILTER-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        if model.security_policies:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="security_policies", detail="No filtering policies extracted")],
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


class TrunkNegotiationCheck(DeterministicCheck):
    id = "FRR-L2-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if interface.switchport_mode != "trunk" or interface.negotiation_disabled:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}.switchport_mode",
                            detail="Trunk port without 'switchport nonegotiate'; "
                            "Dynamic Trunking Protocol remains active.",
                        )
                    ],
                    title_values={"interface": interface.name},
                    target_values=self.interface_target(interface),
                )
            )
        return findings


class AccessPortSecurityCheck(DeterministicCheck):
    """Report a switch with no port security on any access port.

    Reported once for the device.  Emitting one finding per unprotected port
    would put 49 identical medium-severity items in a report for a condition an
    assessor remediates with a single template change.
    """

    id = "FRR-L2-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        # Port security applies to a physical access port.  A port-channel is a
        # logical bundle and does not accept the command, so counting one
        # overstates the exposure and puts an interface in the evidence that
        # the reader cannot act on.
        access_ports = [
            interface
            for interface in model.interfaces
            if interface.interface_type == "switchport"
            and interface.switchport_mode != "trunk"
            and not interface.name.lower().startswith(("port-channel", "po"))
        ]
        if not access_ports or any(port.port_security_enabled for port in access_ports):
            return []
        sample = ", ".join(port.name for port in access_ports[:5])
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="interfaces.switchport.port_security",
                        detail=f"None of the {len(access_ports)} access ports configure "
                        f"'switchport port-security' (for example {sample}).",
                    )
                ],
            )
        ]


class BpduFilterCancelsGuardCheck(DeterministicCheck):
    id = "FRR-L2-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        if not (model.layer2.bpdu_guard_default and model.layer2.bpdu_filter_default):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="layer2.bpdu_filter_default",
                        detail="'spanning-tree portfast bpduguard default' and "
                        "'spanning-tree portfast bpdufilter default' are both set; the filter "
                        "discards the BPDUs the guard relies on, so edge ports are unprotected.",
                    )
                ],
            )
        ]


class BpduGuardNotEnabledCheck(DeterministicCheck):
    """Report a switch that enables BPDU Guard nowhere.

    Scoped to the device rather than the port: BPDU Guard is normally applied
    with one global default, so a per-port finding would repeat a single
    remediation across every edge port.  ``FRR-L2-002`` still reports the
    narrower case of a PortFast port that opts out of an otherwise present
    guard.
    """

    id = "FRR-L2-005"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.layer2.spanning_tree_capable:
            return []
        if model.layer2.bpdu_guard_default:
            return []
        if any(interface.bpdu_guard_enabled for interface in model.interfaces):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="layer2.bpdu_guard_default",
                        detail="No 'spanning-tree portfast bpduguard default' "
                        "(IOS) or 'spanning-tree port type edge bpduguard default' "
                        "(NX-OS), and no interface enables the guard individually.",
                    )
                ],
            )
        ]


class RootGuardNotEnabledCheck(DeterministicCheck):
    """Report a switch with root guard on no port at all.

    Deliberately narrower than the equivalent third-party check, which reports
    the device whenever any port lacks the guard.  Root guard belongs on ports
    facing equipment that must never become root bridge, not on every port, so
    "some ports have it" is a design decision an assessor cannot overrule from
    the configuration alone.  Reporting only the total absence keeps the finding
    actionable.
    """

    id = "FRR-L2-006"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.layer2.spanning_tree_capable:
            return []
        switch_ports = [
            interface
            for interface in model.interfaces
            if interface.interface_type == "switchport"
        ]
        if not switch_ports:
            return []
        if any(interface.root_guard_enabled for interface in model.interfaces):
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="interfaces.spanning_tree.guard_root",
                        detail=f"None of the {len(switch_ports)} switch ports configure "
                        "'spanning-tree guard root'.",
                    )
                ],
            )
        ]


class LoopGuardNotEnabledCheck(DeterministicCheck):
    id = "FRR-L2-007"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.layer2.spanning_tree_capable:
            return []
        if model.layer2.loop_guard_default:
            return []
        switch_ports = [
            interface
            for interface in model.interfaces
            if interface.interface_type == "switchport"
        ]
        if not switch_ports:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="layer2.loop_guard_default",
                        detail="'spanning-tree loopguard default' is not configured, so a "
                        "unidirectional link on a blocking port can open a forwarding loop.",
                    )
                ],
            )
        ]


class WeakPasswordHashCheck(DeterministicCheck):
    """Report local accounts stored with a reversible or unsalted algorithm.

    Cisco type 7 is obfuscation, not encryption -- it is reversed by publicly
    documented arithmetic.  Type 5 is unsalted MD5, which modern hardware
    recovers from a wordlist quickly.  Both are superseded by type 8 (PBKDF2)
    and type 9 (scrypt).  Reported once with the accounts listed, because the
    remediation is a single re-hash of the account list.
    """

    id = "FRR-AUTH-005"
    scope = "device"

    _WEAK = {
        "plaintext": "stored in clear text",
        "type5": "unsalted MD5 (type 5)",
        "type7": "reversible obfuscation (type 7)",
    }

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        affected = [
            (user.name, self._WEAK[user.password_hash_type])
            for user in model.local_users
            if user.password_hash_type in self._WEAK
        ]
        if not affected:
            return []
        detail = "; ".join(f"{name}: {reason}" for name, reason in affected)
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="local_users.password_hash_type",
                        detail=f"{len(affected)} account(s) use a weak algorithm -- {detail}.",
                    )
                ],
                title_values={"count": str(len(affected))},
            )
        ]


class PredictableAdminAccountCheck(DeterministicCheck):
    """Report administrative accounts whose name is guessable.

    An account named ``admin`` or ``administrator`` removes the first unknown
    from a credential-guessing attempt.  Only privileged accounts are reported:
    an unprivileged account with a common name is not the same exposure.
    """

    id = "FRR-AUTH-006"
    scope = "device"

    _PREDICTABLE = ("admin", "administrator", "root", "cisco", "operator")

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        matched = [
            user.name
            for user in model.local_users
            if any(token == user.name.lower() for token in self._PREDICTABLE)
        ]
        if not matched:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="local_users.name",
                        detail="Predictable administrative account name(s): "
                        f"{', '.join(sorted(matched))}.",
                    )
                ],
            )
        ]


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
                            detail=f"'{line_name}' configures no 'exec-timeout', so an idle "
                            "administrative session is never closed.",
                        )
                    ],
                    title_values={"line": line_name},
                )
            )
        return findings


class UnconfiguredInterfaceCheck(DeterministicCheck):
    """Report ports that carry no configuration at all.

    An ``interface`` block with an empty body is a port nobody has assigned:
    on most platforms it is administratively up and, on a switch, in the
    default VLAN.  Reported once with a count and a sample, because the
    remediation -- shut down what is not in use -- is one decision about the
    set, not a decision per port.

    Nipper `TNA-INTR-0002`.  That definition only matches a switch.  A firewall
    port is declared rather than left empty, so on every firewall in the corpus
    this check saw `configured` set on all of them and never fired -- 17 devices
    where Nipper reported unused ports and FRR reported none.  An enabled
    firewall port with no address and no zone carries no traffic and is the same
    finding.

    Three kinds of address-less port are **not** unused and are excluded, each
    verified on a real export rather than assumed:

    * a member of an aggregate -- the aggregate holds the address and the zone,
      not the member.  Four of seven apparently idle ports on ``PA-EDGE-01``
      were members of ``ae4`` and ``ae6``;
    * a port whose role is to have no address: ``tap``, ``ha``, ``log-card``,
      ``virtual-wire``, ``decrypt-mirror``.  Two more of those seven were tap
      ports;
    * a sub-interface, which is reported through its parent.

    Of the seven, one was genuinely idle.  Reporting all seven would have been
    a false positive rate of 86% on the first device it ran against.
    """

    id = "FRR-INTF-003"
    scope = "device"

    #: Interface roles that are address-less by design.
    _ADDRESSLESS_BY_ROLE = {"tap", "ha", "log-card", "virtual-wire", "decrypt-mirror"}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        unconfigured = [
            interface
            for interface in model.interfaces
            if not interface.configured and interface.enabled
        ]
        unconfigured += [
            interface
            for interface in model.interfaces
            if interface.configured
            and interface.enabled
            and not interface.ip_address
            and not interface.network_prefixes
            and not interface.zone
            # An aggregate member or a sub-interface is addressed by its parent.
            and not interface.parent_interface
            # A layer-2 switch port carries VLAN traffic and never has an
            # address: judging it by one would report every access port on a
            # switch as unused.
            and not interface.switchport_mode
            and interface.vlan_id is None
            and (interface.interface_type or "physical") not in self._ADDRESSLESS_BY_ROLE
            and (interface.interface_type or "physical") not in {"logical", "vlan"}
        ]
        if not unconfigured:
            return []
        sample = ", ".join(interface.name for interface in unconfigured[:5])
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="interfaces.configured",
                        detail=f"{len(unconfigured)} interface(s) carry no configuration and "
                        f"are not shut down (for example {sample}).",
                    )
                ],
                title_values={"count": str(len(unconfigured))},
            )
        ]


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


class SnmpV3WithoutPrivacyCheck(DeterministicCheck):
    """Report a v3 trap or inform target that negotiates below ``priv``."""

    id = "FRR-SNMP-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.snmp.v3_targets_without_privacy:
            return []
        targets = ", ".join(model.snmp.v3_targets_without_privacy)
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="snmp.v3_targets_without_privacy",
                        detail=f"SNMPv3 targets below the priv security level: {targets}.  "
                        "The notification is sent in clear text, so anything it carries -- "
                        "interface names, addresses, and the fact of the event -- is readable "
                        "on the path to the manager.",
                    )
                ],
            )
        ]


class WeakSyslogSeverityCheck(DeterministicCheck):
    """Report a log destination configured to discard security-relevant events.

    Cisco severities run 0 (emergency) to 7 (debug) and a destination keeps
    everything at or below its number.  Authentication failures and
    configuration changes are logged at 5 (notification) and 6
    (informational), so a destination set below 5 silently drops the record an
    investigation would need.
    """

    id = "FRR-LOG-003"
    scope = "device"

    _MINIMUM = 5

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        weak = {
            destination: level
            for destination, level in model.syslog.severities.items()
            if level < self._MINIMUM
        }
        if not weak:
            return []
        detail = ", ".join(f"{name} at severity {level}" for name, level in sorted(weak.items()))
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="syslog.severities",
                        detail=f"Log destination(s) below severity {self._MINIMUM}: {detail}.  "
                        "Authentication failures and configuration changes are recorded at "
                        "severity 5 and 6 and will not reach these destinations.",
                    )
                ],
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


class SnmpFileTransferUnrestrictedCheck(DeterministicCheck):
    id = "FRR-SNMP-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.snmp.enabled:
            return []
        if model.snmp.file_transfer_restricted or not model.snmp.file_transfer_control_exported:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="snmp.file_transfer_restricted",
                        detail="SNMP is enabled and no 'snmp-server tftp-server-list' limits "
                        "the servers the device will copy configuration to or from over SNMP.",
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


class PortFastWithoutBpduGuardCheck(DeterministicCheck):
    id = "FRR-L2-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if not interface.portfast_enabled or interface.bpdu_guard_enabled:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}.portfast_enabled",
                            detail="PortFast is enabled and neither the port nor a global "
                            "'spanning-tree portfast bpduguard default' enables BPDU Guard.",
                        )
                    ],
                    title_values={"interface": interface.name},
                    target_values=self.interface_target(interface),
                )
            )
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


class WeakPasswordAgeCheck(DeterministicCheck):
    id = "FRR-AUTH-002"
    scope = "device"
    baseline_days = 90

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        days = model.system_settings.password_expiry_days
        if days is None:
            # No maximum age at all is the weaker state, and it was reported as
            # nothing: the check only fired on a value that was too large, so a
            # device enforcing no expiry whatever passed silently.  21 devices
            # in the intake batch are in exactly that state.  The export does
            # not state a lifetime, so the claim rests on the platform default
            # and says so.
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[
                        Evidence(
                            location="system_settings.password_expiry_days",
                            detail="No maximum password age is enforced; the export states no "
                            "password lifetime, so administrator passwords never expire.",
                            config_anchor=["system password-policy > set expire-status", "system password-policy > set expire-day", "password-policy lifetime"],
                            proof_status="absent_from_export",
                        )
                    ],
                    title_values={"days": "unlimited"},
                ).model_copy(update={"evidence_basis": "platform_default", "requires_manual_validation": True})
            ]
        if days <= self.baseline_days:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_expiry_days",
                        detail=f"Password expiry is enforced every {days} days "
                        f"(baseline {self.baseline_days} days)",
                        config_anchor=['system password-policy > set expire-day', 'password-policy lifetime', 'system password-policy > set expire-status',
                                       "<expiration-period>", "<passwordexpiry>"],
                    )
                ],
                title_values={"days": str(days)},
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


class MissingDenyAllTerminatorCheck(DeterministicCheck):
    """Report a rulebase whose last rule is not an explicit logged deny-all.

    Appliances that fall through to an implicit default action usually drop the
    traffic without recording it, so the assessor loses the evidence that would
    show what the rulebase actually rejected.
    """

    id = "FRR-POLICY-014"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.security_policies:
            return []
        # Only group by rulebase when the parser named a rule list the device
        # evaluates on its own (an ASA access-group, a FortiOS policy table).
        # A synthesised zone-pair label is a view of one ordered list: grouping
        # on it reported a missing terminator once per zone pair, which turned
        # a single observation into 105 findings on a 366-rule Sophos export.
        rulebases: dict[str, list] = {}
        declared = [p for p in model.security_policies if not p.rulebase_derived]
        if declared:
            for policy in declared:
                rulebases.setdefault(policy.rulebase_name or "default", []).append(policy)
        else:
            rulebases["default"] = list(model.security_policies)

        findings: list[Finding] = []
        for name, policies in rulebases.items():
            # The rule the device checks last -- by evaluation order, not by
            # id: on FortiGate the highest id is often not the last rule.
            ordered = sorted(policies, key=lambda item: item.order_key())
            last = ordered[-1]
            if self._is_logged_deny_all(last):
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{name}",
                    evidence=[
                        Evidence(
                            location=last.id,
                            detail=f"Rulebase '{name}' ends with '{last.name}' "
                            f"(action {last.action}, "
                            f"logging {'on' if last.logging_enabled else 'off'})",
                        )
                    ],
                    target_values={"rulebase_name": name, "policy_sequence": last.sequence},
                )
            )
        return findings

    def _is_logged_deny_all(self, policy) -> bool:
        if policy.action == "allow" or policy.disabled or not policy.logging_enabled:
            return False
        broad = {"any", "all", "0.0.0.0/0"}
        return all(
            not values or bool({value.lower() for value in values}.intersection(broad))
            for values in (policy.sources, policy.destinations, policy.services)
        )


class WeakPasswordPolicyCheck(DeterministicCheck):
    id = "FRR-AUTH-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = (model.system_settings.password_policy or "").lower()
        if "strong" in policy or "min-length" in policy or "minimum" in policy:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy",
                        detail=model.system_settings.password_policy or "Password policy not extracted",
                    )
                ],
            )
        ]


class GlobalLoggingNotConfirmedCheck(DeterministicCheck):
    id = "FRR-LOG-002"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or model.logging.enabled:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="logging", detail="Global logging destination not extracted")],
            )
        ]


class SuppressedTrafficLoggingCheck(DeterministicCheck):
    """Report a device that is told not to emit the events recording traffic.

    Logging being switched on and a collector being configured does not mean
    traffic is recorded.  Suppression is a separate setting, so a device can
    ship authentication and VPN events to a collector all day and keep no
    record of a single packet it passed or dropped.  That is one fact about the
    device, and it is proved by the lines that configure the suppression --
    not by reading a per-rule keyword, which cannot show it either way.
    """

    id = "FRR-LOG-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        suppressed = model.logging.suppressed_traffic_events
        if not suppressed:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="logging",
                        detail=f"Suppressed by configuration: {event}",
                    )
                    for event in suppressed
                ],
                title_values={"event_count": str(len(suppressed))},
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


class DisabledPolicyCleanupCheck(DeterministicCheck):
    id = "FRR-POLICY-004"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        disabled = [policy for policy in model.security_policies if policy.disabled]
        if not disabled:
            return []
        return [
            self.finding(
                finding_id=f"{self.id}:{index}",
                evidence=[Evidence(location=policy.id, detail=describe_policy(policy))],
                title_values={"policy_name": policy.name},
                target_values=self.policy_target(policy),
            )
            for index, policy in enumerate(disabled, start=1)
        ]


class ExpiredScheduleRuleCheck(DeterministicCheck):
    """A rule on a one-time schedule that has ended, or on a never-active one.

    Such a rule matches nothing, yet reads as live access; the tracer and the
    rule-order checks treated it as active by name alone.
    """

    id = "FRR-POLICY-024"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        schedules = {item.name: item for item in model.schedules}
        now = datetime.now()
        findings = []
        for policy in model.security_policies:
            if policy.disabled or is_always(policy.schedule):
                continue
            end = schedule_end(schedules.get(policy.schedule or ""))
            never = is_never(policy.schedule, schedules)
            if not never and (end is None or end >= now):
                continue
            state = describe_schedule(policy.schedule, schedules, now)
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(location=policy.id, detail=describe_policy(policy)),
                        Evidence(
                            location=policy.id,
                            detail=f"The rule is limited to {state}, so it matches no traffic"
                            + (" any more." if not never else "."),
                        ),
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings


class DenyRuleMissingLoggingCheck(_RuleLoggingCheck):
    """The deny half of the same control shape as ``FRR-LOG-001``.

    It reported one finding per configuration entry, assessed lists the device
    binds to nothing, and stated that logging "is disabled" wherever a keyword
    was absent.  On the Firepower-managed ASA that published 51 findings for
    38 written deny rules, 23 of which say in the export itself -- in
    ``event-log flow-start`` -- that they do log.
    """

    id = "FRR-POLICY-005"
    actions = frozenset({"deny"})
    condition = "An enabled deny rule does not record the traffic it blocks."
    unverified_consequence = (
        "traffic the rule blocks leaves no record, so what was attempted against it "
        "cannot be shown"
    )


class BroadSourceAllowCheck(DeterministicCheck):
    id = "FRR-POLICY-006"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        return self._broad_policy_findings(model, "sources", "source")

    def _broad_policy_findings(self, model: CommonFirewallModel, field: str, label: str) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            values = getattr(policy, field)
            if policy.disabled or policy.action != "allow" or not self._has_any(values):
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[Evidence(location=policy.id, detail=f"Unrestricted {label}. {describe_policy(policy)}")],
                    title_values={"policy_name": policy.name},
                    target_values={**self.policy_target(policy), "rule_advice": rule_advice(self.id, policy)},
                )
            )
        return findings

    def _has_any(self, values: list[str]) -> bool:
        lowered = {value.lower() for value in values}
        # "Everything except X" is as broad as the check is asking about.
        return not lowered or bool({"any", "all", "0.0.0.0/0"}.intersection(lowered)) or any(
            is_negated(value) for value in values
        )


class BroadDestinationAllowCheck(BroadSourceAllowCheck):
    id = "FRR-POLICY-007"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        return self._broad_policy_findings(model, "destinations", "destination")


class BroadServiceAllowCheck(BroadSourceAllowCheck):
    id = "FRR-POLICY-008"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        return self._broad_policy_findings(model, "services", "service")


class WidePortRangeCheck(DeterministicCheck):
    """An allow rule opening a port range rather than services.

    The service-category controls used to read a range as the services inside
    it, so `TCP-1024-65535` was reported as exposing db2, elasticsearch,
    memcached, mongodb, ms-sql, mysql, oracle, RDP and VNC at once, and
    Windows RPC's 49152-65535 as "db2 (tcp/50000)" on every domain-controller
    rule. The range is the condition, so it is reported as one; the notable
    services inside it are listed as what it includes, not as what the rule
    was written for.
    """

    id = "FRR-POLICY-023"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            spans = wide_port_spans(policy)
            if not spans:
                continue
            total = sum(high - low + 1 for _, _, low, high in spans)
            notable = notable_services_in(spans)
            if total <= WIDE_RANGE_REPORT and not notable:
                continue
            shown = ", ".join(f"{proto}/{low}-{high}" for _, proto, low, high in spans[:4])
            included = f" It includes {', '.join(notable[:6])}{' and more' if len(notable) > 6 else ''}." if notable else ""
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"Opens {shown} ({total:,} ports).{included} {describe_policy(policy)}",
                            config_anchor=["set service", "service ", *service_value_anchors(policy.services)],
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values={**self.policy_target(policy), "rule_advice": rule_advice(self.id, policy)},
                )
            )
        return findings


class AnyProtocolAllowCheck(DeterministicCheck):
    """Nipper `FILTERRULE-ALLPROTO`. A service unrestricted at the IP layer.

    ``FRR-POLICY-008`` reports a service of `any`, which is the port dimension.
    A rule can name a service and still carry every IP protocol -- FortiOS
    `set protocol IP`, an ASA `permit ip`, a `protocol 0` object -- so GRE and
    ESP pass through a rule written for a TCP application.
    """

    id = "FRR-POLICY-015"

    #: Service values that name the IP layer itself and restrict nothing below
    #: it.  ``ip/47`` is GRE and ``ip/135`` is Mobility Header: an IP-protocol
    #: service that names its protocol number permits only that protocol, so
    #: the match has to be exact rather than a prefix.
    _ANY_PROTOCOL = {"ip", "ipv4", "ipv6", "ip/0", "ip/any", "ip/all"}

    #: A service *object* can carry the same meaning under a name that says
    #: nothing about it.  One real FortiGate defines both ``TRACEROUTE``
    #: (udp/33434-33535) and ``Traceroute`` (``set protocol IP``, no protocol
    #: number, so every IP protocol); 84 allow rules name the second and the
    #: check saw only the name.  Names are resolved through service groups too.
    _GROUP_DEPTH = 4

    def _ip_layer_objects(self, model: CommonFirewallModel) -> set[str]:
        direct = {
            service.name.lower()
            for service in model.service_objects
            if (service.protocol or "").lower() in {"ip", "ipv4", "ipv6"} and not service.port
        }
        if not direct:
            return direct
        groups = {
            group.name.lower(): [member.lower().strip('"') for member in group.members]
            for group in model.object_groups
            if group.kind in {None, "service"}
        }
        resolved = set(direct)
        for _ in range(self._GROUP_DEPTH):
            grew = False
            for name, members in groups.items():
                if name not in resolved and any(member in resolved for member in members):
                    resolved.add(name)
                    grew = True
            if not grew:
                break
        # ``any``/``all`` is the unrestricted service itself, which
        # ``FRR-POLICY-008`` already reports as a broad service; reporting it
        # twice would say the same thing about the same rule under two titles.
        return resolved - {"any", "all"}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        resolver = self._ip_layer_objects(model)
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            matched = [
                value
                for value in policy.services
                if self._is_any_protocol(value) or value.lower().strip('"') in resolver
            ]
            if not matched:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"Service permits every IP protocol: {', '.join(sorted(set(matched)))}",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings

    def _is_any_protocol(self, value: str) -> bool:
        return value.strip().lower() in self._ANY_PROTOCOL


class AnyIpAllowCheck(DeterministicCheck):
    """Nipper `FILTERRULE-ANYIP`. Unrestricted on both address dimensions.

    ``FRR-POLICY-001`` covers the rule that is also unrestricted on service.
    A rule that names a service but neither endpoint is a different condition:
    the service is the only control on it.
    """

    id = "FRR-POLICY-016"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            if not (_is_any_address(policy.sources) and _is_any_address(policy.destinations)):
                continue
            if _is_any_address(policy.services):
                continue  # FRR-POLICY-001 already reports the any/any/any rule
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail="Source and destination are both unrestricted; only "
                            f"the service limits this rule: {', '.join(policy.services) or 'not extracted'}",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings


class BroadSourceNetworkCheck(DeterministicCheck):
    """Nipper `FILTERRULE-SUBSRC`/`FILTERRULE-RNGSRC`.

    ``FRR-POLICY-006`` fires only on a literal `any`, so a rule admitting a
    whole /16 passed silently. A /24 is an ordinary segment and reporting every
    one of them would bury the rule that opens a /12, so only a block wider
    than a single /24 counts.
    """

    id = "FRR-POLICY-017"
    field = "sources"
    label = "Source"

    #: Widest block treated as ordinary segment granularity.
    IPV4_PREFIX_LIMIT = 24
    IPV6_PREFIX_LIMIT = 64

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            values = getattr(policy, self.field)
            if _is_any_address(values):
                continue  # reported as a broad source/destination instead
            widest = self._widest_network(values)
            if widest is None:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"{self.label} {widest.label} covers {widest.size} addresses",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings

    def _widest_network(self, values: list[str]):
        """Widest block among the values, read through the shared shape helper.

        Parsing the value as CIDR directly missed every FortiOS network, which
        is written ``10.1.0.0 255.255.0.0``, and every Cisco wildcard form.  On
        a 1,434-rule FortiGate that left this control silent while Nipper
        counted hundreds of subnet-sourced rules.
        """
        widest = None
        for value in values:
            shape = address_shape(value)
            if shape.kind != "subnet" or shape.prefixlen is None:
                continue
            limit = self.IPV6_PREFIX_LIMIT if ":" in shape.label else self.IPV4_PREFIX_LIMIT
            if shape.prefixlen >= limit:
                continue
            if widest is None or shape.size > widest.size:
                widest = shape
        return widest


class BroadDestinationNetworkCheck(BroadSourceNetworkCheck):
    """Nipper `FILTERRULE-SUBDST`/`FILTERRULE-RNGDST`."""

    id = "FRR-POLICY-018"
    field = "destinations"
    label = "Destination"


class PasswordlessAccountCheck(DeterministicCheck):
    """Nipper `USER-NO-PASS`."""

    id = "FRR-AUTH-003"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for user in model.local_users:
            # An account that delegates to a directory, or presents a key or a
            # certificate, has a credential -- it just is not a password. Only
            # an account that proves identity by none of those has nothing.
            if user.authentication != "local" or user.password_set:
                continue
            if not user.credentials_exported:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{user.name}",
                    evidence=[
                        Evidence(
                            location=f"local_users.{user.name}",
                            detail=f"Account {user.name}"
                            + (f" ({user.privilege})" if user.privilege else "")
                            + " authenticates locally and the export shows no password, key or certificate",
                        )
                    ],
                    title_values={"user_name": user.name},
                )
            )
        return findings


class PasswordExpiryWarningCheck(DeterministicCheck):
    """Nipper `PASSWD-EXP-WARN`.

    Only raised where the device actually expires passwords. An appliance with
    no expiry policy has nothing to warn about, and reading a missing setting
    as "no warning" on a platform that never exports one would assert something
    the configuration does not say.
    """

    id = "FRR-AUTH-004"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        settings = model.system_settings
        if settings.password_expiry_days is None or settings.password_expiry_warning_days is not None:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_expiry_warning_days",
                        detail=f"Passwords expire every {settings.password_expiry_days} days; "
                        "no warning period is stated in the export",
                        config_anchor=['system password-policy > set warn-days', 'system password-policy > set expire-day',
                                       "<expiration-warning-period>"],
                    )
                ],
            )
        ]


class _PasswordPolicyCheck(DeterministicCheck):
    """Shared shape for the administrator password-formation controls.

    Nipper raises these on most devices in the corpus and FRR raised none of
    them: 91 of 245 misses, the single largest family, because the model had no
    structured password policy at all.  ``FRR-AUTH-003`` is accounts with no
    password and ``FRR-AUTH-005`` is weak password hashing; neither is a
    policy-setting check.

    The distinction that keeps these honest is between a value the export
    states and one it does not.  FortiOS ``set min-number 0`` is a device that
    requires no digits.  An export with no ``config system password-policy``
    block does not say what the device requires, and asserting a weakness from
    that is a claim the file never makes -- so it is routed to manual
    validation with ``evidence_basis="platform_default"``, the same way
    ``FRR-AUTH-002`` handles a missing expiry.
    """

    scope = "device"

    def policy(self, model: CommonFirewallModel):
        return model.system_settings.password_policy_settings

    def unstated(
        self,
        model: CommonFirewallModel,
        location: str,
        detail: str,
        subject: str | None = None,
    ) -> list[Finding]:
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location=location,
                        detail=detail,
                        proof_status="absent_from_export",
                    )
                ],
                target_values={
                    "assessment_status": "manual_validation",
                    "evidence_basis": "platform_default",
                    # Subject first: every summary table groups on the text before the
                    # colon, and "Not stated in the export" alone named nothing.
                    "title": f"{subject}: not stated in the export" if subject else None,
                },
            )
        ]


class MinimumPasswordLengthCheck(_PasswordPolicyCheck):
    """Nipper `PASSWORD-LEN`."""

    id = "FRR-AUTH-007"

    #: Eight characters is the floor every baseline in the knowledge base
    #: shares.  PCI DSS 4.0 requires twelve, which the recommendation states
    #: rather than the threshold, so a device that meets the common floor is
    #: not reported as failing a standard it may not be in scope for.
    BASELINE = 8

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if not policy.exported:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.minimum_length",
                "The export states no administrator password policy, so the minimum "
                "password length cannot be read from it.",
                subject="Minimum administrator password length",
            )
        if policy.minimum_length is None:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.minimum_length",
                "A password policy is configured but states no minimum length, so the "
                "platform default applies and the export does not record it.",
                subject="Minimum administrator password length",
            )
        if policy.minimum_length >= self.BASELINE:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.minimum_length",
                        detail=f"The policy requires {policy.minimum_length} characters, below the "
                        f"{self.BASELINE}-character baseline.",
                        config_anchor=["system password-policy > set minimum-length", "minimum-length",
                                       "<minimumpasswordlengthvalue>", "<minimum-length>"],
                    )
                ],
            )
        ]


class PasswordComplexityCheck(_PasswordPolicyCheck):
    """Nipper `PASSWORD-COMP`, `PASSWORD-INC-UPP`/`LOW`/`NUM`/`SPE`.

    Nipper raises one finding per character class.  They share a single
    remediation -- one policy statement sets all four -- so FRR reports them as
    one finding naming the classes that are not required, which is one decision
    for the engineer rather than four identical ones.
    """

    id = "FRR-AUTH-008"

    _CLASSES = (
        ("uppercase letters", "minimum_uppercase"),
        ("lowercase letters", "minimum_lowercase"),
        ("numbers", "minimum_numbers"),
        ("special characters", "minimum_special"),
    )

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if not policy.exported:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.complexity",
                "The export states no administrator password policy, so which character "
                "classes a password must contain cannot be read from it.",
                subject="Administrator password complexity",
            )
        if policy.enabled is False:
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[
                        Evidence(
                            location="system_settings.password_policy_settings.enabled",
                            detail="The password policy is present but switched off, so none of "
                            "its complexity requirements apply.",
                            config_anchor=["set status disable", "<enabled>no</enabled>"],
                        )
                    ],
                )
            ]
        # `or 0` read an unstated class as one the policy does not require,
        # which is the reading `PasswordPolicy` exists to prevent: FortiOS
        # `set min-upper-case-letter 0` is a device that requires no capitals,
        # while a platform that never states case at all -- SFOS says only
        # `IncludeAlphabeticCharacters` -- has said nothing about it.
        missing = [
            name for name, field in self._CLASSES if (getattr(policy, field) or 0) < 1
            and getattr(policy, field) is not None
        ]
        unstated = [name for name, field in self._CLASSES if getattr(policy, field) is None]
        if not missing:
            if unstated:
                return self.unstated(
                    model,
                    "system_settings.password_policy_settings.complexity",
                    "The password policy is configured, but this export does not state "
                    f"whether it requires {_join(unstated)}. Confirm on the device.",
                    subject=f"Administrator password complexity ({_join(unstated)})",
                )
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.complexity",
                        detail=f"The policy does not require {_join(missing)}.",
                        config_anchor=["system password-policy > set min-upper-case-letter", "minimum-uppercase-letters",
                                       "<includealphabeticcharacters>", "<minimum-uppercase-letters>",
                                       "<passwordcomplexitycheck>"],
                    )
                ],
            )
        ]


class PasswordHistoryCheck(_PasswordPolicyCheck):
    """Nipper `PASSWORD-HISTORY`."""

    id = "FRR-AUTH-009"
    BASELINE = 4

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if not policy.exported:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.history_count",
                "The export states no administrator password policy, so password reuse "
                "cannot be read from it.",
                subject="Administrator password reuse",
            )
        if policy.history_count is None:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.history_count",
                "A password policy is configured but states no reuse history, so a "
                "previous password may be set again.",
                subject="Administrator password history",
            )
        if policy.history_count >= self.BASELINE:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.history_count",
                        detail=f"The policy remembers {policy.history_count} previous password(s), "
                        f"below the {self.BASELINE} a reuse policy needs to be meaningful.",
                        config_anchor=["system password-policy > set reuse-password", "password-history-count",
                                       "<password-history-count>", "<blocklogin>"],
                    )
                ],
            )
        ]


class AccountLockoutCheck(_PasswordPolicyCheck):
    """Nipper `MAX-LOGIN-ATTEMPT`."""

    id = "FRR-AUTH-010"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        policy = self.policy(model)
        if policy.lockout_threshold is None:
            return self.unstated(
                model,
                "system_settings.password_policy_settings.lockout_threshold",
                "The export states no failed-login threshold, so the export cannot show "
                "that repeated password guesses are ever stopped.",
                subject="Administrator account lockout threshold",
            )
        if policy.lockout_threshold > 0:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="system_settings.password_policy_settings.lockout_threshold",
                        detail="The failed-login threshold is zero, so an account never locks "
                        "however many passwords are tried against it.",
                        config_anchor=["set login-attempt", "failed-attempts",
                                       "<failed-attempts>", "<unsucccessfulattempt>",
                                       "<blockloginsettings>"],
                    )
                ],
            )
        ]


class OspfLsaLimitCheck(DeterministicCheck):
    """Nipper `TNA-ROUT-0031`."""

    id = "FRR-ROUTE-003"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.ospf.enabled or model.ospf.lsa_limit is not None:
            return []
        instances = ", ".join(model.ospf.instances) or "OSPF"
        declared = model.ospf.lsa_limit_declared
        # A limit that exists and is switched off is a different remediation
        # from having none: one command enables what is already written.
        detail = (
            f"{instances} declares a link-state database maximum of {declared} but the "
            "overflow handling that applies it is disabled, so no limit is in force"
            if declared is not None
            else f"{instances} is configured with no link-state database maximum"
        )
        return [
            self.finding(
                finding_id=self.id,
                evidence=[
                    Evidence(
                        location="ospf.lsa_limit",
                        detail=detail,
                        config_anchor=["set database-overflow", "set database-overflow-max-lsas", "max-lsa"],
                    )
                ],
            )
        ]


class EnabledInterfaceWithoutZoneCheck(DeterministicCheck):
    id = "FRR-INTF-001"

    #: Platforms that have no security-zone construct at all.  On a Cisco
    #: switch or router an interface is placed in a VRF and filtered with an
    #: access group; there is nothing an operator could configure to clear this
    #: finding, so reporting it turned one real Nexus export into 105 low
    #: findings that no remediation exists for.  A firewall vendor that failed
    #: to parse its zones is a different case and still reports.
    _ZONELESS_VENDORS = {FirewallVendor.CISCO_IOS}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or model.vendor in self._ZONELESS_VENDORS:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if is_layer2_port(interface):
                continue
            if interface.enabled and not interface.zone:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{interface.name}",
                        evidence=[Evidence(location=f"interfaces.{interface.name}.zone", detail="No zone extracted")],
                        target_values=self.interface_target(interface),
                    )
                )
        return findings


class InterfaceMissingIpCheck(DeterministicCheck):
    id = "FRR-INTF-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if is_layer2_port(interface):
                continue
            # An ``interface`` block with no body is a port that was never
            # configured.  It has no address because nothing was asked of it,
            # which ``FRR-INTF-003`` reports once for the device rather than
            # once per port.
            if not interface.configured:
                continue
            if interface.enabled and not interface.ip_address:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{interface.name}",
                        evidence=[Evidence(location=f"interfaces.{interface.name}.ip_address", detail="No IP address extracted")],
                        target_values=self.interface_target(interface),
                    )
                )
        return findings


class DefaultRouteReviewCheck(DeterministicCheck):
    id = "FRR-ROUTE-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for index, route in enumerate(model.routes, start=1):
            if route.destination in {"0.0.0.0/0", "0.0.0.0 0.0.0.0", "default"}:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{index}",
                        evidence=[
                            Evidence(
                                location=f"routes.{route.destination}",
                                detail=f"{route.destination} via {route.gateway} {route.interface or ''}".strip(),
                            )
                        ],
                        target_values={"interface_name": route.interface},
                    )
                )
        return findings


class RouteMissingInterfaceCheck(DeterministicCheck):
    id = "FRR-ROUTE-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for index, route in enumerate(model.routes, start=1):
            if not route.interface:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{index}",
                        evidence=[
                            Evidence(
                                location=f"routes.{route.destination}",
                                detail=f"{route.destination} via {route.gateway}",
                            )
                        ],
                    )
                )
        return findings


class NatPolicyReviewCheck(DeterministicCheck):
    """List the translations that need an exposure review, as one entry.

    Previously every NAT policy produced its own informational finding, which
    on a real rulebase meant 68 near-identical entries that named a rule and
    said nothing about it.  Rules that translate nothing are excluded: there is
    no exposure to review.
    """

    id = "FRR-NAT-001"

    SAMPLE_SIZE = 12

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.nat_policies:
            return []
        translating = [
            policy
            for policy in model.nat_policies
            if policy.translated_source or policy.translated_destination
        ]
        if not translating:
            return []
        shown = translating[: self.SAMPLE_SIZE]
        detail = "; ".join(self._describe(policy) for policy in shown)
        if len(translating) > len(shown):
            detail += f"; and {len(translating) - len(shown)} more"
        context = model.context_name or model.device_name or "this device"
        return [
            self.finding(
                finding_id=f"{self.id}:{context}",
                evidence=[
                    Evidence(
                        location="nat_policies",
                        detail=f"{len(translating)} of {len(model.nat_policies)} NAT rules perform a "
                        f"translation and need an exposure review: {detail}.",
                    )
                ],
                target_values={"attribution_confidence": "confirmed"},
            )
        ]

    def _describe(self, policy) -> str:
        parts = [policy.name]
        if policy.translated_source:
            parts.append(f"source -> {policy.translated_source}")
        if policy.translated_destination:
            parts.append(f"destination -> {policy.translated_destination}")
        return " (" .join([parts[0], ", ".join(parts[1:]) + ")"]) if len(parts) > 1 else parts[0]


class VpnMissingPeerCheck(DeterministicCheck):
    id = "FRR-VPN-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for vpn in model.vpn_configuration:
            if vpn.enabled and not vpn.peer:
                findings.append(
                    self.finding(
                        finding_id=f"{self.id}:{vpn.name}",
                        evidence=[Evidence(location=f"vpn.{vpn.name}.peer", detail="No peer extracted")],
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


class BroadServiceObjectCheck(DeterministicCheck):
    id = "FRR-SERVICE-001"

    _BROAD_PORTS = {"any", "1-65535", "0-65535", "all"}
    #: The spelling that means "any IP protocol". Measured over the export
    #: corpus: `ip` appears on 475 service objects and is the FortiOS `ALL`;
    #: `ipv4` never appears; `ipv6` appears once, on an SFOS object named
    #: `IPv6_Over_IPv4` whose `<ProtocolName>IPv6</ProtocolName>` is IP
    #: protocol 41 -- the same thing 24 other objects write as the number.
    #: Reading it as "every protocol" inverted its meaning.
    _IP_PROTOCOLS = {"ip"}
    #: An IP-layer service with no protocol number restricts nothing at all.
    #: `protocol-number 0` is how FortiOS writes that, and a service object
    #: named for the ports it does not actually limit (`TCP-35000-50001`
    #: defined as `set protocol IP`) is the case worth catching.
    _UNRESTRICTED_PROTOCOL_NUMBERS = {"", "0", "any", "all"}

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        used_by = self._rule_usage(model)
        for service in model.service_objects:
            port = (service.port or "").lower()
            unrestricted = self._is_unrestricted_ip(service)
            if port not in self._BROAD_PORTS and not unrestricted:
                continue
            # Two different conditions shared one sentence: an object defined as
            # `set protocol IP` has no port range at all, while the title said
            # "wide port range" and the evidence beside it said "no port
            # restriction". Each now states what it is.
            scope = "every protocol and every port" if unrestricted else "every port"
            rules = used_by.get(service.name.lower(), 0)
            definition = (
                f"protocol {service.protocol} with no port range"
                if unrestricted
                else f"{service.protocol} ports {service.port}"
            )
            # The object alone is not the risk -- `ALL` ships with the platform.
            # The number of rules pointing at it is what makes it actionable.
            #
            # Silence when the count is zero, never "no rule uses it": a parser
            # may resolve the reference before this sees it. FortiOS normalises
            # `set service "ALL"` to `any`, so the literal name is absent from
            # every policy while 159 rules on one export use the object.
            usage = f"{rules} rule{'' if rules == 1 else 's'} name it" if rules else ""
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{service.name}",
                    title_values={"service_name": service.name, "scope": scope},
                    target_values={
                        "description": (
                            f"The service object {service.name} is defined as {definition}, "
                            f"so it matches {scope}."
                            + (f" {usage}." if usage else "")
                        )
                    },
                    evidence=[
                        Evidence(
                            location=f"service_objects.{service.name}",
                            detail=f"{service.name}: {definition}" + (f"; {usage}" if usage else ""),
                            config_anchor=[
                                f'edit "{service.name}"',
                                "set tcp-portrange", "set udp-portrange",
                                "set sctp-portrange", "set protocol-number",
                                "set protocol",
                            ],
                        )
                    ],
                )
            )
        return findings

    @staticmethod
    def _rule_usage(model: CommonFirewallModel) -> dict[str, int]:
        """How many rules name each service object."""
        counts: dict[str, int] = {}
        for policy in model.security_policies:
            for service in policy.services or []:
                key = (service or "").strip().strip('"').lower()
                if key:
                    counts[key] = counts.get(key, 0) + 1
        return counts

    def _is_unrestricted_ip(self, service) -> bool:
        return (
            service.protocol.lower() in self._IP_PROTOCOLS
            and (service.port or "").lower() in self._UNRESTRICTED_PROTOCOL_NUMBERS
        )


class _ServiceCategoryPolicyCheck(DeterministicCheck):
    """Report allow rules that expose one class of service.

    These three controls used to match on words in the service string: the
    markers included ``"21"`` and ``"23"``, so a FortiGate object listing
    ``4 21-25 53 79 88 110-111 143`` matched, and the evidence then echoed that
    whole string back. It was right for the wrong reason and told the reader
    nothing about *which* service was exposed.

    They now use the same port analysis as the network-flow test cases, so a
    port range is resolved to what it actually opens and the evidence names it:
    ``ftp (tcp/21), telnet (tcp/23), smtp (tcp/25)``.
    """

    category: ServiceCategory

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            match = category_match(policy, self.category)
            # An "implied" match is a rule whose service is unrestricted. That
            # is already reported as an any-service rule, and repeating it here
            # once per category turned one condition into four findings.
            if match is None or match.basis != "explicit":
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"{match.detail}. {describe_policy(policy)}",
                            # The rule's service setting is what raises this,
                            # so it is the proof -- not the line that names the
                            # rule.  The checks run on the expanded model,
                            # where a service reads as the ports it resolved
                            # to, so the setting is anchored by its keyword and
                            # the resolved values are offered after it for the
                            # platforms that write the value inline.
                            config_anchor=[
                                "set service", "service ",
                                *service_value_anchors(policy.services),
                            ],
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values={
                        **self.policy_target(policy),
                        "rule_advice": rule_advice(self.id, policy, match.items),
                    },
                )
            )
        return findings


class CleartextServicePolicyCheck(_ServiceCategoryPolicyCheck):
    id = "FRR-POLICY-009"
    category = CLEAR_TEXT


class RdpPolicyReviewCheck(_ServiceCategoryPolicyCheck):
    id = "FRR-POLICY-010"
    category = REMOTE_DESKTOP


class DatabaseServicePolicyReviewCheck(_ServiceCategoryPolicyCheck):
    id = "FRR-POLICY-011"
    category = DATABASE


class AdministrativeAccessPolicyCheck(DeterministicCheck):
    """Nipper `NSA-FLTR-007`, "Rules Allow Access To Administrative Services".

    The device's own control plane put inside the data path.  FRR reported
    administrative exposure only from a zone that declares admin services
    (`FRR-MGMT-006`/`007`), which is an SFOS-shaped idea; every other platform
    expresses it as an ordinary rule whose destination is the appliance.  On
    one real SonicWall the rules read
    ``Partner_Public_IP -> All X2 Management IP : HTTPS Management`` and FRR
    said nothing about them.

    Two shapes are recognised, and only these two, so an ordinary rule to a
    server on tcp/443 is not swept up:

    * the service is one the platform names for managing itself -- SonicOS
      writes "HTTPS Management", "SSH Management" -- which exists for no other
      purpose; or
    * the destination is the appliance's own address (an interface address, or
      an object whose name says so) and the service is an administrative
      protocol.
    """

    id = "FRR-POLICY-022"

    #: Ports that administer a network device.
    _ADMIN_PORTS = {22, 23, 80, 443, 161, 162, 8443}
    #: Destination object names that name the appliance itself.
    _DEVICE_NAME = re.compile(
        r"\b(management|mgmt)\s+ip\b|\binterface\s+ip\b|\bself\b|\bthis[- ]device\b",
        re.IGNORECASE,
    )
    _ADMIN_SERVICE_NAME = re.compile(r"\bmanagement\b|\badmin(istration)?\b", re.IGNORECASE)

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        device_addresses = self._device_addresses(model)
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            named = [value for value in policy.services if self._ADMIN_SERVICE_NAME.search(value)]
            reason = None
            if named:
                reason = f"service {', '.join(sorted(set(named))[:4])} administers the appliance itself"
            elif self._targets_device(policy, device_addresses) and self._administrative(policy):
                reason = (
                    f"destination {', '.join(policy.destinations[:3])} is the appliance's own "
                    f"management address and the rule carries {', '.join(policy.services[:3])}"
                )
            if reason is None:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"{describe_policy(policy)}. Administrative access: {reason}.",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings

    def _device_addresses(self, model: CommonFirewallModel) -> set[str]:
        """The appliance's own host addresses -- never their subnets.

        Including ``network_prefixes`` made the interface's whole segment count
        as "the device", so a rule to the 203.0.113.0/24 LAN read as a rule to
        the firewall.  Only the host address on the interface is the device.
        """
        values: set[str] = set()
        for interface in model.interfaces:
            if interface.ip_address:
                values.add(interface.ip_address.split("/")[0].split()[0])
        return values

    def _targets_device(self, policy, device_addresses: set[str]) -> bool:
        for value in policy.destinations:
            if self._DEVICE_NAME.search(value):
                return True
            if not self._is_single_host(value):
                continue
            if value.split("/")[0].split()[0] in device_addresses:
                return True
        return False

    @staticmethod
    def _is_single_host(value: str) -> bool:
        """A destination that names one address, not a range or a network."""
        text = value.strip()
        if "-" in text:
            return False
        if "/" in text:
            return text.rsplit("/", 1)[-1] in {"32", "128"}
        parts = text.split()
        if len(parts) == 2:
            return parts[1] in {"255.255.255.255", "/32"}
        return len(parts) == 1

    def _administrative(self, policy) -> bool:
        for value in policy.services:
            for port in re.findall(r"\b(\d{1,5})\b", value):
                if int(port) in self._ADMIN_PORTS:
                    return True
        return False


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


class SnmpV3RestrictionCheck(DeterministicCheck):
    """Whether SNMP access is confined to v3 with a restricted view.

    Clear-text SNMP belongs to ``FRR-MGMT-002``, which proves it from the
    community string or the version.  This control used to report that same
    condition first, so a device with a v2c community raised two findings
    saying one thing.  It now answers only what the other does not: the
    export confirms neither a v3 user nor a view restriction, which is a
    question for the assessor rather than a measured weakness.
    """

    id = "FRR-SNMP-001"
    #: SNMP is a chassis service -- FortiOS configures it under `config
    #: global`, outside every VDOM.  Without this the check ran against each
    #: VDOM model, whose SNMP settings are empty because they live in the
    #: global block, and a device with a v3 user and three views raised
    #: "SNMPv3 with view restriction was not confirmed" five times.
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        # A device that answers SNMP is in scope even where the export carried
        # no SNMP block to parse.  Keying this on `snmp.enabled` alone meant an
        # interface with `set allowaccess ... snmp` and nothing else said about
        # it produced no SNMP finding at all -- neither a weakness nor a
        # question -- which reads as a device that was checked and passed.
        if not model.snmp.enabled and "snmp" not in {
            service.lower() for service in model.management_services
        }:
            return []
        versions = {version.lower() for version in model.snmp.versions}
        if "v1" in versions or "v2c" in versions or model.snmp.communities:
            # Reported as clear-text SNMP by FRR-MGMT-002, with the community
            # string or the version as its proof.
            return []
        if "v3" not in versions or not model.snmp.views:
            return [
                self.finding(
                    finding_id=self.id,
                    evidence=[Evidence(location="snmp", detail="SNMPv3 with view restriction was not confirmed")],
                )
            ]
        return []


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


class AaaConfigurationCheck(DeterministicCheck):
    id = "FRR-AAA-001"
    scope = "device"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        params = model.aaa.central_auth
        if params:
            return self._by_parameter(params)
        if model.aaa.radius_servers or model.aaa.tacacs_servers or model.aaa.ldap_servers:
            return []
        return [
            self.finding(
                finding_id=self.id,
                evidence=[Evidence(location="aaa", detail="RADIUS/TACACS+ server was not confirmed")],
            )
        ]

    _MARK = {"enabled": "Enabled", "missing": "Not found", "weak": "Weak"}

    def _by_parameter(self, params) -> list[Finding]:
        """Where the parser read each parameter, report what is and is not in place.

        Nothing required in place is the plain absence finding.  Everything in
        place is no finding.  Anything between is **partially enabled**: still
        open, with one evidence row per parameter -- the line that sets it, or
        for one that is missing, the line of the block it belongs in.
        """
        required = [p for p in params if p.required]
        gaps = [p for p in params if p.status != "enabled"]
        if not gaps:
            return []
        if not any(p.status == "enabled" for p in required):
            state, title = None, None
        else:
            state = "partially_enabled"
            core_ok = all(p.status == "enabled" for p in required)
            title = (
                "Centralised authentication partially enabled: login is central, hardening incomplete"
                if core_ok
                else "Centralised authentication partially enabled: login not fully configured"
            )
        evidence = []
        for p in params:
            gap = p.status != "enabled"
            detail = f"{self._MARK.get(p.status, p.status)} -- {p.label}: {p.detail}"
            if gap and p.hint:
                detail += f" Hint: {p.hint}"
            evidence.append(
                Evidence(
                    location=f"aaa.{p.key}",
                    detail=detail,
                    raw_line_number=p.line_number if p.line else None,
                    raw_snippet=p.line,
                    raw_context=p.context,
                    # A missing setting has no line of its own; the one shown is
                    # where it would go, and must not read as proof.
                    proof_status=(
                        "insertion_point" if p.status == "missing" and p.line
                        else "config_statement" if p.line
                        else "absent_from_export"
                    ),
                )
            )
        fields = {}
        if state:
            done = [p.label for p in params if p.status == "enabled"]
            open_ = [f"{p.label} ({self._MARK[p.status].lower()})" for p in gaps]
            fields = {
                "title": title,
                "configuration_state": state,
                # Observed in the export, so the gaps are open findings, not
                # questions for an assessor. MFA at the server stays manual and
                # is said so in the recommendation.
                "requires_manual_validation": False,
                "evidence_basis": "observed",
                "description": (
                    f"Centralised administrator authentication is partly in place. Enabled: "
                    f"{'; '.join(done)}. Open: {'; '.join(open_)}."
                ),
                # Self-contained, because the action tracker carries this text
                # and not the evidence rows.
                "recommendation_override": " ".join(
                    [
                        f"{number}. {p.label}"
                        + (f" (line {p.line_number})" if p.line_number else "")
                        + f": {p.hint or p.detail}"
                        for number, p in enumerate(gaps, start=1)
                    ]
                    + [
                        "Then confirm on the authentication server that MFA is enforced for "
                        "administrators, which the firewall export cannot show."
                    ]
                ),
            }
        return [self.finding(finding_id=self.id, evidence=evidence, target_values=fields)]


class VpnCryptoBaselineCheck(DeterministicCheck):
    """Cryptographic baseline for the VPN configuration.

    A disabled tunnel is deliberately *not* treated the way a disabled rule is.
    A rule's scope is exactly itself, so switching it off provably stops the
    traffic.  A weak proposal is not owned by the tunnel: an IKE proposal set is
    offered by the responder to any peer that negotiates, and SSL-VPN settings
    apply the moment the service is switched on.  The export cannot show whether
    the IKE or SSL-VPN listener is running, so when every extracted tunnel is
    disabled the finding is routed to manual validation under ``FRR-VPN-003``
    rather than reported as an active weakness or dropped.
    """

    id = "FRR-VPN-002"

    #: Reported instead of ``FRR-VPN-002`` when no enabled tunnel was extracted.
    UNSCOPED_ID = "FRR-VPN-003"

    #: RFC 8247 s2.4: groups 1, 2 and 5 are MUST NOT; 22, 23 and 24 are
    #: SHOULD NOT. Everything from 14 up is acceptable, and the elliptic
    #: curve groups 19, 20 and 21 are stronger than the MODP ones.
    #:
    #: The gate was `!= "24"`, so a tunnel negotiating group 21 -- a 521-bit
    #: elliptic curve -- was reported as weak, while the only group the check
    #: accepted is one the RFC deprecates.
    _WEAK_DH_GROUPS = frozenset({"1", "2", "5", "22", "23", "24"})

    #: RFC 8247 s2.2: the SHA2 family. The gate was `!= "SHA512"`, so SHA-256
    #: and SHA-384 -- the MUST and SHOULD of that RFC -- were reported weak.
    _APPROVED_HASHES = frozenset({"sha256", "sha384", "sha512", "sha2256", "sha2384", "sha2512"})

    #: 24 hours. The gate was `!= 28800`, which flagged a *shorter* lifetime
    #: -- a stronger setting -- as readily as a longer one.
    _MAX_PHASE1_LIFETIME = 86400

    @staticmethod
    def _normalise(value: str) -> str:
        return value.lower().replace("-", "").replace("_", "").replace("hmac", "").strip()

    #: The statement that states each weakness. The proof is the first one the
    #: export has, in the order the weaknesses are listed: a finding raised by
    #: a disabled PFS was proved by ``set proposal aes256-sha256``, a line
    #: that is compliant and says nothing about PFS.
    _ANCHORS = {
        "IKE version": ["set ike-version", "crypto ikev1", "crypto isakmp policy"],
        "encryption": ["set proposal", "crypto ikev2 proposal", "crypto isakmp policy", "encryption"],
        "integrity": ["set proposal", "crypto ikev2 proposal", "crypto isakmp policy", "integrity"],
        "DH group": ["set dhgrp", "group"],
        "key lifetime": ["set keylife", "lifetime"],
        "PFS": ["set pfs", "set pfs group"],
        "split tunnelling": ["set split-tunneling", "split-tunnel-policy"],
    }

    def _anchors(self, labels: list[str]) -> list[str]:
        anchors: list[str] = []
        for label in labels:
            for anchor in self._ANCHORS.get(label, []):
                if anchor not in anchors:
                    anchors.append(anchor)
        return anchors

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.vpn_configuration:
            return []
        crypto = model.vpn_crypto
        issues = []
        #: What the title names, so a finding raised only by a disabled PFS
        #: is not titled "weak encryption or integrity algorithm".
        labels: list[str] = []
        if crypto.ike_version and crypto.ike_version.lower() != "ikev2":
            issues.append(f"IKE version is {crypto.ike_version}")
            labels.append("IKE version")
        # AES-256 (and stronger approved suites) is the normal baseline; the
        # previous AES-512-only gate incorrectly flagged standard AES-256.
        if crypto.phase1_encryption and crypto.phase1_encryption.upper() not in {"AES-256", "AES256", "AES-512", "AES512"}:
            issues.append(f"phase 1 encryption is {crypto.phase1_encryption}")
            labels.append("encryption")
        if crypto.phase1_hash and self._normalise(crypto.phase1_hash) not in self._APPROVED_HASHES:
            issues.append(f"phase 1 hash is {crypto.phase1_hash}")
            labels.append("integrity")
        group = (crypto.phase1_dh_group or "").strip().lower().replace("group", "").strip()
        if group and group in self._WEAK_DH_GROUPS:
            issues.append(
                f"phase 1 DH group is {crypto.phase1_dh_group}"
                + (" (RFC 8247 lists it as MUST NOT / SHOULD NOT)" if group in {"1", "2", "5", "22", "23", "24"} else "")
            )
            labels.append("DH group")
        if crypto.phase1_lifetime_seconds and crypto.phase1_lifetime_seconds > self._MAX_PHASE1_LIFETIME:
            hours = crypto.phase1_lifetime_seconds / 3600
            issues.append(
                f"phase 1 lifetime is {crypto.phase1_lifetime_seconds} seconds ({hours:.0f} hours)"
            )
            labels.append("key lifetime")
        if crypto.pfs_enabled is False:
            issues.append("PFS is disabled")
            labels.append("PFS")
        if crypto.split_tunnel_enabled is True:
            issues.append("split tunneling is enabled")
            labels.append("split tunnelling")
        if not issues:
            return []
        anchors = self._anchors(labels)
        if any(vpn.enabled for vpn in model.vpn_configuration):
            return [
                self.finding(
                    finding_id=self.id,
                    title_values={"summary": _join(labels)},
                    target_values={
                        "description": (
                            "The IKE proposal this device offers falls below the "
                            f"baseline on {_join(labels)}: {'; '.join(issues)}. The "
                            "responder offers its proposal set to any peer that "
                            "negotiates, so the weakest entry in it is what an "
                            "attacker gets to choose."
                        )
                    },
                    evidence=[
                        Evidence(
                            location="vpn_crypto",
                            detail="; ".join(issues),
                            config_anchor=anchors,
                        )
                    ],
                )
            ]
        dormant = ", ".join(vpn.name for vpn in model.vpn_configuration)
        rule = self.catalog.get(self.UNSCOPED_ID)
        return [
            Finding(
                id=self.UNSCOPED_ID,
                title=rule.title,
                severity=rule.severity,
                description=rule.description,
                evidence=[
                    Evidence(
                        location="vpn_crypto",
                        detail=(
                            f"{'; '.join(issues)}. Every extracted tunnel is disabled ({dormant}), "
                            "but the export cannot show whether the IKE or SSL-VPN listener is running, "
                            "so the proposal set may still be offered to a peer."
                        ),
                        config_anchor=anchors,
                    )
                ],
                requires_manual_validation=True,
                benchmark_basis=rule.benchmarks,
                compliance=rule.compliance,
                references=rule.references,
            )
        ]


class VlanBindingGapCheck(DeterministicCheck):
    id = "FRR-VLAN-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            if not interface.enabled or interface.vlan_id is None or is_layer2_port(interface):
                continue
            # Only an enabled rule binds a segment. A VLAN whose sole policy is
            # disabled has no security binding, so counting the dormant rule
            # here suppressed the very finding this control exists to raise --
            # the opposite direction to every other disabled-rule exclusion.
            bound = any(
                policy.attached_interface == interface.name
                or interface.name in [*policy.source_zones, *policy.destination_zones]
                or (
                    interface.zone
                    and interface.zone in [*policy.source_zones, *policy.destination_zones]
                )
                for policy in model.security_policies
                if not policy.disabled
            )
            gaps = []
            if not interface.zone:
                gaps.append("zone")
            if not interface.ip_address:
                gaps.append("IP address")
            if not bound:
                gaps.append("security-policy binding")
            if not gaps:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    title_values={"gaps": _join(gaps), "interface": interface.name},
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}",
                            detail=f"VLAN {interface.vlan_id}; missing {', '.join(gaps)}",
                        )
                    ],
                    target_values={
                        "vlan_id": interface.vlan_id,
                        "interface_name": interface.name,
                        "zone": interface.zone,
                        "attribution_confidence": "confirmed",
                    },
                )
            )
        return findings


class BroadInterVlanAccessCheck(DeterministicCheck):
    id = "FRR-VLAN-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        vlan_by_zone: dict[str, int] = {}
        for interface in model.interfaces:
            if interface.vlan_id is None:
                continue
            vlan_by_zone[interface.name.lower()] = interface.vlan_id
            if interface.zone:
                vlan_by_zone[interface.zone.lower()] = interface.vlan_id
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.disabled or policy.action != "allow":
                continue
            source_vlans = {
                vlan_by_zone[zone.lower()]
                for zone in policy.source_zones
                if zone.lower() in vlan_by_zone
            }
            destination_vlans = {
                vlan_by_zone[zone.lower()]
                for zone in policy.destination_zones
                if zone.lower() in vlan_by_zone
            }
            if not source_vlans or not destination_vlans or source_vlans == destination_vlans:
                continue
            broad = any(
                not values
                or any(value.lower() in {"any", "all", "0.0.0.0/0"} or is_negated(value) for value in values)
                for values in (policy.sources, policy.destinations, policy.services)
            )
            if not broad:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=(
                                f"Broad inter-VLAN path {sorted(source_vlans)} -> "
                                f"{sorted(destination_vlans)}. {describe_policy(policy)}"
                            ),
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values={
                        "vlan_id": next(iter(source_vlans)) if len(source_vlans) == 1 else None,
                        "interface_name": policy.attached_interface,
                        "zone": " -> ".join([*policy.source_zones, *policy.destination_zones]),
                        "rulebase_name": policy.rulebase_name,
                        "policy_sequence": policy.sequence,
                        "direction": policy.direction,
                        "attribution_confidence": "confirmed",
                    },
                )
            )
        return findings


class VlanManagementExposureCheck(DeterministicCheck):
    id = "FRR-VLAN-003"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for interface in model.interfaces:
            services = sorted({service.lower() for service in interface.management_services})
            zone = (interface.zone or "").lower()
            if (
                interface.vlan_id is None
                or not services
                or any(marker in zone for marker in ("mgmt", "manage", "oob"))
            ):
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{interface.name}",
                    evidence=[
                        Evidence(
                            location=f"interfaces.{interface.name}.management_services",
                            detail=(
                                f"VLAN {interface.vlan_id}, zone "
                                f"{interface.zone or 'unassigned'}: {', '.join(services)}"
                            ),
                        )
                    ],
                    target_values={
                        "vlan_id": interface.vlan_id,
                        "interface_name": interface.name,
                        "zone": interface.zone,
                        "attribution_confidence": "confirmed",
                    },
                )
            )
        return findings


class _ObjectReferenceCheck(DeterministicCheck):
    """Shared reference index for the two address-object hygiene controls."""

    #: Objects every FortiOS device ships with. They exist whether or not an
    #: operator ever uses them, so reporting them as unused is noise.
    VENDOR_DEFAULT_OBJECTS = frozenset(
        {
            "all",
            "none",
            "fabric_device",
            "firewall_auth_portal_address",
            "sslvpn_tunnel_addr1",
            "sslvpn_tunnel_ipv6_addr1",
            "metadata-server",
            "google-play",
            "gmail.com",
            "wildcard.google.com",
            "wildcard.dropbox.com",
            "login.microsoft.com",
            "login.microsoftonline.com",
            "login.windows.net",
            "autoupdate.opera.com",
            "swscan.apple.com",
            "update.microsoft.com",
            # PAN-OS ships these external dynamic lists inside the OS. A rule
            # may name one and no export ever defines it, so every Palo Alto
            # using them reported undefined address references.
            "panw-bulletproof-ip-list",
            "panw-highrisk-ip-list",
            "panw-known-ip-list",
            "panw-torexit-ip-list",
        }
    )

    KEYWORDS = frozenset({"any", "all", "none", ""})

    #: Platforms that define an address macro per interface. Restricted to
    #: these deliberately: on SFOS an object named after an interface
    #: (``SPECIAL_DMZ`` on one real export) is operator configuration that
    #: happens to reuse the name, and excusing it would hide real dead config.
    _INTERFACE_MACRO_VENDORS = frozenset({FirewallVendor.PFSENSE, FirewallVendor.OPNSENSE})

    def _interface_macro_names(self, model: CommonFirewallModel) -> set[str]:
        """Names the platform defines for an interface rather than the operator.

        A pf front-end gives every assigned interface a ``lan``/``lanip`` pair
        of address macros. They exist because the interface exists, so an
        unreferenced one is not dead configuration an operator left behind --
        the same reason the FortiOS built-ins above are excluded.
        """
        if model.vendor not in self._INTERFACE_MACRO_VENDORS:
            return set()
        names: set[str] = set()
        for interface in model.interfaces:
            name = self._clean(interface.name)
            if name:
                names.update({name, f"{name}ip"})
        return names

    def _referenced_names(self, model: CommonFirewallModel) -> set[str]:
        """Every name the configuration points at, from any referencing site."""
        names: set[str] = set()
        for policy in model.security_policies:
            names.update(self._clean(value) for value in [*policy.sources, *policy.destinations])
        for policy in model.nat_policies:
            for value in (
                policy.source,
                policy.destination,
                policy.translated_source,
                policy.translated_destination,
            ):
                if value:
                    names.add(self._clean(str(value)))
        for group in model.object_groups:
            names.update(self._clean(member) for member in group.members)
        return {name for name in names if name}

    def _clean(self, value: str) -> str:
        return value.strip().strip('"').lower()

    def _is_literal_address(self, value: str) -> bool:
        try:
            ipaddress.ip_network(value, strict=False)
            return True
        except ValueError:
            pass
        # FortiOS and ASA write a network as "address netmask" rather than CIDR.
        parts = value.split()
        if len(parts) == 2:
            try:
                ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)
                return True
            except ValueError:
                pass
        if "-" in value:
            start, _, end = value.partition("-")
            try:
                ipaddress.ip_address(start.strip())
                ipaddress.ip_address(end.strip())
                return True
            except ValueError:
                pass
        return bool(re.match(r"^[\w.*-]+\.[a-z]{2,}$", value, re.I))


class UnusedAddressObjectCheck(_ObjectReferenceCheck):
    """Report address objects that nothing in the configuration references.

    Reported once per context rather than once per object: a real chassis
    carries hundreds of them, and a finding per object would bury every other
    result in the report.
    """

    id = "FRR-OBJECT-001"
    model_form = "raw"

    #: Names listed in the evidence. The finding states the full count; the
    #: sample keeps one entry readable in a rendered report.
    SAMPLE_SIZE = 12

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        # Without a rulebase there is nothing to be referenced from, so every
        # object would look unused. That says nothing about the device.
        if not self.enabled or not model.address_objects or not model.security_policies:
            return []
        unused = self.unused(model)
        if not unused:
            return []
        shown = unused[: self.SAMPLE_SIZE]
        detail = ", ".join(f"{item.name} = {item.value}" for item in shown)
        if len(unused) > len(shown):
            detail += f", and {len(unused) - len(shown)} more"
        context = model.context_name or model.device_name or "this device"
        return [
            self.finding(
                finding_id=f"{self.id}:{context}",
                evidence=[
                    Evidence(
                        location="address_objects",
                        detail=f"{len(unused)} of {len(model.address_objects)} address objects are "
                        f"referenced by no policy, NAT rule or group: {detail}.",
                    )
                ],
                title_values={"context": context, "count": str(len(unused))},
                target_values={"attribution_confidence": "confirmed"},
            )
        ]


    def unused(self, model: CommonFirewallModel) -> list:
        """The address objects nothing references; shared with the Relationships view."""
        if not model.security_policies:
            return []
        referenced = self._referenced_names(model)
        platform_defined = self._interface_macro_names(model)
        return [
            item
            for item in model.address_objects
            if self._clean(item.name) not in referenced
            and self._clean(item.name) not in self.VENDOR_DEFAULT_OBJECTS
            and self._clean(item.name) not in platform_defined
        ]


class UndefinedAddressReferenceCheck(_ObjectReferenceCheck):
    """Report policy references that resolve to no object, group or address.

    This is the signal that a rule's real scope is unknown. It catches a
    decommissioned object still named by a rule, and it catches a parser or
    export gap: when a whole class of object definition is missing, every rule
    that names one lands here.
    """

    id = "FRR-OBJECT-002"
    model_form = "raw"

    SAMPLE_SIZE = 12

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.security_policies:
            return []
        undefined = self.undefined(model)
        if not undefined:
            return []
        shown = sorted(undefined)[: self.SAMPLE_SIZE]
        detail = ", ".join(f"{name} (used by {len(undefined[name])} rule{'' if len(undefined[name]) == 1 else 's'})" for name in shown)
        if len(undefined) > len(shown):
            detail += f", and {len(undefined) - len(shown)} more"
        context = model.context_name or model.device_name or "this device"
        return [
            self.finding(
                finding_id=f"{self.id}:{context}",
                evidence=[
                    Evidence(
                        location="security_policies",
                        detail=f"{len(undefined)} referenced name(s) resolve to no address object, "
                        f"group or literal address: {detail}.",
                    )
                ],
                title_values={"context": context, "count": str(len(undefined))},
                target_values={"attribution_confidence": "confirmed"},
            )
        ]

    def undefined(self, model: CommonFirewallModel) -> dict[str, list[str]]:
        """Names rules use that resolve to nothing, with the rules using each."""
        defined = {self._clean(item.name) for item in model.address_objects}
        defined.update(self._clean(group.name) for group in model.object_groups)
        # A FortiGate rule publishing a server names the virtual IP, which the
        # export defines under NAT, not as an address object.
        defined.update(self._clean(nat.name) for nat in model.nat_policies if nat.name)
        defined.update(self._clean(item.name) for item in model.service_objects)
        # An object the platform supplies is defined; it is simply not written
        # into the export.
        defined.update(self.VENDOR_DEFAULT_OBJECTS)
        undefined: dict[str, list[str]] = {}
        for policy in model.security_policies:
            if policy.disabled:
                # A dormant rule's scope being unknown is not a live exposure.
                # FRR-POLICY-019 reports what the rule would do if re-enabled.
                continue
            for value in [*policy.sources, *policy.destinations]:
                # A negated reference names the object after `not:`; an
                # Internet Service is a database entry the vendor supplies.
                if value.lower().startswith("internet-service"):
                    continue
                if value.lower().startswith("not:"):
                    value = value[4:]
                name = self._clean(value)
                if name in self.KEYWORDS or name in defined or self._is_literal_address(name):
                    continue
                # PAN-OS matches a two-letter country code (`CN`, `RU`) as a
                # built-in region. Read as an undefined object, all 51 names
                # on one real export were reported missing.
                if model.vendor == FirewallVendor.PALO_ALTO and re.fullmatch(r"[A-Z]{2}", value.strip().strip('"')):
                    continue
                undefined.setdefault(value.strip().strip('"'), []).append(policy.name)
        return undefined


class DisabledRuleLatentRiskCheck(DeterministicCheck):
    """What a disabled rule would permit the moment somebody re-enables it.

    A disabled rule matches no traffic, so every exposure control skips it and
    Nipper excludes it from 15 of its 16 filter-rule issues.  Dropping it from
    the report entirely is the wrong correction: the rule is one toggle from
    live, and re-enabling commonly happens during an incident, outside change
    control.  This records the conditions once per dormant rule -- the unit an
    assessor acts on, since the decision is "delete it, or fix these before it
    goes back in" -- and stays informational so it never counts as a failed
    control or reaches the remediation roadmap.
    """

    id = "FRR-POLICY-019"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if not policy.disabled or policy.action != "allow":
                continue
            conditions = [case.title for case in matched_test_cases(policy)]
            if not conditions:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=(
                                f"Rule is disabled and permits no traffic today. If re-enabled it would "
                                f"match {plural(len(conditions), 'flow condition')}: {'; '.join(conditions)}."
                            ),
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings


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
    #: `av-profile` line. `FROM-JANKINS_TO-INTERNET` on a real device carries
    #: `set utm-status enable` and `set profile-group "CBE-BLANK-PROFILE"` --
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


def _hardening_evidence(item, location: str) -> Evidence:
    """Evidence for a hardening setting, quoting the line it was read from."""
    return Evidence(
        location=location,
        detail=item.detail,
        raw_line_number=item.line_number,
        raw_snippet=item.line,
        proof_status="config_statement" if item.line else "absent_from_export",
    )


class _HardeningItemCheck(DeterministicCheck):
    """One finding per hardening item a vendor reader reported."""

    scope = "device"
    #: Attribute of ``HardeningSettings`` holding the items.
    field_name = ""
    location = ""

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        return [
            self.finding(
                finding_id=f"{self.id}:{item.subject}",
                evidence=[_hardening_evidence(item, f"{self.location}.{item.subject}")],
                title_values={"subject": item.subject},
            )
            for item in getattr(model.hardening, self.field_name)
        ]


class SourceVerificationCheck(_HardeningItemCheck):
    """Internet-facing interface with anti-spoofing (uRPF / src-check) off."""

    id = "FRR-SPOOF-001"
    field_name = "spoofing"
    location = "hardening.spoofing"


class WeakManagementCryptoCheck(_HardeningItemCheck):
    """SSH v1, admin HTTPS below TLS 1.2, FortiOS strong-crypto off."""

    id = "FRR-MGMT-009"
    field_name = "weak_admin_crypto"
    location = "hardening.admin_crypto"


class DosProtectionCheck(_HardeningItemCheck):
    """Internet-facing interface or zone with no flood / DoS protection."""

    id = "FRR-DOS-001"
    field_name = "dos"
    location = "hardening.dos"


class RoutingAuthenticationCheck(_HardeningItemCheck):
    """OSPF or BGP adjacency with no authentication."""

    id = "FRR-ROUTE-004"
    field_name = "routing_auth"
    location = "hardening.routing"


class CommandAccountingCheck(_HardeningItemCheck):
    """TACACS+ in use without command accounting or authorization."""

    id = "FRR-AAA-002"
    field_name = "aaa_accounting"
    location = "hardening.aaa"


class IntrazoneAllowCheck(_HardeningItemCheck):
    """A zone that passes traffic between its members without a policy."""

    id = "FRR-ZONE-001"
    scope = "context"
    field_name = "intrazone"
    location = "zones"


class DefaultSnmpCommunityCheck(DeterministicCheck):
    """An SNMP community left at a well-known default."""

    id = "FRR-SNMP-004"
    scope = "device"
    DEFAULTS = frozenset({"public", "private", "cisco", "community", "admin", "snmp", "snmpd", "default"})

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        # SonicOS keeps `public` as the community value with SNMP switched off;
        # a default on a disabled service exposes nothing.
        if not self.enabled or not model.snmp.enabled:
            return []
        defaults = sorted(
            {
                community.strip().strip('"')
                for community in model.snmp.communities
                if community.strip().strip('"').lower() in self.DEFAULTS
            }
        )
        return [
            self.finding(
                finding_id=f"{self.id}:{community}",
                evidence=[
                    Evidence(
                        location="snmp.communities",
                        detail=f"SNMP community '{community}' is a well-known default that scanners try first.",
                        config_anchor=[
                            "snmp-server community", "snmp-server host",
                            "config system snmp community > set name", "set name", "<community>",
                        ],
                    )
                ],
                title_values={"community": community},
            )
            for community in defaults
        ]


def _is_private_or_reserved(value: str) -> bool:
    try:
        network = ipaddress.ip_network(value.split()[0] if "/" in value else value.replace(" ", "/"), strict=False)
    except ValueError:
        return False
    if network.prefixlen == 0:
        return False
    return network.is_private or network.is_reserved or network.is_loopback or network.is_link_local


class SpoofableInboundRuleCheck(DeterministicCheck):
    """An allow rule from an internet-facing interface that names private sources.

    Private and reserved addresses cannot arrive from the internet unforged.
    A rule accepting them there is either a mistake or trusts spoofed traffic.
    """

    id = "FRR-SPOOF-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled or not model.hardening.internet_zones:
            return []
        internet = {zone.lower() for zone in model.hardening.internet_zones}
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.action != "allow" or policy.disabled:
                continue
            zones = [zone for zone in policy.source_zones if zone.lower() in internet]
            if not zones:
                continue
            addresses = flatten_address_values(policy.sources)
            private = [value for value in addresses if _is_private_or_reserved(value)]
            if not private:
                continue
            shown = ", ".join(private[:4]) + (f" and {len(private) - 4} more" if len(private) > 4 else "")
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"Accepts private or reserved source {shown} from internet-facing "
                            f"{_join(zones)}. {describe_policy(policy)}",
                            config_anchor=["set srcaddr", "<source>", "<member>"],
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings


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


class SourcePortTrustCheck(DeterministicCheck):
    """An allow rule keyed on the *source* port with the destination port open.

    A source port is chosen by the sender. ``permit udp any eq 53 any`` lets
    anything reach any port so long as it sends from port 53 -- the classic
    filter bypass. Often it is a destination port entered in the wrong field.
    """

    id = "FRR-POLICY-027"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        if not self.enabled:
            return []
        findings: list[Finding] = []
        for policy in model.security_policies:
            if policy.action != "allow" or policy.disabled or not policy.source_ports:
                continue
            open_destination = all(
                service_shape(value).is_any or not service_shape(value).ports for value in policy.services
            ) if policy.services else True
            if not open_destination:
                continue
            findings.append(
                self.finding(
                    finding_id=f"{self.id}:{policy.id}",
                    evidence=[
                        Evidence(
                            location=policy.id,
                            detail=f"Matches on source port {', '.join(policy.source_ports)} and permits any "
                            f"destination port. {describe_policy(policy)}",
                        )
                    ],
                    title_values={"policy_name": policy.name},
                    target_values=self.policy_target(policy),
                )
            )
        return findings


class ReviewEngine:
    def __init__(
        self,
        checks: list[DeterministicCheck] | None = None,
        catalog: RuleCatalog | None = None,
    ) -> None:
        self.catalog = catalog or RuleCatalog.load()
        self.checks = checks or [
            AnyAnyAllowCheck(self.catalog),
            MissingRuleLoggingCheck(self.catalog),
            InsecureManagementServiceCheck(self.catalog),
            WeakSnmpManagementCheck(self.catalog),
            DuplicateSecurityPolicyCheck(self.catalog),
            ShadowedSecurityPolicyCheck(self.catalog),
            MissingHighAvailabilityCheck(self.catalog),
            NoFilteringRulesCheck(self.catalog),
            NoAdminTimeoutCheck(self.catalog),
            WeakPasswordPolicyCheck(self.catalog),
            GlobalLoggingNotConfirmedCheck(self.catalog),
            MissingSecureManagementCheck(self.catalog),
            InterfaceCleartextManagementCheck(self.catalog),
            DisabledPolicyCleanupCheck(self.catalog),
            ExpiredScheduleRuleCheck(self.catalog),
            DenyRuleMissingLoggingCheck(self.catalog),
            BroadSourceAllowCheck(self.catalog),
            BroadDestinationAllowCheck(self.catalog),
            BroadServiceAllowCheck(self.catalog),
            WidePortRangeCheck(self.catalog),
            EnabledInterfaceWithoutZoneCheck(self.catalog),
            InterfaceMissingIpCheck(self.catalog),
            DefaultRouteReviewCheck(self.catalog),
            RouteMissingInterfaceCheck(self.catalog),
            NatPolicyReviewCheck(self.catalog),
            VpnMissingPeerCheck(self.catalog),
            CertificateExpiryNotExtractedCheck(self.catalog),
            HostnameNotConfiguredCheck(self.catalog),
            BroadServiceObjectCheck(self.catalog),
            CleartextServicePolicyCheck(self.catalog),
            RdpPolicyReviewCheck(self.catalog),
            DatabaseServicePolicyReviewCheck(self.catalog),
            AdministrativeAccessPolicyCheck(self.catalog),
            SourceVerificationCheck(self.catalog),
            SpoofableInboundRuleCheck(self.catalog),
            InternetRuleWithoutIpsCheck(self.catalog),
            DefaultSnmpCommunityCheck(self.catalog),
            WeakManagementCryptoCheck(self.catalog),
            DosProtectionCheck(self.catalog),
            RoutingAuthenticationCheck(self.catalog),
            UndocumentedRuleCheck(self.catalog),
            SourcePortTrustCheck(self.catalog),
            IntrazoneAllowCheck(self.catalog),
            CommandAccountingCheck(self.catalog),
            ManagementAccessRestrictionCheck(self.catalog),
            BannerNotConfirmedCheck(self.catalog),
            SnmpV3RestrictionCheck(self.catalog),
            NtpConfigurationCheck(self.catalog),
            AaaConfigurationCheck(self.catalog),
            VpnCryptoBaselineCheck(self.catalog),
            VlanBindingGapCheck(self.catalog),
            BroadInterVlanAccessCheck(self.catalog),
            VlanManagementExposureCheck(self.catalog),
            IncompleteExportScopeCheck(self.catalog),
            AdminAccessFromUntrustedZoneCheck(self.catalog),
            AdminSessionLogoutDisabledCheck(self.catalog),
            TrunkNegotiationCheck(self.catalog),
            PortFastWithoutBpduGuardCheck(self.catalog),
            AccessPortSecurityCheck(self.catalog),
            BpduFilterCancelsGuardCheck(self.catalog),
            BpduGuardNotEnabledCheck(self.catalog),
            RootGuardNotEnabledCheck(self.catalog),
            LoopGuardNotEnabledCheck(self.catalog),
            WeakPasswordHashCheck(self.catalog),
            PredictableAdminAccountCheck(self.catalog),
            AdminLineWithoutTimeoutCheck(self.catalog),
            UnconfiguredInterfaceCheck(self.catalog),
            UnauthenticatedTimeSourceCheck(self.catalog),
            SnmpV3WithoutPrivacyCheck(self.catalog),
            WeakSyslogSeverityCheck(self.catalog),
            AdminAccessFromSubnetCheck(self.catalog),
            NameResolutionEnabledCheck(self.catalog),
            SnmpFileTransferUnrestrictedCheck(self.catalog),
            PlatformDefaultServiceCheck(self.catalog),
            LongAdminTimeoutCheck(self.catalog),
            WeakPasswordAgeCheck(self.catalog),
            PostLoginBannerDisabledCheck(self.catalog),
            MissingDenyAllTerminatorCheck(self.catalog),
            UnusedAddressObjectCheck(self.catalog),
            UndefinedAddressReferenceCheck(self.catalog),
            AnyProtocolAllowCheck(self.catalog),
            AnyIpAllowCheck(self.catalog),
            BroadSourceNetworkCheck(self.catalog),
            BroadDestinationNetworkCheck(self.catalog),
            PasswordlessAccountCheck(self.catalog),
            PasswordExpiryWarningCheck(self.catalog),
            MinimumPasswordLengthCheck(self.catalog),
            PasswordComplexityCheck(self.catalog),
            PasswordHistoryCheck(self.catalog),
            AccountLockoutCheck(self.catalog),
            OspfLsaLimitCheck(self.catalog),
            DisabledRuleLatentRiskCheck(self.catalog),
            UninspectedFileTransferCheck(self.catalog),
            CertificateOnlyInspectionCheck(self.catalog),
            SuppressedTrafficLoggingCheck(self.catalog),
        ]

    def analyze(
        self,
        model: CommonFirewallModel,
        raw_model: CommonFirewallModel | None = None,
        device_scope: bool | None = None,
    ) -> list[Finding]:
        """Run every check this model is in scope for.

        ``device_scope`` says whether this context is the one that answers for
        the appliance -- its SNMP, its NTP, its login banner.  Deciding it here
        from ``is_virtual`` alone is only right where a non-virtual context
        exists: a FortiGate export carries the chassis alongside its VDOMs, but
        a PAN-OS export carries only ``vsys1``, which is virtual, so every
        device-wide control was skipped and the device was never checked at
        all.  The caller knows which contexts it holds; this does not.
        """
        findings: list[Finding] = []
        if device_scope is None:
            device_scope = not model.is_virtual
        for check in self.checks:
            if check.scope == "device" and not device_scope:
                continue
            target = raw_model if check.model_form == "raw" and raw_model is not None else model
            findings.extend(check.run(target))
        return self._remove_overlapping_policy_findings(findings)

    def _remove_overlapping_policy_findings(self, findings: list[Finding]) -> list[Finding]:
        """Keep the most specific result when policy checks describe the same condition.

        An any-source/any-destination/any-service allow rule is already represented by
        FRR-POLICY-001. Reporting FRR-POLICY-006, 007, and 008 for that same rule adds
        three lower-severity copies without giving the assessor any new remediation.
        The component checks remain applicable to rules that are broad in only one or
        two dimensions.

        FRR-POLICY-016 does the same for the rule that is unrestricted on both
        address dimensions but names a service: it states the condition once, in
        place of one broad-source and one broad-destination finding.
        """
        subsuming = {
            "FRR-POLICY-001:": ("FRR-POLICY-006:", "FRR-POLICY-007:", "FRR-POLICY-008:"),
            "FRR-POLICY-016:": ("FRR-POLICY-006:", "FRR-POLICY-007:"),
        }
        superseded: set[str] = set()
        for source, targets in subsuming.items():
            policy_ids = {
                finding.id.removeprefix(source)
                for finding in findings
                if finding.id.startswith(source)
            }
            superseded.update(f"{target}{policy_id}" for target in targets for policy_id in policy_ids)
        return [finding for finding in findings if finding.id not in superseded]
