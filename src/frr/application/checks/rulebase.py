"""Rulebase structure: any-any, duplicates, shadowing, terminators, disabled and expired rules, NAT, spoofable and source-port rules."""

import ipaddress
from datetime import datetime

from frr.application.checks.base import DeterministicCheck, _join, describe_policy
from frr.application.flow_assessment import matched_test_cases
from frr.application.flow_semantics import flatten_address_values, service_shape
from frr.application.rule_positions import (
    describe_schedule,
    is_always,
    is_never,
    policy_ref,
    schedule_end,
)
from frr.application.rule_qualifiers import qualifier_relation, qualifier_signature
from frr.application.text import plural
from frr.domain.common_model import CommonFirewallModel
from frr.domain.findings import Evidence, Finding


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
        # Only an earlier rule in the same evaluation domain with the same action
        # can shadow, and only one holding every value of the later rule (or
        # `any`) in each dimension. Indexing earlier rules by value finds those
        # few candidates instead of comparing every pair -- on a 38,771-rule
        # export the pairwise loop ran for hours. Candidates are still tried in
        # rule order, so the shadowing rule named is the same one as before.
        groups: dict[tuple, _ShadowIndex] = {}
        for policy in enabled:
            index = groups.setdefault(
                (policy.rulebase_name, policy.attached_interface, policy.direction, policy.vrf, policy.action),
                _ShadowIndex(),
            )
            dimensions = [self._lowered(values) for values in (policy.sources, policy.destinations, policy.services)]
            for previous in index.candidates(dimensions):
                if not qualifier_relation(previous, policy)[1]:
                    continue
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
            index.add(policy, dimensions)
        return findings

    @staticmethod
    def _lowered(values: list[str]) -> frozenset[str]:
        return frozenset(value.lower() for value in values)


class _ShadowIndex:
    """Earlier rules of one evaluation domain, indexed by the values they hold.

    An earlier rule covers a later one in a dimension when it is empty or
    `any` there, or holds every value the later rule holds (an empty later
    dimension -- any -- is covered only by an empty or `any` earlier one).
    """

    def __init__(self) -> None:
        self.policies: list = []
        self.wild: list[set[int]] = [set(), set(), set()]
        self.by_value: list[dict[str, set[int]]] = [{}, {}, {}]

    def add(self, policy, dimensions: list[frozenset[str]]) -> None:
        position = len(self.policies)
        self.policies.append(policy)
        for dimension, values in enumerate(dimensions):
            if not values or "any" in values:
                self.wild[dimension].add(position)
            else:
                for value in values:
                    self.by_value[dimension].setdefault(value, set()).add(position)

    def _covering(self, dimension: int, values: frozenset[str]) -> set[int]:
        if not values:
            return set(self.wild[dimension])
        postings = [self.by_value[dimension].get(value, set()) for value in values]
        holding = set.intersection(*sorted(postings, key=len)) if postings else set()
        return holding | self.wild[dimension]

    def candidates(self, dimensions: list[frozenset[str]]):
        if not self.policies:
            return []
        found = None
        for dimension in sorted(range(3), key=lambda d: len(dimensions[d])):
            covering = self._covering(dimension, dimensions[dimension])
            found = covering if found is None else found & covering
            if not found:
                return []
        return [self.policies[position] for position in sorted(found)]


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
                # The catalog title belongs to the reachability engine's
                # uncorrelated-translation finding, which shares this id. This
                # listing reviews every translation, matched or not, so under
                # that title a VIP the rule names read as "not matched".
                target_values={
                    "attribution_confidence": "confirmed",
                    "title": "NAT translations need an exposure review",
                },
            )
        ]

    def _describe(self, policy) -> str:
        parts = [policy.name]
        if policy.translated_source:
            parts.append(f"source -> {policy.translated_source}")
        if policy.translated_destination:
            parts.append(f"destination -> {policy.translated_destination}")
        return " (" .join([parts[0], ", ".join(parts[1:]) + ")"]) if len(parts) > 1 else parts[0]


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
