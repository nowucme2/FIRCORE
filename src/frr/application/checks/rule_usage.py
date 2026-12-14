"""Controls that read how a rule is used, from a supplied hit-count export.

They run only when a rule-usage file was supplied with the configuration
(``model.rule_usage``). The static rule-order analysis can say a rule *cannot*
match (shadowing); these say a rule *has not* matched, which only the live
device knows -- and only for the period its counters cover, so every finding
states that period and where it came from.
"""

from frr.application.checks.base import DeterministicCheck, describe_policy
from frr.application.flow_semantics import is_negated
from frr.application.rule_usage import UNUSED_AFTER_DAYS, days_since_last_hit, describe_usage
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import Evidence, Finding


def _assessable(policy: SecurityPolicy) -> bool:
    return (
        policy.usage is not None
        and policy.action == "allow"
        and not policy.disabled
        and policy.enforced
    )


def _is_any(values: list[str]) -> bool:
    lowered = {value.lower() for value in values}
    return not lowered or bool({"any", "all", "0.0.0.0/0", "::/0"}.intersection(lowered)) or any(
        is_negated(value) for value in values
    )


def _usage_row(policy: SecurityPolicy) -> Evidence:
    line = (policy.usage.source_line or "").splitlines()[0][:400] if policy.usage else ""
    return Evidence(location=policy.id, detail=f"Usage export row: {line}", proof_status="usage_export")


class _UsageCheck(DeterministicCheck):
    def policies(self, model: CommonFirewallModel) -> list[SecurityPolicy]:
        if not self.enabled or model.rule_usage is None:
            return []
        return [policy for policy in model.security_policies if _assessable(policy)]


class UnusedAllowRuleCheck(_UsageCheck):
    """An allow rule the device has not matched once in the counter period."""

    id = "FRR-USAGE-001"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        findings: list[Finding] = []
        for policy in self.policies(model):
            usage = policy.usage
            if usage.hits != 0:
                continue
            known = usage.window_days is not None
            if known and usage.window_days < UNUSED_AFTER_DAYS:
                # Too short a period to call a rule unused: a quarterly job
                # would not have run yet.
                continue
            evidence = [Evidence(location=policy.id, detail=describe_policy(policy)), _usage_row(policy)]
            if known:
                evidence.append(Evidence(
                    location=policy.id,
                    proof_status="usage_export",
                    detail=f"0 hits over {usage.window_days} days (counter since {usage.counter_since[:10]}, "
                    f"from {usage.window_basis}), at or above the {UNUSED_AFTER_DAYS}-day threshold.",
                ))
                fields = {}
            else:
                evidence.append(Evidence(
                    location=policy.id,
                    proof_status="usage_export",
                    detail="0 hits since the counters were last reset. The export does not say when that was "
                    "(no uptime, reset or creation date), so how long the rule has gone unused is not shown. "
                    "Confirm the counter period before removing the rule.",
                ))
                fields = {"requires_manual_validation": True}
            findings.append(self.finding(
                finding_id=f"{self.id}:{policy.id}",
                evidence=evidence,
                title_values={"policy_name": policy.name},
                target_values={**self.policy_target(policy), **fields},
            ))
        return findings


class StaleAllowRuleCheck(_UsageCheck):
    """An allow rule that was used, but not for a long time."""

    id = "FRR-USAGE-002"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        findings: list[Finding] = []
        for policy in self.policies(model):
            if policy.usage.hits == 0:
                continue
            idle = days_since_last_hit(policy, model.rule_usage)
            if idle is None or idle < UNUSED_AFTER_DAYS:
                continue
            findings.append(self.finding(
                finding_id=f"{self.id}:{policy.id}",
                evidence=[
                    Evidence(location=policy.id, detail=describe_policy(policy)),
                    _usage_row(policy),
                    Evidence(
                        location=policy.id,
                        proof_status="usage_export",
                        detail=f"Last hit {policy.usage.last_hit[:10]}, {idle} days before the export was taken "
                        f"({model.rule_usage.captured_at[:10]}); {policy.usage.hits:,} hits in total before that.",
                    ),
                ],
                title_values={"policy_name": policy.name, "days": str(idle)},
                target_values=self.policy_target(policy),
            ))
        return findings


class BroadRuleLowUseCheck(_UsageCheck):
    """A broad allow rule that carries very little traffic.

    "Broad" is what FRR-POLICY-006/007/008 call unrestricted: any source and
    any destination, or any service with any source or destination. "Little"
    is at most one hit a day on average over a period of at least
    ``UNUSED_AFTER_DAYS`` -- few enough that the traffic log names every flow
    it carries, so replacing it with specific rules is a small, safe change.
    """

    id = "FRR-USAGE-003"

    def run(self, model: CommonFirewallModel) -> list[Finding]:
        findings: list[Finding] = []
        for policy in self.policies(model):
            usage = policy.usage
            if usage.hits == 0 or usage.window_days is None or usage.window_days < UNUSED_AFTER_DAYS:
                continue
            if usage.hits > usage.window_days:
                continue
            idle = days_since_last_hit(policy, model.rule_usage)
            if idle is not None and idle >= UNUSED_AFTER_DAYS:
                continue  # FRR-USAGE-002 reports it.
            any_source, any_destination, any_service = (
                _is_any(policy.sources), _is_any(policy.destinations), _is_any(policy.services)
            )
            broad = (any_source and any_destination) or (any_service and (any_source or any_destination))
            if not broad:
                continue
            open_fields = [label for label, flag in (("source", any_source), ("destination", any_destination), ("service", any_service)) if flag]
            findings.append(self.finding(
                finding_id=f"{self.id}:{policy.id}",
                evidence=[
                    Evidence(location=policy.id, detail=describe_policy(policy)),
                    _usage_row(policy),
                    Evidence(
                        location=policy.id,
                        proof_status="usage_export",
                        detail=f"Unrestricted {', '.join(open_fields)}, yet only {usage.hits:,} hits in "
                        f"{usage.window_days} days (at most one a day on average): the flows it really "
                        "carries are few enough to list from its log and allow specifically.",
                    ),
                ],
                title_values={"policy_name": policy.name},
                target_values=self.policy_target(policy),
            ))
        return findings


__all__ = ["BroadRuleLowUseCheck", "StaleAllowRuleCheck", "UnusedAllowRuleCheck", "describe_usage"]
