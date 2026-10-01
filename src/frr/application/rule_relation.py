"""State a shadow or conflict as "rule A shadows rule B", with a verdict.

The finding used to name only the rule that never matches.  The rule taking
its traffic was a sentence in the evidence with no line to open, the order was
shown as policy ids (which are handles, not positions), and the advice --
"remove it, or reorder the pair" -- left the reader to work out which rule was
wrong.  This builds the pair side by side from the rules as written, says per
field why A covers B, and picks the action from a fixed set of cases so the
same pair always gets the same verdict.
"""

import re

from frr.application.flow_semantics import display_value, is_negated
from frr.application.rule_positions import (
    describe_schedule,
    is_always,
    rule_ref,
    rulebase_key,
    schedule_end,
)
from frr.domain.common_model import CommonFirewallModel, SecurityPolicy
from frr.domain.findings import RuleFieldComparison, RuleRelation, RuleSide

_ANY = {"", "any", "all", "0.0.0.0/0", "0.0.0.0 0.0.0.0", "::/0"}
#: A rule its author marked as not meant to last.
_TEMPORARY = re.compile(r"(?:^|[^a-z])(tmp|temp|temporary|test)(?:[^a-z]|$)", re.IGNORECASE)


class RuleIndex:
    """The rules as written, by id, with their position in their rulebase."""

    def __init__(self, contexts: list[CommonFirewallModel]) -> None:
        self.policies: dict[str, SecurityPolicy] = {}
        self.groups: dict[str, dict[str, int]] = {}
        self.totals: dict[str, int] = {}
        self.positions: dict[str, int] = {}
        self.schedules: dict[str, dict] = {}
        for context in contexts:
            members = {group.name: len(group.members) for group in context.object_groups}
            schedules = {item.name: item for item in getattr(context, "schedules", None) or []}
            by_rulebase: dict[str, list[SecurityPolicy]] = {}
            for policy in context.security_policies:
                self.policies[policy.id] = policy
                self.groups[policy.id] = members
                self.schedules[policy.id] = schedules
                by_rulebase.setdefault(rulebase_key(policy), []).append(policy)
            for rules in by_rulebase.values():
                ordered = sorted(rules, key=lambda item: item.order_key())
                for position, policy in enumerate(ordered, start=1):
                    self.positions[policy.id] = position
                    self.totals[policy.id] = len(ordered)

    def schedule_text(self, policy: SecurityPolicy) -> str:
        return describe_schedule(policy.schedule, self.schedules.get(policy.id, {}))

    def schedule_ended(self, policy: SecurityPolicy) -> bool:
        from datetime import datetime

        end = schedule_end(self.schedules.get(policy.id, {}).get(policy.schedule or ""))
        return end is not None and end < datetime.now()

    def side(self, policy: SecurityPolicy) -> RuleSide:
        return RuleSide(
            policy_id=policy.id,
            name=policy.name,
            sequence=policy.sequence,
            position=self.positions.get(policy.id),
            total=self.totals.get(policy.id),
            action=policy.action,
        )

    def describe(self, policy: SecurityPolicy, values: list[str]) -> str:
        if any(is_negated(value) for value in values):
            names = [display_value(value)[len("any except "):] if is_negated(value) else value for value in values]
            return "any except " + ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
        if not values or any(value.strip().lower() in _ANY for value in values):
            return "any"
        groups = self.groups.get(policy.id, {})
        shown = [
            f"{value} (group, {groups[value]} members)" if value in groups else value
            for value in values[:6]
        ]
        return ", ".join(shown) + (f" and {len(values) - 6} more" if len(values) > 6 else "")


def _is_any(values: list[str]) -> bool:
    return not values or any(value.strip().lower() in _ANY for value in values)


def _same(first: list[str], second: list[str]) -> bool:
    if _is_any(first) and _is_any(second):
        return True
    return {value.lower() for value in first} == {value.lower() for value in second}


def _qualifiers(policy: SecurityPolicy, index: "RuleIndex | None" = None) -> str:
    applications = ", ".join(policy.applications) or "all"
    users = ", ".join(policy.matched_identities) or "all"
    schedule = index.schedule_text(policy) if index is not None else (policy.schedule or "always")
    return f"{applications} / {users} / {schedule}"


def build_relation(
    index: RuleIndex,
    earlier: SecurityPolicy,
    later: SecurityPolicy,
    kind: str,
    also: list[str] | None = None,
) -> RuleRelation:
    rows: list[RuleFieldComparison] = []

    def row(field, first_values, second_values, first_text=None, second_text=None):
        rows.append(
            RuleFieldComparison(
                field=field,
                earlier=first_text if first_text is not None else index.describe(earlier, first_values),
                later=second_text if second_text is not None else index.describe(later, second_values),
                # Both are reached only for a pair the engine found fully
                # covered, so a value that is not the same is inside A's.
                relation="same" if _same(first_values, second_values) else "inside",
            )
        )

    same_action = earlier.action.lower() == later.action.lower()
    rows.append(
        RuleFieldComparison(
            field="Action",
            earlier=earlier.action,
            later=later.action,
            relation="same" if same_action else "opposite",
        )
    )
    row(
        "Interfaces",
        [*earlier.source_zones, "→", *earlier.destination_zones],
        [*later.source_zones, "→", *later.destination_zones],
        f"{index.describe(earlier, earlier.source_zones)} → {index.describe(earlier, earlier.destination_zones)}",
        f"{index.describe(later, later.source_zones)} → {index.describe(later, later.destination_zones)}",
    )
    row("Source", earlier.sources, later.sources)
    row("Destination", earlier.destinations, later.destinations)
    row("Service", earlier.services, later.services)
    first_q, second_q = _qualifiers(earlier, index), _qualifiers(later, index)
    rows.append(
        RuleFieldComparison(
            field="App / user / schedule",
            earlier=first_q,
            later=second_q,
            relation="same" if first_q.lower() == second_q.lower() else "inside",
        )
    )

    first, second = index.side(earlier), index.side(later)
    verdict_kind, verdict, summary = _verdict(earlier, later, same_action, rows, index, first, second)
    return RuleRelation(
        kind=kind,
        earlier=first,
        later=second,
        fields=rows,
        verdict_kind=verdict_kind,
        verdict=verdict,
        also_covered_by=list(also or []),
        summary=summary,
    )


def _verdict(earlier, later, same_action, rows, index, first, second) -> tuple[str, str, str]:
    a, b = f"“{earlier.name}”", f"“{later.name}”"
    ref_a = rule_ref(first.position, first.sequence, inner=True)
    ref_b = rule_ref(second.position, second.sequence, inner=True)
    if not same_action:
        if earlier.action.lower() == "allow":
            return (
                "conflict_permits",
                f"{a} ({ref_a}) allows traffic that {b} ({ref_b}) was written to block, so that block does not work: "
                f"this is a security control that silently does nothing. Review now. If the block "
                f"is intended, move {b} above {a}; if not, delete {b}.",
                f"Its block never applies: {a} ({ref_a}) is checked first and allows the same traffic.",
            )
        return (
            "conflict_blocks",
            f"{a} ({ref_a}) blocks traffic that {b} ({ref_b}) was written to allow, so that access does not work. "
            f"If the access is intended, move {b} above {a}; if not, delete {b}.",
            f"Its access never works: {a} ({ref_a}) is checked first and blocks the same traffic.",
        )
    verb = "allows" if earlier.action.lower() == "allow" else "blocks"
    # Time-limited access that an always-on rule above already gives: the
    # limit does nothing. Deleting the later rule -- the generic advice for a
    # shadow -- would leave the access permanent, which is the actual problem.
    if is_always(earlier.schedule) and not is_always(later.schedule):
        window = index.schedule_text(later)
        ended = index.schedule_ended(later)
        return (
            "temporary_made_permanent",
            f"{b} ({ref_b}) limits this access to {window}, but {a} ({ref_a}) is checked first and "
            f"{verb} the same traffic at all times, so the time limit has no effect"
            + (" and the access did not end when the schedule did" if ended else "")
            + f". If the access was meant to be temporary, remove these sources or destinations from {a}; "
            + (f"{b} can then be deleted, since its window has passed." if ended else f"{b} then applies only in its window."),
            f"Its time limit, {window}, has no effect: {a} ({ref_a}) gives the same access at all times.",
        )
    wider = [item.field.lower() for item in rows if item.relation == "inside"]
    unrestricted = [
        label
        for label, values in (
            ("source", earlier.sources),
            ("destination", earlier.destinations),
            ("service", earlier.services),
        )
        if _is_any(values) and not _is_any(
            {"source": later.sources, "destination": later.destinations, "service": later.services}[label]
        )
    ]
    temporary = bool(_TEMPORARY.search(earlier.name))
    if temporary or unrestricted:
        reason = (
            "is marked temporary"
            if temporary and not unrestricted
            else f"allows any {' and any '.join(unrestricted)}"
            if not temporary
            else f"is marked temporary and allows any {' and any '.join(unrestricted)}"
        )
        return (
            "narrow_earlier",
            f"{a} ({ref_a}) {reason}, and hides the more precise rule {b} ({ref_b}). Narrow {a} to what it is for, "
            f"or remove it if it is no longer needed; {b} then takes effect. Delete {b} only if "
            f"{a} is the intended rule.",
            f"Hidden by {a} ({ref_a}), which {reason}.",
        )
    if not wider:
        return (
            "delete_later",
            f"{b} ({ref_b}) repeats {a} ({ref_a}), which is evaluated first and already does the same. Delete {b}.",
            f"Exact repeat of {a} ({ref_a}), which is checked first.",
        )
    return (
        "delete_later",
        f"{a} ({ref_a}) already {verb} everything "
        f"{b} ({ref_b}) matches (wider in: {', '.join(wider)}), so {b} changes nothing. Delete {b}, or "
        f"narrow {a} if {b}'s tighter scope is what was intended.",
        f"Everything it matches is already {'allowed' if verb == 'allows' else 'blocked'} by {a} ({ref_a}), checked first (wider in: {', '.join(wider)}).",
    )


def relation_title(relation: RuleRelation) -> str:
    """The instance part of the title: which rule shadows which."""

    def label(side: RuleSide) -> str:
        ref = rule_ref(side.position, side.sequence, inner=True)
        return f"{side.name} ({ref})" if ref else side.name

    verb = "shadows" if relation.kind == "full-shadow" else "overrides"
    extra = f" and {len(relation.also_covered_by)} more" if relation.also_covered_by else ""
    return f"{label(relation.earlier)}{extra} {verb} {label(relation.later)}"
