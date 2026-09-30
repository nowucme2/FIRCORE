"""One meaning for "#N" on a rule: its place in the order the device checks rules.

The number an export writes on a rule is not always that place. A FortiGate
policy id (``edit 21``) is a handle given at creation, and rules are checked in
the order they are listed; after a ``move`` the rule with id 21 can sit above
id 19. Printing the id as "#21" next to "checked first" read as a
contradiction. Every place the tool names a rule therefore uses ``position``
for "#N", and shows the export's own number separately, labelled as what it
is, when the two differ.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime

from frr.domain.common_model import CommonFirewallModel, ScheduleObject, SecurityPolicy

#: What the vendor's own rule number is called, where it is not the position.
_NUMBER_WORD = {
    "fortinet_fortigate": "ID",
    "cisco_ios": "seq",
    "cisco_asa": "line",
    "pf": "ID",
}


def rulebase_key(policy: SecurityPolicy) -> str:
    """The list the device evaluates the rule in.

    A rulebase name the tool made up for grouping (a Sophos zone pair) is not
    a list the device checks separately: Sophos checks one list top to bottom,
    and numbering within the zone pair called rule 226 "#29".
    """
    return "" if getattr(policy, "rulebase_derived", False) else (policy.rulebase_name or "")


def assign_positions(model: CommonFirewallModel) -> CommonFirewallModel:
    """Set ``position`` on every rule: 1-based, per rulebase, in evaluation order."""
    by_rulebase: dict[str, list[SecurityPolicy]] = {}
    for policy in model.security_policies:
        by_rulebase.setdefault(rulebase_key(policy), []).append(policy)
    for rules in by_rulebase.values():
        for position, policy in enumerate(sorted(rules, key=lambda item: item.order_key()), start=1):
            policy.position = position
    return model


#: The vendor of the review being built or read, so texts deep in the engines
#: can name the export's rule number the way that vendor does.
current_vendor: ContextVar[str | None] = ContextVar("frr_rule_vendor", default=None)


@contextmanager
def vendor_scope(vendor):
    """Name rule numbers the way ``vendor`` does for the duration, then restore."""
    token = current_vendor.set(str(getattr(vendor, "value", vendor)) if vendor is not None else None)
    try:
        yield
    finally:
        current_vendor.reset(token)


def number_word(vendor=None) -> str | None:
    """What the vendor calls its own rule number; None where it has none.

    PAN-OS, Sophos, Check Point and others number rules only by place, and
    the parser's own counter is not something anyone can look up, so it is
    never shown as an id. With no vendor known, "ID" is the neutral word.
    """
    vendor = vendor if vendor is not None else current_vendor.get()
    if vendor is None:
        return "ID"
    return _NUMBER_WORD.get(str(getattr(vendor, "value", vendor)))


def rule_ref(position: int | None, sequence: int | None, vendor=None, inner: bool = False) -> str:
    """``#14 (ID 21)`` where the export's number differs from the place, else ``#14``.

    ``inner`` gives ``#14, ID 21`` for text already inside parentheses.
    """
    word = number_word(vendor)
    if position is None:
        if sequence is None:
            return ""
        return f"{word} {sequence}" if word else f"#{sequence}"
    if word and sequence is not None and sequence != position:
        return f"#{position}, {word} {sequence}" if inner else f"#{position} ({word} {sequence})"
    return f"#{position}"


def policy_ref(policy: SecurityPolicy, vendor=None) -> str:
    return rule_ref(policy.position, policy.sequence, vendor)


#: Names that mean "no time limit": FortiOS/PAN-OS "always", Sophos "All The Time".
_ALWAYS = {"", "always", "any", "all", "all the time"}


def is_always(schedule: str | None) -> bool:
    return (schedule or "").strip().lower() in _ALWAYS


def _parse(text: str | None) -> datetime | None:
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M", "%H:%M %Y/%m/%d", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(text.strip(), fmt)
        except ValueError:
            continue
    return None


def is_never(name: str | None, schedules: dict[str, ScheduleObject]) -> bool:
    """FortiOS ships a schedule named "none" with no days: a rule on it never matches."""
    item = schedules.get(name or "")
    return item is not None and item.kind == "recurring" and [day.lower() for day in item.days] == ["none"]


def schedule_end(schedule: ScheduleObject | None) -> datetime | None:
    """When a one-time schedule stops; None for recurring or unknown ones."""
    if schedule is None or schedule.kind != "onetime":
        return None
    return _parse(schedule.end)


def describe_schedule(name: str | None, schedules: dict[str, ScheduleObject], now: datetime | None = None) -> str:
    """``schedule "X" (ended 30 Nov 2025)`` / ``(until …)`` / ``(recurring)``."""
    if is_always(name):
        return "always"
    if is_never(name, schedules):
        return f"schedule “{name}” (never active)"
    item = schedules.get(name or "")
    end = schedule_end(item)
    if end is not None:
        now = now or datetime.now()
        return f"schedule “{name}” ({'ended' if end < now else 'until'} {end:%d %b %Y})"
    if item is not None and item.kind == "recurring":
        days = ", ".join(item.days) if item.days else ""
        return f"schedule “{name}” (recurring{': ' + days if days else ''})"
    return f"schedule “{name}”"


def apply_positions(result):
    """Make every rule number in a review mean the same thing.

    Runs on a new review and on one read from storage, so reviews saved before
    positions existed get them too: positions on rules, conflicts and findings;
    rule-pair titles and verdicts rebuilt from the rules (they printed the
    export's id as "#N"); plans for changed findings dropped so they are
    re-planned with the new verdict.
    """
    from frr.application.rule_relation import RuleIndex, build_relation, relation_title

    with vendor_scope(result.vendor):
        return _apply_positions(result, RuleIndex, build_relation, relation_title)


def _apply_positions(result, RuleIndex, build_relation, relation_title):
    contexts = result.inventory_contexts or [result.inventory]
    for context in {id(item): item for item in [*contexts, result.inventory] if item is not None}.values():
        if any(policy.position is None for policy in context.security_policies):
            assign_positions(context)

    by_id: dict[str, tuple] = {}
    by_number: dict[tuple, SecurityPolicy] = {}
    for context in contexts:
        schedules = {item.name: item for item in context.schedules}
        for policy in context.security_policies:
            by_id[policy.id] = (policy, schedules)
            by_number.setdefault((context.context_name or "", policy.rulebase_name or "", policy.sequence), policy)

    conflicts = result.policy_conflict_summary.conflicts if result.policy_conflict_summary else []
    for conflict in conflicts:
        for side in ("earlier", "later"):
            found = by_id.get(getattr(conflict, f"{side}_policy_id"))
            if found is None:
                continue
            policy, schedules = found
            setattr(conflict, f"{side}_position", policy.position)
            setattr(conflict, f"{side}_schedule", describe_schedule(policy.schedule, schedules))

    index = None
    findings = []
    for finding in result.findings:
        update = {}
        relation = finding.rule_relation
        if relation is not None:
            earlier = by_id.get(relation.earlier.policy_id)
            later = by_id.get(relation.later.policy_id)
            if earlier and later:
                index = index or RuleIndex(contexts)
                rebuilt = build_relation(index, earlier[0], later[0], relation.kind, also=relation.also_covered_by)
                # The config lines were found from the raw text; keep them.
                for side in ("earlier", "later"):
                    old, new = getattr(relation, side), getattr(rebuilt, side)
                    new.start_line, new.end_line = old.start_line, old.end_line
                if rebuilt.model_dump() != relation.model_dump():
                    update["rule_relation"] = rebuilt
                    update["recommendation_override"] = rebuilt.verdict
                    update["remediation"] = None
                    at = finding.title.find(":")
                    if at >= 0:
                        update["title"] = f"{finding.title[:at + 1]} {relation_title(rebuilt)}"
                relation = rebuilt
            if relation.later.position is not None:
                update["policy_position"] = relation.later.position
        elif finding.policy_sequence is not None and finding.policy_position is None:
            policy = by_number.get((finding.context_name or "", finding.rulebase_name or "", finding.policy_sequence))
            if policy is None:
                matches = [p for (ctx, _, seq), p in by_number.items() if seq == finding.policy_sequence and ctx == (finding.context_name or "")]
                policy = matches[0] if len(matches) == 1 else None
            if policy is not None:
                update["policy_position"] = policy.position
        findings.append(finding.model_copy(update=update) if update else finding)
    return result.model_copy(update={"findings": findings})


def inactive_policy_ids(model: CommonFirewallModel, now: datetime | None = None) -> dict[str, str]:
    """Rules that match no traffic because of their schedule, with the reason.

    A one-time schedule that has ended, or FortiOS's never-active "none".
    Such a rule is reported once, by FRR-POLICY-024; it is not live access,
    so exposure checks, the map and rule-order "earlier" rules leave it out.
    """
    now = now or datetime.now()
    schedules = {item.name: item for item in model.schedules}
    inactive: dict[str, str] = {}
    for policy in model.security_policies:
        if policy.disabled or is_always(policy.schedule):
            continue
        end = schedule_end(schedules.get(policy.schedule or ""))
        if is_never(policy.schedule, schedules) or (end is not None and end < now):
            inactive[policy.id] = describe_schedule(policy.schedule, schedules, now)
    return inactive
