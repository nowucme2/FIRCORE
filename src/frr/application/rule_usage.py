"""Tie a rule-usage export to the rules of the reviewed configuration.

The export and the configuration name rules differently per vendor, so each
vendor is matched on what both files print for the same rule:

* ASA / FTD -- the access list and the entry text. ``show access-list`` numbers
  lines counting ``remark`` lines and the config parser does not, so the line
  number is not used.
* FortiGate -- the policy id (``idx=``), which the parser keeps as ``sequence``.
* PAN-OS, SRX, Check Point, CSV -- the rule name, narrowed by the zone pair,
  rulebase or virtual system where the row names one.

A row that names no rule here, or names one that is ambiguous, is reported, not
dropped: an export taken from a different device or a later rulebase must show
as a mismatch, not as rules with "no data".

Counter period, per rule, in order of reliability:

1. the rule's own counter start (PAN-OS last reset, else rule creation);
2. a period the consultant entered with the upload (they know about manual
   ``clear`` commands, which no export records);
3. the device's uptime or boot time stated in the export.

Otherwise the period stays unknown, and checks say so rather than guess.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from frr.domain.common_model import CommonFirewallModel, RuleUsage, RuleUsageSummary, SecurityPolicy
from frr.infrastructure.usage.parser import UsageExport, UsageRow, normalise_asa_entry

#: Days without a hit after which an allow rule is reported as unused or stale.
UNUSED_AFTER_DAYS = 90

_UNMATCHED_SAMPLE = 25

_VENDOR_LABEL = {
    "cisco_asa": "Cisco ASA/FTD",
    "cisco_firepower": "Cisco ASA/FTD",
    "fortinet_fortigate": "FortiGate",
    "palo_alto_networks": "Palo Alto PAN-OS",
    "juniper_srx": "Juniper SRX",
    "check_point": "Check Point",
}


@dataclass
class UsageApplication:
    applied: bool
    warning: str | None = None


def _date(value: datetime | None) -> str | None:
    return value.astimezone(UTC).strftime("%Y-%m-%d") if value else None


def _iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat(timespec="seconds") if value else None


def _context_key(context: CommonFirewallModel) -> set[str]:
    names = {context.context_name, context.device_name}
    return {name.lower() for name in names if name}


def _norm(value: str | None) -> str:
    return (value or "").strip().strip('"').lower()


def _rulebase_matches(policy: SecurityPolicy, rulebase: str | None) -> bool:
    if not rulebase:
        return True
    wanted = _norm(rulebase)
    have = _norm(policy.rulebase_name)
    # PAN-OS rulebases read `vsys1:security`; the export says `security`.
    return have == wanted or have.endswith(f":{wanted}")


class UsageMatcher:
    """Lookups built once: a 5,000-rule export against a 5,000-rule config
    must not compare every row with every rule."""

    def __init__(self, vendor: str, contexts: list[CommonFirewallModel]) -> None:
        self.vendor = vendor
        self.contexts = contexts
        Pair = tuple[CommonFirewallModel, SecurityPolicy]
        self._asa_text: dict[tuple[str, str], list[Pair]] = {}
        self._uid: dict[str, list[Pair]] = {}
        self._sequence: dict[int, list[Pair]] = {}
        self._exact: dict[str, list[Pair]] = {}
        self._folded: dict[str, list[Pair]] = {}
        asa = vendor in {"cisco_asa", "cisco_firepower"}
        for context in contexts:
            for policy in context.security_policies:
                pair = (context, policy)
                if asa and policy.raw:
                    key = (_norm(policy.rulebase_name), normalise_asa_entry(policy.raw))
                    self._asa_text.setdefault(key, []).append(pair)
                if policy.rule_uid:
                    self._uid.setdefault(policy.rule_uid, []).append(pair)
                if policy.sequence is not None:
                    self._sequence.setdefault(policy.sequence, []).append(pair)
                name = (policy.name or "").strip().strip('"')
                self._exact.setdefault(name, []).append(pair)
                self._folded.setdefault(name.lower(), []).append(pair)

    def _in_scope(self, row: UsageRow) -> list[CommonFirewallModel]:
        if not row.context or len(self.contexts) == 1:
            return self.contexts
        wanted = row.context.lower()
        scoped = [context for context in self.contexts if wanted in _context_key(context)]
        return scoped or self.contexts

    @staticmethod
    def _within(pairs, contexts):
        allowed = {id(context) for context in contexts}
        return [pair for pair in pairs if id(pair[0]) in allowed]

    def match(self, row: UsageRow) -> tuple[list[tuple[CommonFirewallModel, SecurityPolicy]], str | None]:
        """The rule(s) this row counts, and how they were found."""
        contexts = self._in_scope(row)
        if self.vendor in {"cisco_asa", "cisco_firepower"}:
            if row.text and row.rulebase:
                found = self._within(self._asa_text.get((_norm(row.rulebase), row.text), []), contexts)
                if found:
                    # Two identical entries in one list: the device counts the
                    # first, the second can never match.
                    return found[:1], "access list and entry text"
            if row.uid:
                found = self._within(self._uid.get(row.uid, []), contexts)
                if len(found) == 1:
                    return found, "FTD rule-id"
            return [], None
        if row.uid:
            found = self._within(self._uid.get(row.uid, []), contexts)
            if len(found) == 1:
                return found, "rule uid"
        if self.vendor == "fortinet_fortigate" and row.number is not None:
            found = self._within(self._sequence.get(row.number, []), contexts)
            if len(found) == 1:
                return found, "policy id"
            if found:
                return [], "ambiguous"
        if row.name:
            name = row.name.strip().strip('"')
            # Exact first: PAN-OS keeps `App_Block` and `APP_Block` as two rules.
            named = self._within(self._exact.get(name, []), contexts) or self._within(
                self._folded.get(name.lower(), []), contexts
            )
            # The rulebase narrows a name that repeats; where the export and
            # the parser call rulebases differently it would only lose the
            # match, so a unique name stands on its own.
            found = [(c, p) for c, p in named if _rulebase_matches(p, row.rulebase)] or named
            if len(found) == 1:
                return found, "rule name"
            if len(found) > 1 and row.number is not None:
                numbered = [(c, p) for c, p in found if p.sequence == row.number or p.position == row.number]
                if len(numbered) == 1:
                    return numbered, "rule name and number"
            if found:
                return [], "ambiguous"
        if self.vendor == "check_point" and row.number is not None:
            found = self._within(self._sequence.get(row.number, []), contexts)
            if len(found) == 1:
                return found, "rule number"
        return [], None


def apply_rule_usage(
    export: UsageExport,
    vendor: str,
    contexts: list[CommonFirewallModel],
    *,
    filename: str | None = None,
    window_days: int | None = None,
    now: datetime | None = None,
) -> UsageApplication:
    """Set ``policy.usage`` on every rule the export counts, and
    ``context.rule_usage`` on every context. Returns whether it applied."""
    if export.vendor_family is not None and vendor not in export.vendor_family:
        label = _VENDOR_LABEL.get(export.vendor_family[0], export.vendor_family[0])
        return UsageApplication(
            applied=False,
            warning=(
                f"Rule-usage file ignored: it is {label} output ({export.format_name}) but the configuration "
                f"is {_VENDOR_LABEL.get(vendor, vendor)}."
            ),
        )
    now = now or datetime.now(UTC)
    captured = export.captured_at or now
    # Without a stated capture time the parser measured uptime from "now" as
    # well, so the window stays right; only the absolute dates are approximate.
    captured_basis = export.captured_basis or "the review time (the export does not say when it was taken)"

    device_since: datetime | None = None
    device_basis: str | None = None
    if window_days is not None and window_days > 0:
        device_since = captured - timedelta(days=window_days)
        device_basis = f"the counter period entered with the upload ({window_days} days)"
    elif export.booted_at is not None:
        device_since = export.booted_at
        device_basis = export.boot_basis

    matcher = UsageMatcher(vendor, contexts)
    per_policy: dict[int, tuple[CommonFirewallModel, SecurityPolicy, list[UsageRow], str]] = {}
    unmatched: list[str] = []
    ambiguous = 0
    matched_rows: dict[int, int] = {}
    for row in export.rows:
        found, how = matcher.match(row)
        if not found:
            if how == "ambiguous":
                ambiguous += 1
            unmatched.append(row.raw)
            continue
        for context, policy in found:
            entry = per_policy.setdefault(id(policy), (context, policy, [], how or ""))
            entry[2].append(row)
            matched_rows[id(context)] = matched_rows.get(id(context), 0) + 1

    for _context, policy, rows, how in per_policy.values():
        hits = sum(row.hits for row in rows)
        lasts = [row.last_hit for row in rows if row.last_hit]
        firsts = [row.first_hit for row in rows if row.first_hit]
        own_since = max((row.counter_since for row in rows if row.counter_since), default=None)
        own_basis = next((row.counter_since_basis for row in rows if row.counter_since), None)
        if own_since is not None:
            since, basis = own_since, own_basis
        else:
            since, basis = device_since, device_basis
        days = max(0, (captured - since).days) if since else None
        policy.usage = RuleUsage(
            hits=hits,
            last_hit=_iso(max(lasts)) if lasts else None,
            first_hit=_iso(min(firsts)) if firsts else None,
            counter_since=_iso(since),
            window_days=days,
            window_basis=basis,
            source_line="\n".join(row.raw for row in rows)[:2000],
            matched_by=how,
        )

    notes = list(export.notes)
    if ambiguous:
        notes.append(
            f"{ambiguous} usage row(s) named a rule that exists more than once in this configuration "
            "(the same name or id in several rulebases or virtual systems) and were not attributed. "
            "Collect the output per virtual system / VDOM so each row says which one it belongs to."
        )
    if vendor in {"cisco_asa", "cisco_firepower", "fortinet_fortigate", "juniper_srx"} and device_since is not None and window_days is None:
        notes.append(
            "Counters also reset on a manual clear (ASA 'clear access-list counters', SRX 'clear "
            "security policies hit-count', FortiGate 'diagnose firewall iprope clear'), which no "
            "export records. Enter the counter period with the upload if one was run."
        )
    if device_since is None and not any(row.counter_since for row in export.rows):
        notes.append(
            "The export does not say how long the counters have been running, so zero-hit rules are "
            "reported for confirmation rather than as unused. Include the device uptime ('show version', "
            "'get system performance status', 'show system uptime') or enter the period with the upload."
        )
    for index, context in enumerate(contexts):
        policies = context.security_policies
        with_data = [policy for policy in policies if policy.usage is not None]
        context.rule_usage = RuleUsageSummary(
            source_format=export.format_name,
            source_filename=filename,
            captured_at=_iso(captured),
            captured_basis=captured_basis,
            window_days=max(0, (captured - device_since).days) if device_since else None,
            window_basis=device_basis,
            rows=len(export.rows),
            matched_rows=matched_rows.get(id(context), 0),
            matched_rules=len(with_data),
            rules_without_data=len(policies) - len(with_data),
            # The unmatched rows belong to the export, not to a context; they
            # are listed once.
            unmatched_rows=unmatched[:_UNMATCHED_SAMPLE] if index == 0 else [],
            unmatched_count=len(unmatched) if index == 0 else 0,
            zero_hit_rules=sum(1 for policy in with_data if policy.usage.hits == 0),
            notes=notes,
        )
    return UsageApplication(applied=True)


def days_since_last_hit(policy: SecurityPolicy, summary: RuleUsageSummary | None) -> int | None:
    if not policy.usage or not policy.usage.last_hit or not summary or not summary.captured_at:
        return None
    last = datetime.fromisoformat(policy.usage.last_hit)
    captured = datetime.fromisoformat(summary.captured_at)
    return max(0, (captured - last).days)


def describe_usage(policy: SecurityPolicy, named: bool = False) -> str:
    """One line for evidence: ``48,213 hits over 143 days (last hit 2026-12-08)``.

    ``named`` puts the rule's name in, for a finding that is about more than
    one rule (an overlap, the end of a rulebase).
    """
    usage = policy.usage
    if usage is None:
        return ""
    count = f"{usage.hits:,} hit" + ("" if usage.hits == 1 else "s")
    period = (
        f" over {usage.window_days} days (counter since {usage.counter_since[:10]}, from {usage.window_basis})"
        if usage.window_days is not None and usage.counter_since
        else " since the counters were last reset (period not stated in the export)"
    )
    last = f"; last hit {usage.last_hit[:10]}" if usage.last_hit else ""
    first = f"; first hit {usage.first_hit[:10]}" if usage.first_hit and usage.hits else ""
    label = f'Rule usage of "{policy.name}"' if named else "Rule usage"
    return f"{label}: {count}{period}{last}{first}."
