"""The action tracker a client actually works from.

The HTML, PDF and Word reports state what was found. None of them is the file
the engagement runs on: that is a workbook with one row per observation, the
affected rule IDs in a single cell, an action point, and a status the client
moves from Pending to WIP to Closed while the reviewer answers in a comment
column.

This writes that workbook, in the shape of the one handed to clients today --
the counter block above the table, the same nine columns, the same filter --
from the review the tool already produced.

Two rules govern what goes in it, and both come from the reports:

* a row is a **control**, not an instance.  "931 findings" describes the size
  of the remediation, not how much is wrong, and a tracker with a row per
  affected rule cannot be worked through.
* the Rule ID cell names the rules **the device's own operator can search
  for** -- a FortiGate policy id, a Firepower ``rule-id``, a SonicWall rule
  number -- not this tool's internal identifiers.
"""

from __future__ import annotations

import io
import re
from dataclasses import dataclass, field

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from frr.application.review_engine import device_scope_control_ids
from frr.domain.findings import ReviewResult

#: Excel refuses a cell over 32,767 characters, and a control that fires on a
#: few thousand rules will reach it.  The cell states what it leaves out for
#: the same reason the report does: a silently shortened list reads as a
#: complete one.
MAX_RULE_IDS = 400

# Must match ReportGenerator.RULE_ID and app.js RULE_ID_PATTERN. Requiring
# trailing digits made `FRR-VULN-NO-ADVISORY-DATA` fall back to its per-instance
# title, which splits one condition across rows on a multi-context device.
_CONTROL = re.compile(r"FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*")

_HEADERS = (
    "Sl.No",
    "Firewall",
    "Observation",
    "Rule ID",
    "Action Point",
    "Compliance",
    "Status",
    "Client comments",
    "Reviewer comments",
    "Explanation",
)

_WIDTHS = (8.3, 17.4, 50.7, 50.7, 50.7, 15.7, 11.7, 56.0, 30.1, 80.0)

_HEADER_FILL = PatternFill("solid", fgColor="B9CDE5")
_STATUS_FILLS = {
    "WIP": PatternFill("solid", fgColor="E69D17"),
    "Pending": PatternFill("solid", fgColor="0096FE"),
    "Closed": PatternFill("solid", fgColor="26C16E"),
    "Total": PatternFill("solid", fgColor="000000"),
}

#: What the client reads in the Compliance column.  It is derived from what the
#: review could show, never from severity: a control the export cannot settle
#: is not a failure, and publishing it as one is the defect this tool has
#: already been bitten by twice.
_COMPLIANCE = {
    "confirmed": "Fail",
    "manual_validation": "Manual validation",
    "informational": "Informational",
}


#: The flow test cases and the deterministic controls overlap by design: both
#: answer "which rules permit any service".  These are the controls that can
#: cover each test case -- can, not do: the row is dropped only where the
#: covering control actually named every rule the test case did, so a test
#: that found rules the control missed is still published.  An unrestricted
#: rule satisfies every narrower condition, which is why ``FRR-POLICY-001``
#: appears against so many of them.
#: Breadth variants the tool collapses on purpose.  A comparable assessor tool
#: reports "allow from a subnet" and "allow from a network address range" as
#: two findings about the same rules being wider than a host; the client gets
#: one row, which is the decision already recorded for the same pair in the
#: control crosswalk.
_FLOW_COLLAPSED_INTO = {
    "FRR-FLOW-007": "FRR-POLICY-017",
    "FRR-FLOW-008": "FRR-POLICY-018",
}

_FLOW_COVERED_BY = {
    "FRR-FLOW-001": ("FRR-POLICY-006", "FRR-POLICY-016", "FRR-POLICY-001"),
    "FRR-FLOW-002": ("FRR-POLICY-007", "FRR-POLICY-016", "FRR-POLICY-001"),
    "FRR-FLOW-003": ("FRR-POLICY-016", "FRR-POLICY-001"),
    "FRR-FLOW-004": ("FRR-POLICY-016", "FRR-POLICY-001"),
    "FRR-FLOW-005": ("FRR-POLICY-017",),
    "FRR-FLOW-006": ("FRR-POLICY-018",),
    "FRR-FLOW-007": ("FRR-POLICY-017",),
    "FRR-FLOW-008": ("FRR-POLICY-018",),
    "FRR-FLOW-009": ("FRR-POLICY-008", "FRR-POLICY-001"),
    "FRR-FLOW-010": ("FRR-POLICY-015", "FRR-POLICY-001"),
    "FRR-FLOW-013": ("FRR-POLICY-022", "FRR-MGMT-006", "FRR-MGMT-007"),
    "FRR-FLOW-014": ("FRR-POLICY-009",),
    "FRR-FLOW-015": ("FRR-POLICY-010", "FRR-POLICY-011"),
    "FRR-FLOW-017": ("FRR-POLICY-014",),
}

#: What the remediation plan is made of.  Low and informational rows stay in
#: the sheet -- the client asks about them and they are part of the record --
#: but they never sit between two pieces of real work.
_ACTIONABLE = frozenset({"critical", "high", "medium"})
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

#: A flow test case states a severity but no exposure, so it is ordered on the
#: impact scale the risk engine starts from -- never on a weighting it cannot
#: justify from the export.
_FLOW_SCORE = {"critical": 120, "high": 75, "medium": 45, "low": 20, "info": 8}


@dataclass
class _Row:
    control: str
    observation: str
    firewalls: set[str] = field(default_factory=set)
    rule_ids: list[str] = field(default_factory=list)
    action_point: str = ""
    statuses: set[str] = field(default_factory=set)
    score: int = 0
    severity: str = ""
    #: Matches the test case itself did not keep, so the cell can say so.
    truncated: int = 0
    #: The findings that produced this row. A rescan scores the row by how many
    #: of them the client actually closed, which needs their ids.
    finding_ids: set[str] = field(default_factory=set)
    #: One line per shadowed or overridden rule: which rule to change.
    pair_actions: list[str] = field(default_factory=list)
    #: The plain-language explanation of the row's highest-priority instance.
    explanation: object | None = None
    #: Risk scores can be negative (an informational item), so the first
    #: explanation seen must always qualify.
    explanation_score: float = float("-inf")

    @property
    def compliance(self) -> str:
        for status in ("confirmed", "manual_validation", "informational"):
            if status in self.statuses:
                return _COMPLIANCE[status]
        return "Informational"


#: What to do with a shadowed or overridden pair, from the finding's verdict.
_PAIR_ACTION = {
    "narrow_earlier": lambda later, earlier: f"narrow or remove {earlier}; {later} then applies",
    "delete_later": lambda later, earlier: f"delete {later}",
    "temporary_made_permanent": lambda later, earlier: f"time limit on {later} has no effect: remove that access from {earlier}",
    "conflict_blocks": lambda later, earlier: f"access intended by {later} is blocked; move {later} above {earlier}, or delete it",
    "conflict_permits": lambda later, earlier: f"SECURITY: block intended by {later} does not work; move {later} above {earlier}, or delete it",
}
#: Pair lines kept in one cell; the report carries the rest.
_MAX_PAIR_ACTIONS = 60


def _rule_reference(policy) -> str:
    """The identifier the device's operator searches by.

    A manager-generated rule is identified by the manager's own id -- an ASA
    entry carries ``rule-id 268446819`` and the console knows that number,
    while ``CSM_FW_ACL_:1412`` is an artefact of reading the file.
    """
    if policy.rule_uid:
        tail = policy.rule_uid.split("rule-id", 1)
        if len(tail) == 2:
            return tail[1].strip()
        return policy.rule_uid
    if policy.sequence is not None:
        return str(policy.sequence)
    return policy.id


class ActionTrackerWorkbook:
    """Builds the client-facing tracker from a completed review."""

    def build(
        self,
        result: ReviewResult,
        device_name: str | None = None,
        baseline: ReviewResult | None = None,
    ) -> bytes:
        workbook = Workbook()
        self._action_points(workbook.active, result, device_name, baseline)
        self._rule_reference(workbook.create_sheet("Rule ID Reference"), result)
        self._summary(workbook.create_sheet("Summary"), result)
        self._not_read(workbook.create_sheet("Not read by the tool"), result)
        buffer = io.BytesIO()
        workbook.save(buffer)
        return buffer.getvalue()

    # -- the tracker itself ---------------------------------------------------

    def rows(
        self,
        result: ReviewResult,
        device_name: str | None = None,
        baseline: ReviewResult | None = None,
    ) -> list[_Row]:
        """The tracker's rows.

        A rescan is scored against the scan it verifies, so its rows come from
        the **baseline**: an observation the client closed completely leaves the
        current findings altogether, and building from those alone dropped it
        from the sheet -- the one thing the client most wants to see.
        """
        source = baseline if self._is_rescan(result, baseline) else result
        references = {
            policy.id: _rule_reference(policy)
            for context in source.inventory_contexts
            for policy in context.security_policies
        }
        rows: dict[str, _Row] = {}
        for finding in source.findings:
            match = _CONTROL.search(finding.id)
            # `FRR-VULN-VERSION-MISSING` has no trailing digits, so the control
            # pattern the report and the UI share does not match it; both fall
            # back to the title, and a third rule here would split one
            # condition across rows on a multi-context device.
            control = match.group(0) if match else finding.title.split(":")[0].strip()
            row = rows.get(control)
            if row is None:
                row = rows[control] = _Row(
                    control=control,
                    # The per-instance title names the offending rule; the part
                    # every instance shares is the observation.
                    observation=finding.title.split(":")[0].strip(),
                    action_point=finding.recommendation,
                    severity=finding.severity.value,
                )
            row.statuses.add(finding.assessment_status)
            row.finding_ids.add(finding.id)
            row.firewalls.add(
                finding.context_name or finding.device_name or device_name or ""
            )
            if finding.risk and finding.risk.score > row.score:
                row.score = finding.risk.score
                row.severity = finding.severity.value
            explanation = getattr(finding, "explanation", None)
            score = finding.risk.score if finding.risk else 0
            if explanation is not None and score > row.explanation_score:
                row.explanation = explanation
                row.explanation_score = score
            relation = getattr(finding, "rule_relation", None)
            if relation is not None:
                # Both rules are in the evidence; listed plainly they read as
                # two affected rules. The pair is one observation about B.
                later = references.get(relation.later.policy_id) or relation.later.name
                earlier = references.get(relation.earlier.policy_id) or relation.earlier.name
                verb = "shadowed by" if relation.kind == "full-shadow" else "overridden by"
                reference = f"{later} ({verb} {earlier})"
                if reference not in row.rule_ids:
                    row.rule_ids.append(reference)
                row.pair_actions.append(f"{reference}: {_PAIR_ACTION[relation.verdict_kind](later, earlier)}")
                continue
            for evidence in finding.evidence:
                reference = self._reference_for(evidence.location or "", references)
                if reference and reference not in row.rule_ids:
                    row.rule_ids.append(reference)
        for row in rows.values():
            if row.pair_actions:
                # The verdict differs per pair, so the row cannot carry one
                # instance's recommendation as if it applied to all of them.
                row.action_point = "For each rule pair, change the rule named:\n" + "\n".join(
                    row.pair_actions[:_MAX_PAIR_ACTIONS]
                ) + (
                    f"\n... and {len(row.pair_actions) - _MAX_PAIR_ACTIONS} more; see the report."
                    if len(row.pair_actions) > _MAX_PAIR_ACTIONS
                    else ""
                )
        rows.update(self._flow_rows(source, references, taken=rows))
        self._fold_unreachable_device_controls(rows)
        # Worst first, so the first page of the tracker is the work that
        # matters; the client works down it.
        merged = self._merge_by_observation(rows.values())
        # Severity block first -- critical, high and medium are the plan, low
        # and informational are kept below it -- then risk inside the block, so
        # the client works straight down the sheet.
        return sorted(
            merged,
            key=lambda row: (
                0 if row.severity in _ACTIONABLE else 1,
                _SEVERITY_ORDER.get(row.severity, 9),
                -row.score,
                row.observation,
            ),
        )

    def _merge_by_observation(self, rows) -> list[_Row]:
        """Two rows with the same name are one observation.

        The controls and the flow test cases are named for the condition, so
        where both report it they arrive with the same name -- and two
        identically named rows is precisely the confusion a tracker must not
        hand a client.  They become one row naming every rule either of them
        found.
        """
        merged: dict[str, _Row] = {}
        for row in rows:
            existing = merged.get(row.observation)
            if existing is None:
                merged[row.observation] = row
                continue
            for reference in row.rule_ids:
                if reference not in existing.rule_ids:
                    existing.rule_ids.append(reference)
            existing.firewalls |= row.firewalls
            existing.statuses |= row.statuses
            if row.explanation is not None and (
                existing.explanation is None or row.explanation_score > existing.explanation_score
            ):
                existing.explanation = row.explanation
                existing.explanation_score = row.explanation_score
            existing.truncated += row.truncated
            if row.score > existing.score:
                existing.score = row.score
                existing.severity = row.severity
                # Per-pair actions name the rule to change; a generic action
                # from the merged row must not replace them.
                if not existing.pair_actions:
                    existing.action_point = row.action_point
            if row.pair_actions and not existing.pair_actions:
                existing.pair_actions = row.pair_actions
                existing.action_point = row.action_point
        return list(merged.values())

    #: The control that says the supplied file is one virtual context and
    #: carries no device-wide block.
    SCOPE_CONTROL = "FRR-SCOPE-001"

    def _fold_unreachable_device_controls(self, rows: dict) -> None:
        """One row for "the device-global section was not supplied".

        A VDOM or context export carries no administration, password policy,
        banner, logging, time or high-availability block, so every control that
        reads one comes back as manual validation.  On one real FortiGate that
        is 16 separate rows telling the client the same thing once each, and
        the reviewer then deletes fifteen of them by hand.  They are listed
        inside the one row that explains why, and the report and the web UI
        still carry them individually.
        """
        scope = rows.get(self.SCOPE_CONTROL)
        if scope is None:
            return
        device_controls = device_scope_control_ids()
        unreachable = sorted(
            (control, row)
            for control, row in rows.items()
            if control in device_controls
            and control != self.SCOPE_CONTROL
            and row.compliance == "Manual validation"
        )
        if not unreachable:
            return
        for control, _ in unreachable:
            rows.pop(control)
        names = ", ".join(row.observation for _, row in unreachable)
        scope.action_point = (
            f"{scope.action_point} Until it is supplied, {len(unreachable)} checks cannot be "
            f"assessed at all: {names}."
        )

    def _flow_rows(
        self, result: ReviewResult, references: dict[str, str], taken: dict
    ) -> dict[str, _Row]:
        """The rule-level tests, which are findings in everything but name.

        A comparable assessor tool reports "rules allow access to potentially
        unnecessary services" and "filter rules allow ICMP" as findings, and so
        does this tool -- as network-flow test cases, in their own section of
        the report.  A tracker built only from ``result.findings`` leaves them
        out, which is most of what the client is given rows for.
        """
        flow = getattr(result, "flow_assessment", None)
        rows: dict[str, _Row] = {}
        for item in getattr(flow, "results", []) or []:
            if item.status != "fail" or item.id in taken:
                continue
            row = rows.get(item.id)
            if row is None:
                row = rows[item.id] = _Row(
                    control=item.id,
                    observation=item.title.split(":")[0].strip(),
                    action_point=item.remediation,
                    severity=item.severity.value,
                    # A flow result carries no exposure, so it is ordered on the
                    # same impact scale the risk engine starts from rather than
                    # on a weighting the test cannot justify.
                    score=_FLOW_SCORE.get(item.severity.value, 20),
                )
            row.statuses.add("confirmed")
            row.firewalls.add(item.context_name or item.device_name or "")
            if getattr(item, "explanation", None) is not None and row.explanation is None:
                row.explanation = item.explanation
                row.explanation_score = row.score
            for match in item.matches:
                reference = (
                    references.get(match.policy_id)
                    or (str(match.sequence) if match.sequence is not None else match.policy_id)
                )
                if reference not in row.rule_ids:
                    row.rule_ids.append(reference)
            row.truncated += item.truncated_matches
        return {
            control: row
            for control, row in rows.items()
            if not self._already_reported(control, row, taken)
        }

    def _already_reported(self, control: str, row: _Row, taken: dict) -> bool:
        """True when a control has already named every rule this test found.

        A rule that permits any source to any destination on any service
        satisfies four narrower tests as well, and publishing all five tells
        the client about ten rules five times.  The comparison is on the rules
        themselves rather than on a table of which control supersedes which,
        so a test case that found rules the control missed still gets its row.
        """
        collapsed = _FLOW_COLLAPSED_INTO.get(control)
        if collapsed and collapsed in taken:
            return True
        if not row.rule_ids:
            # Nothing of its own to name: whatever it matched, it matched
            # through rules a broader row already lists.
            return True
        found = set(row.rule_ids)
        for candidate in _FLOW_COVERED_BY.get(control, ()):
            covering = taken.get(candidate)
            if covering is not None and found <= set(covering.rule_ids):
                return True
        return False

    def _reference_for(self, location: str, references: dict[str, str]) -> str | None:
        """The rule an evidence row is about.

        Most evidence names the policy outright.  Reachability and NAT evidence
        prefixes it (``reachability.sonicwall-rule-4``), and a tracker row that
        names no rule sends the client looking for one.
        """
        if not location:
            return None
        direct = references.get(location)
        if direct:
            return direct
        for policy_id, reference in references.items():
            if location.endswith(f".{policy_id}") or location.startswith(f"{policy_id}."):
                return reference
        return None

    @staticmethod
    def _is_rescan(result: ReviewResult, baseline: ReviewResult | None) -> bool:
        return bool(baseline) and result.review_type == "rescan"

    def _verification_status(self, result: ReviewResult, row: _Row) -> tuple[str, int, int]:
        """How much of this observation the client actually closed.

        `Closed` only where every finding behind the row is resolved: an
        observation covering six rules of which four were fixed is progress, not
        completion, and reporting it closed would retire two live findings.
        """
        by_id = {v.finding_id: v.status for v in result.rescan_verifications}
        seen = [by_id[fid] for fid in row.finding_ids if fid in by_id]
        if not seen:
            # A flow test case produces a row without findings behind it, so a
            # rescan has nothing to verify it against. Saying "Pending" alone
            # would read as "checked, still open".
            return "Pending", -1, 0
        closed = sum(1 for status in seen if status == "resolved")
        if closed == len(seen):
            return "Closed", closed, len(seen)
        if closed:
            return "WIP", closed, len(seen)
        return "Pending", closed, len(seen)

    def _action_points(
        self,
        sheet,
        result: ReviewResult,
        device_name: str | None,
        baseline: ReviewResult | None = None,
    ) -> None:
        sheet.title = "ActionPoint"
        rows = self.rows(result, device_name, baseline)
        first_data_row = 6
        last_row = first_data_row + max(len(rows), 1) - 1

        for index, (label, formula) in enumerate(
            (
                ("WIP", f'=COUNTIF(G{first_data_row}:G{last_row},"WIP")'),
                ("Pending", f'=COUNTIF(G{first_data_row}:G{last_row},"Pending")'),
                ("Closed", f'=COUNTIF(G{first_data_row}:G{last_row},"Closed")'),
                ("Total", "=SUM(F1:F3)"),
            ),
            start=1,
        ):
            for column, value in (("E", label), ("F", formula)):
                cell = sheet[f"{column}{index}"]
                cell.value = value
                cell.font = Font(bold=True, color="FFFFFF" if label == "Total" else "000000")
                cell.fill = _STATUS_FILLS[label]

        for column, header in enumerate(_HEADERS, start=1):
            cell = sheet.cell(row=5, column=column, value=header)
            cell.font = Font(bold=True)
            cell.fill = _HEADER_FILL
            cell.alignment = Alignment(vertical="center")
            sheet.column_dimensions[get_column_letter(column)].width = _WIDTHS[column - 1]

        rescan = self._is_rescan(result, baseline)
        for offset, row in enumerate(rows):
            line = first_data_row + offset
            # Status was the constant "Pending" on every row of every sheet,
            # including a rescan's -- so the `Closed` counter above never
            # counted anything and a client who had fixed things saw no trace
            # of it. On a rescan it is read from the verification.
            status, closed, total = (
                self._verification_status(result, row) if rescan else ("Pending", 0, 0)
            )
            if not rescan:
                reviewer_note = ""
            elif closed < 0:
                reviewer_note = "Rescan: not verified \u2014 no baseline finding to compare"
            else:
                reviewer_note = (
                    f"Rescan: {closed} of {total} rule{'' if total == 1 else 's'} closed"
                )
            values = (
                offset + 1,
                ", ".join(sorted(name for name in row.firewalls if name)),
                row.observation,
                self._rule_id_cell(row.rule_ids, row.truncated),
                row.action_point,
                row.compliance,
                status,
                "",
                reviewer_note,
                _explanation_cell(row),
            )
            for column, value in enumerate(values, start=1):
                cell = sheet.cell(row=line, column=column, value=value)
                cell.alignment = Alignment(vertical="top", wrap_text=column in {3, 4, 5, 10})
                # The counter block at the top is colour-coded; a status cell
                # that carries the same colour is readable at a glance down a
                # sheet of 40 rows.
                if column == 7 and value in _STATUS_FILLS:
                    cell.fill = _STATUS_FILLS[value]

        sheet.auto_filter.ref = f"A5:J{last_row}"
        sheet.freeze_panes = "A6"

    def _rule_id_cell(self, references: list[str], truncated: int = 0) -> str:
        if not references:
            return ""
        shown = references[:MAX_RULE_IDS]
        text = ", ".join(shown)
        omitted = len(references) - len(shown) + truncated
        if omitted:
            text += f", and {omitted} more"
        return text

    # -- the rulebase the tracker refers to -----------------------------------

    def _rule_reference(self, sheet, result: ReviewResult) -> None:
        headers = ("Rule", "Firewall", "Action", "Source", "Destination", "Service", "Log", "Status")
        for column, header in enumerate(headers, start=1):
            cell = sheet.cell(row=1, column=column, value=header)
            cell.font = Font(bold=True)
            cell.fill = _HEADER_FILL
            sheet.column_dimensions[get_column_letter(column)].width = (
                14 if column in {1, 3, 7, 8} else 38
            )
        line = 2
        for context in result.inventory_contexts:
            for policy in context.security_policies:
                values = (
                    _rule_reference(policy),
                    context.context_name or context.device_name or "",
                    policy.action,
                    ", ".join(policy.sources) or "any",
                    ", ".join(policy.destinations) or "any",
                    ", ".join(policy.services) or "any",
                    "Enabled" if policy.logging_enabled else "Not stated",
                    "Disabled" if policy.disabled else "Enabled",
                )
                for column, value in enumerate(values, start=1):
                    sheet.cell(row=line, column=column, value=str(value)[:32000])
                line += 1
        sheet.auto_filter.ref = f"A1:H{max(line - 1, 1)}"
        sheet.freeze_panes = "A2"

    # -- configuration no check could look at ---------------------------------

    def _not_read(self, sheet, result: ReviewResult) -> None:
        """Statements no part of the tool read: nothing in the tracker covers them.

        The assessor works through them here like action points: each one is
        either marked not security relevant, or checked by hand.
        """
        from frr.application.report_generator import ReportGenerator

        data = ReportGenerator()._not_understood_data(result)
        sheet.column_dimensions["A"].width = 34
        sheet.column_dimensions["B"].width = 26
        sheet.column_dimensions["C"].width = 10
        sheet.column_dimensions["D"].width = 30
        sheet.column_dimensions["E"].width = 70
        sheet.column_dimensions["F"].width = 34
        sheet.column_dimensions["G"].width = 40
        if not data.get("measured"):
            sheet.cell(row=1, column=1, value="This review was run before the tool measured which configuration it reads; re-run the scan to list it.")
            return
        intro = sheet.cell(row=1, column=1, value=ReportGenerator._not_understood_text(data))
        intro.alignment = Alignment(wrap_text=True, vertical="top")
        sheet.merge_cells("A1:G1")
        sheet.row_dimensions[1].height = 75
        headers = ("Statement", "Where", "Lines", "Line numbers", "Example", "Status", "Reviewer comments")
        for column, header in enumerate(headers, start=1):
            cell = sheet.cell(row=3, column=column, value=header)
            cell.font = Font(bold=True)
            cell.fill = _HEADER_FILL
        line = 4
        for row in data["rows"]:
            values = (
                row["statement"], row["block"], row["lines"], row["first_lines"], row["example"],
                row["status"], row["note"],
            )
            for column, value in enumerate(values, start=1):
                cell = sheet.cell(row=line, column=column, value=value if isinstance(value, int) else str(value)[:32000])
                cell.alignment = Alignment(wrap_text=column in {1, 5, 7}, vertical="top")
            line += 1
        if data["more"]:
            sheet.cell(row=line, column=1, value=f"{data['more']} more kinds of statement are listed in the review.")
        sheet.auto_filter.ref = f"A3:G{max(line - 1, 3)}"
        sheet.freeze_panes = "A4"

    # -- what the tracker adds up to ------------------------------------------

    def _summary(self, sheet, result: ReviewResult) -> None:
        rows = self.rows(result)
        bands = result.risk_summary.band_counts if result.risk_summary else {}
        pairs = [
            ("Observations", len(rows)),
            ("Finding instances", len(result.findings)),
            ("Rules reviewed", sum(len(c.security_policies) for c in result.inventory_contexts)),
            ("", ""),
            ("P1 fix first (instances)", bands.get("P1", 0)),
            ("P2 plan now (instances)", bands.get("P2", 0)),
            ("P3 schedule (instances)", bands.get("P3", 0)),
            ("P4 housekeeping (instances)", bands.get("P4", 0)),
            ("", ""),
            ("Fail", sum(1 for row in rows if row.compliance == "Fail")),
            ("Manual validation", sum(1 for row in rows if row.compliance == "Manual validation")),
            ("Informational", sum(1 for row in rows if row.compliance == "Informational")),
        ]
        for line, (label, value) in enumerate(pairs, start=1):
            name = sheet.cell(row=line, column=1, value=label)
            name.font = Font(bold=not str(label).startswith("P") and bool(label))
            sheet.cell(row=line, column=2, value=value)
        sheet.column_dimensions["A"].width = 26
        sheet.column_dimensions["B"].width = 14


def _explanation_cell(row: _Row) -> str:
    """The row's explanation as cell text: the worst instance, and how many others it stands for."""
    explanation = row.explanation
    if explanation is None or not getattr(explanation, "summary", ""):
        return ""
    clean = lambda text: text.replace("`", "")  # noqa: E731
    parts = [clean(explanation.summary)]
    if explanation.chain:
        parts.append("How the configuration shows it:\n" + "\n".join(
            f"{number}. {clean(line)}" for number, line in enumerate(explanation.chain, start=1)
        ))
    if explanation.notes:
        parts.append("Points to note:\n" + "\n".join(f"- {clean(line)}" for line in explanation.notes))
    if explanation.fix_at:
        parts.append("Where to fix it: " + clean(explanation.fix_at))
    others = len(row.finding_ids) - 1
    if others > 0:
        parts.append(
            f"(Explained for the highest-priority instance; this row covers {others} more, "
            "each explained in the report and the web view.)"
        )
    return "\n\n".join(parts)[:32000]
