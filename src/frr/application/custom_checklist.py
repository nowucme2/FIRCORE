"""The client's own checklist, answered by the controls that already check it.

This used to lowercase the whole configuration and run a substring search per
line. Measured against a real FortiGate, four of five realistic client test
cases came back wrong:

    not: telnet          -> FAIL, proved by `set admin-telnet disable`
                            -- the line that proves telnet is off
    not: http            -> FAIL, matched `admin-https-pki-required`
    contains: admintimeout -> PASS, while the value was 15 against a policy of 10

and an operator it did not understand (`is less than`) was silently rewritten as
`contains: 10`, which matched `set admin-login-max 100` and passed a violated
requirement.

A row is now read as the **name of a test case**, matched to the control that
answers it, and reported with that control's verdict and evidence under the
client's own wording. Where the mapping is not settled the row says so; it never
becomes a pass. Legacy `contains:` / `not:` rows still work and are labelled as
the raw text matches they are.
"""

import re

from frr.application.checklist_matching import CONTROL_ID, MIN_PROPOSAL_SCORE, rank
from frr.domain.findings import CustomCheckResult

#: `Name of the test case | FRR-ADMIN-001` pins the mapping outright. It is how
#: a confirmed mapping is written back into a checklist, and how a consultant
#: settles a row without waiting for anything else.
_PINNED = re.compile(r"^(?P<title>.*?)\s*[|]\s*(?P<control>FRR-[A-Z0-9-]+)\s*$", re.I)

_TEXT_PREFIXES = ("not contains:", "not:", "contains:")


class CustomChecklistEngine:
    """Answer each checklist row, and never answer one it did not check."""

    def evaluate(
        self,
        config_text: str,
        checklist_text: str | None,
        findings: list | None = None,
        catalog_titles: dict[str, str] | None = None,
        confirmed: dict[str, str] | None = None,
    ) -> list[CustomCheckResult]:
        if not checklist_text:
            return []
        titles = catalog_titles or {}
        confirmed = {self._key(k): v for k, v in (confirmed or {}).items()}
        fired = self._by_control(findings or [])

        results: list[CustomCheckResult] = []
        # Every non-empty row produces a row of output, including one that could
        # not be read. Rows used to be dropped in silence: a sheet of twenty
        # could come back as fifteen checks with nothing saying so.
        for index, raw in enumerate(
            [line.strip() for line in checklist_text.splitlines() if line.strip()], start=1
        ):
            results.append(self._evaluate_row(index, raw, config_text, titles, confirmed, fired))
        return results

    # ----- one row ------------------------------------------------------

    def _evaluate_row(self, index, raw, config_text, titles, confirmed, fired):
        identifier = f"CUSTOM-{index:03d}"
        lowered = raw.lower()

        if lowered.startswith(_TEXT_PREFIXES):
            return self._text_row(identifier, raw, config_text)

        pinned = _PINNED.match(raw)
        title = (pinned.group("title") if pinned else raw).strip()
        if not title:
            return self._unreadable(identifier, raw, "The row names no test case.")

        if pinned:
            control = pinned.group("control").upper()
            if control not in titles:
                return self._unreadable(
                    identifier, title, f"{control} is not a control in this catalog."
                )
            return self._answer(identifier, title, control, titles[control], 1.0, "pinned", fired)

        settled = confirmed.get(self._key(title))
        if settled and settled in titles:
            return self._answer(identifier, title, settled, titles[settled], 1.0, "confirmed", fired)

        candidates = [c for c in rank(title, titles) if c.score >= MIN_PROPOSAL_SCORE]
        if not candidates:
            return CustomCheckResult(
                id=identifier,
                title=title,
                expected=title,
                operator="test_case",
                passed=False,
                status="unmapped",
                interpreted_as="No control in this catalog checks this.",
                evidence=(
                    "Nothing in this tool checks that, so it has not been assessed. "
                    "Verify it on the device and record the result."
                ),
            )
        # Proposed, not settled. A proposal that reported a pass would be the
        # tool answering a question it has not been told it understood: a wrong
        # match scored 0.46 while correct ones scored 0.38 and 0.24.
        best = candidates[0]
        return CustomCheckResult(
            id=identifier,
            title=title,
            expected=title,
            operator="test_case",
            passed=False,
            status="confirm_mapping",
            matched_control=best.control_id,
            match_score=best.score,
            match_basis="proposed",
            candidates=[c.control_id for c in candidates],
            interpreted_as=f"Best match: {best.control_id} — {best.title}",
            evidence=(
                "Confirm which control answers this test case before the result is "
                "reported. Candidates: "
                + "; ".join(f"{c.control_id} ({c.score:.2f}) {c.title}" for c in candidates)
            ),
        )

    def _answer(self, identifier, title, control, control_title, score, basis, fired):
        """A settled mapping, answered by the control's own verdict."""
        hits = fired.get(control, [])
        evidence = self._finding_evidence(hits) if hits else (
            f"{control} did not fire on this configuration."
        )
        return CustomCheckResult(
            id=identifier,
            title=title,
            expected=title,
            operator="test_case",
            passed=not hits,
            status="fail" if hits else "pass",
            matched_control=control,
            match_score=score,
            match_basis=basis,
            candidates=[control],
            interpreted_as=f"Answered by {control} — {control_title}",
            evidence=evidence,
        )

    def _text_row(self, identifier, raw, config_text):
        """A `contains:` / `not:` row: a raw match, but a boundary-aware one.

        A naive substring search is what made `not: telnet` fail against
        `set admin-telnet disable` -- the line that proves telnet is off -- and
        `not: http` fail against `admin-https-pki-required`. The pattern must
        begin and end where a name does, which is the same rule the evidence
        anchors use.
        """
        operator, expected = self._parse_line(raw)
        if not expected:
            return self._unreadable(identifier, raw, "The row gives nothing to look for.")
        line_number, line = self._locate(config_text, expected)
        found = line_number is not None
        passed = found if operator == "contains" else not found
        if found:
            evidence = f"Line {line_number}: {line}"
        elif operator == "contains":
            evidence = "Expected text was not found in the uploaded configuration."
        else:
            evidence = "Restricted text was not found in the uploaded configuration."
        return CustomCheckResult(
            id=identifier,
            title=expected,
            expected=expected,
            operator=operator,
            passed=passed,
            status="pass" if passed else "fail",
            match_basis="text",
            interpreted_as=(
                f"Raw text {'search' if operator == 'contains' else 'exclusion'} for "
                f"\u201c{expected}\u201d, matched on name boundaries. Write the test case as a "
                f"sentence, or pin a control with \u201c<test case> | FRR-XXX-000\u201d, to have it "
                f"answered by a parsed check instead."
            ),
            evidence=evidence,
        )

    @staticmethod
    def _locate(config_text: str, expected: str) -> tuple[int | None, str]:
        """First line carrying `expected` as a name, not inside a longer one."""
        needle = expected.lower()
        for number, line in enumerate(config_text.splitlines(), start=1):
            lowered = line.lower()
            at = lowered.find(needle)
            while at != -1:
                end = at + len(needle)
                # The start and end of the line are boundaries. Testing
                # `"" in "-_"` instead is True for the empty string, which
                # rejects every match that begins or ends a line -- and
                # `contains: logging` against `logging enable` is exactly that.
                starts_clean = at == 0 or not (lowered[at - 1].isalnum() or lowered[at - 1] in "-_")
                ends_clean = end >= len(lowered) or not (
                    lowered[end].isalnum() or lowered[end] in "-_"
                )
                if starts_clean and ends_clean:
                    return number, line.strip()
                at = lowered.find(needle, at + 1)
        return None, ""

    def _unreadable(self, identifier, title, why):
        return CustomCheckResult(
            id=identifier,
            title=title or "(empty row)",
            expected=title,
            operator="test_case",
            passed=False,
            status="unreadable",
            interpreted_as=why,
            evidence=f"This row was not assessed. {why}",
        )

    # ----- helpers ------------------------------------------------------

    @staticmethod
    def _key(text: str) -> str:
        return " ".join((text or "").lower().split())

    @staticmethod
    def _by_control(findings: list) -> dict[str, list]:
        grouped: dict[str, list] = {}
        for finding in findings:
            match = CONTROL_ID.search(getattr(finding, "id", "") or "")
            if match:
                grouped.setdefault(match.group(0), []).append(finding)
        return grouped

    @staticmethod
    def _finding_evidence(hits: list) -> str:
        count = len(hits)
        first = hits[0]
        evidence = (first.evidence or [None])[0]
        where = ""
        if evidence is not None and getattr(evidence, "raw_line_number", None):
            where = f" (line {evidence.raw_line_number}: {evidence.raw_snippet})"
        noun = "instance" if count == 1 else "instances"
        return f"{count} {noun}. {first.title}{where}"

    @staticmethod
    def _parse_line(line: str) -> tuple[str, str]:
        lowered = line.lower()
        for prefix in ("not contains:", "not:"):
            if lowered.startswith(prefix):
                return "not_contains", line[len(prefix) :].strip()
        if lowered.startswith("contains:"):
            return "contains", line[len("contains:") :].strip()
        return "contains", line
