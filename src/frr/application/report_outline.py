"""The report's outline and fixed wording, written once for HTML, PDF and DOCX.

Both renderers used to type every heading, intro and convention themselves and
the two copies drifted: the DOCX printed a different summary, called a failed
control something else, and lacked the overall-risk line. Section titles,
intros, callouts and table wording live here; ``report.html`` and
``ReportGenerator.docx`` only lay them out.

Text uses a small markup so one string serves both formats:
``**bold**``, ``*italic*``, ``::marker::`` (the proof-of-concept marker),
``[[section-key]]`` (a link to that section in HTML, its title in DOCX) and
``{name}`` for values filled in with :func:`fill`.
"""

import re
from dataclasses import dataclass

from markupsafe import Markup, escape


@dataclass(frozen=True)
class Section:
    key: str  # HTML anchor
    title: str
    covers: str = ""  # the Contents table's "What it covers"


SECTIONS: dict[str, Section] = {
    section.key: section
    for section in (
        Section("summary", "Summary", "Overall risk and control outcomes"),
        Section("your-report", "How to Read This Report", "Ratings, priorities and how proofs are shown"),
        Section("scope", "Audit Scope", "Devices and contexts assessed"),
        Section("coverage", "Analysis Coverage and Limitations", "What the export did and did not allow"),
        Section("risk", "Risk Priority", "Where the findings sit and how they are prioritised"),
        Section("technical-findings", "Confirmed Vulnerabilities", "Every confirmed vulnerability with its proof of concept"),
        Section("manual-validation", "Items Requiring Manual Validation", "What an assessor must check on the device"),
        Section("custom-checklist", "Custom Checklist", "Client-supplied checks"),
        Section("compliance", "Compliance Mapping", "One row per framework control"),
        Section("appendix", "Appendix", "Observations, benchmark basis and passed network-flow test cases"),
    )
}

TITLE = "FICORE Firewall Configuration Review Report"

#: The report names what was reviewed: a switch audit titled "Firewall
#: Configuration Review" reads as the wrong deliverable to the client.
_KIND_TITLES = {
    "firewall": TITLE,
    "router": "FICORE Router Configuration Review Report",
    "switch": "FICORE Switch Configuration Review Report",
}


def report_title(device_kind: str | None) -> str:
    return _KIND_TITLES.get(device_kind or "firewall", "FICORE Network Device Configuration Review Report")
PRODUCER = "FICORE — Network Device Configuration Review Engine"


def report_type(review_type: str) -> str:
    if review_type == "rescan":
        return "Original scan and latest rescan remediation report"
    return "Configuration security review with compliance mapping"


TEXT: dict[str, str] = {
    "overall_risk": (
        "**Overall risk:** {risk}. This rating is based on the highest deterministic finding severity "
        "and must be confirmed by the assessor against business context."
    ),
    "rescan": (
        "This final remediation report verifies only vulnerabilities recorded in the original scan. "
        "Findings discovered only in the latest configuration are not included."
    ),
    "control_outcomes": "One row per control evaluated. A control that fired on many rules counts once here.",
    "compliance_population": (
        "Mapped compliance controls are counted separately in [[compliance]]: {fail} fail, {passed} pass, "
        "{manual} manual, {informational} informational. That is a different population — one benchmark "
        "control can be satisfied by several checks — so the two tables are not expected to agree."
    ),
    "contents": "Counts are groups, not raw instances: a control that fires on many rules is one entry.",
    # HTML only: the sections fold open there; a Word document lists everything.
    "contents_expand": "Sections with a ▸ marker expand to show every affected target.",
    "disclaimer": (
        "This report is based on the active FICORE executable controls and extracted configuration evidence. "
        "It is not a full PCI DSS, NIST, CIS, or STIG certification report unless the complete official "
        "benchmark package has been imported, mapped to executable checks, and reviewed by an authorized assessor."
    ),
    "per_device": (
        "Which of the audited targets actually carries the risk. **Controls** counts distinct security "
        "conditions — a control firing on 60 rules is one problem to fix, not 60 — and **instances** counts "
        "the rules, interfaces and settings they apply to. The highest rating is taken from confirmed "
        "findings only, so a dormant rule or a contextual observation does not set a device's headline."
    ),
    "confirmed": (
        "Every condition the configuration evidence confirms, one row per vulnerability, most urgent first. "
        "A vulnerability that fires on many rules is one row with every affected rule listed in its section. "
        "Network-flow test cases are included here: where one tests the same condition as a finding it is "
        "stated inside that finding, and where it tests something no finding covers it is a row of its own. "
        "Items the export cannot settle are in [[manual-validation]]."
    ),
    "manual": (
        "The export cannot settle these. Each is neither a pass nor a fail until an assessor checks it on the "
        "device and records the evidence; a failed check is then treated as a confirmed vulnerability. The "
        "same items are rows of the Action tracker workbook, where the result is recorded."
    ),
    "compliance": (
        "One row per framework control. The vulnerabilities themselves are in [[technical-findings]] and "
        "[[manual-validation]], where each one names the frameworks it maps to."
    ),
    "compliance_basis": (
        "A control fails here because a finding above supports it. It adds no new evidence, and one framework "
        "control can be satisfied by several checks, so these counts do not match the control outcomes in the "
        "summary."
    ),
    "observations": "Recorded for context. No pass or fail judgement is made and nothing here needs remediation.",
    "no_risk": (
        "This review carries no risk rating, so its findings are not prioritised. Reviews produced before risk "
        "rating was added show this; re-run the scan on the same configuration to prioritise them. Severity "
        "below is the control's own rating and does not account for where the affected rule sits."
    ),
}

#: Status, meaning, who acts -- the summary's control-outcomes table.
CONTROL_OUTCOMES: tuple[tuple[str, str, str, str], ...] = (
    ("fail", "Fail", "Configuration evidence shows the control is not met. This is a finding.", "Remediate on the device."),
    ("pass", "Pass", "Configuration evidence shows the control is met, or it does not apply.", "No action."),
    ("investigate", "Manual", "The export cannot settle this control. Not a pass and not a fail.", "Assessor verifies on the device."),
    ("info", "Info", "An observation recorded for context. No pass or fail judgement is made.", "Read only."),
)

#: "How to Read This Report".
CONVENTIONS: tuple[tuple[str, str], ...] = (
    ("Severity", "**Critical** could enable administrative compromise or severe loss of control; **High** is a "
     "significant exposure with practical attack or outage potential; **Medium** is a meaningful weakness with "
     "limiting conditions; **Low** is a hygiene issue or minor information leakage; **Info** is an observation "
     "for awareness."),
    ("Priority", "Where the finding actually sits: **P1** fix first, **P2** plan now, **P3** schedule, **P4** "
     "housekeeping. Internet-facing and untrusted exposure raise it; internal-only and hard-to-exploit "
     "conditions lower it."),
    ("Proof of concept", "Each finding shows up to three excerpts of the configuration export as it sits in the "
     "file: line numbers down the side, the block the setting belongs to, and the line the finding rests on "
     "highlighted and marked ::◀ finding::. The most exposed instances are shown; every other instance quotes "
     "its own line in the finding's evidence table."),
    ("Config proof", "The export line the check read, quoted verbatim with its line number. A line is quoted only "
     "when one states the condition. *Not configured in the export* means the finding is the absence of a "
     "setting, so there is no line to quote; *Computed across several statements* means no single line states "
     "it, and the evidence text gives the values it was computed from."),
    ("Platform commands", "The change commands under each finding use placeholders in angle brackets for the "
     "engineer to fill in. Nothing is executed by this tool, and every change should follow normal change control."),
    ("Consultant review", "Items requiring environmental, physical, or procedural validation are listed in the "
     "Action Tracker and must be confirmed by the reviewer."),
)

#: Risk Priority bands.
BANDS: tuple[tuple[str, str], ...] = (
    ("P1", "Fix first — high impact and reachable across a trust boundary."),
    ("P2", "Plan now — significant impact, or an easy weakness on an exposed path."),
    ("P3", "Schedule — real but either contained or hard to exploit."),
    ("P4", "Housekeeping — hygiene and record-keeping."),
)

_TOKEN = re.compile(r"\*\*(.+?)\*\*|\*(.+?)\*|::(.+?)::|\[\[([a-z-]+)\]\]")


def fill(key_or_text: str, **values: object) -> str:
    """The text for ``key`` (or the text itself) with ``{name}`` values filled in."""
    text = TEXT.get(key_or_text, key_or_text)
    return text.format(**values) if values else text


def runs(text: str) -> list[tuple[str, str]]:
    """``text`` as ``(style, words)`` pieces: style is "", "b", "i", "mark" or "link"."""
    pieces: list[tuple[str, str]] = []
    position = 0
    for match in _TOKEN.finditer(text):
        if match.start() > position:
            pieces.append(("", text[position:match.start()]))
        bold, italic, mark, link = match.groups()
        if bold is not None:
            pieces.append(("b", bold))
        elif italic is not None:
            pieces.append(("i", italic))
        elif mark is not None:
            pieces.append(("mark", mark))
        else:
            pieces.append(("link", link))
        position = match.end()
    if position < len(text):
        pieces.append(("", text[position:]))
    return pieces


def html(text: str, **values: object) -> Markup:
    """Rendered for the HTML report (escaped; links point at the section)."""
    out = []
    for style, words in runs(fill(text, **values)):
        if style == "link":
            out.append(f'<a href="#{words}">{escape(SECTIONS[words].title)}</a>')
        elif style == "b":
            out.append(f"<strong>{escape(words)}</strong>")
        elif style == "i":
            out.append(f"<em>{escape(words)}</em>")
        elif style == "mark":
            out.append(f'<span class="poc-mark">{escape(words)}</span>')
        else:
            out.append(str(escape(words)))
    return Markup("".join(out))


def docx_runs(text: str, **values: object) -> list[tuple[str, bool, bool]]:
    """Rendered for the DOCX report: ``(words, bold, italic)`` per run."""
    return [
        (SECTIONS[words].title if style == "link" else words, style == "b", style == "i")
        for style, words in runs(fill(text, **values))
    ]


def plain(text: str, **values: object) -> str:
    return "".join(words for words, _, _ in docx_runs(text, **values))
