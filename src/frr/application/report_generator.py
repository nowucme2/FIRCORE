import re
from collections import Counter
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION_START
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Mm, Pt, RGBColor
from jinja2 import Template

from frr.application import report_outline as outline
from frr.application.flow_semantics import flatten_address_values
from frr.application.observation import observation_for
from frr.application.proof_image import render_excerpt
from frr.application.remediation_commands import commands_for
from frr.application.rule_positions import rule_ref
from frr.application.topology import VENDOR_NAMES
from frr.domain.findings import Evidence, ExplainedFinding, ReviewResult


def side_ref(side) -> str:
    """"#50 of 170, ID 27": the place in the list first, the export's number after."""
    if side.position is None:
        return rule_ref(None, side.sequence) or "position not known"
    text = f"#{side.position}" + (f" of {side.total}" if side.total else "")
    if side.sequence is not None and side.sequence != side.position:
        text += f", {rule_ref(None, side.sequence)}"
    return text



# ``jinja2.Template`` does not escape by default.  Report values come straight
# from the reviewed configuration -- hostnames, policy names, evidence lines --
# so an unescaped template turns a hostile or merely odd configuration into
# markup that executes in the browser of whoever opens the report.  The report
# is the deliverable, so escaping is mandatory here.
def _plural(count: int, noun: str, plural: str | None = None) -> str:
    """``3 distinct findings`` / ``1 distinct finding``.

    The report used to write "33 distinct finding(s) across 1 review target(s)",
    which is the shape of a log line rather than of a document somebody is paid
    to read.
    """
    if count == 1:
        return f"1 {noun}"
    return f"{count} {plural or noun + 's'}"


#: The HTML (and PDF) report. The DOCX report is built from the same
#: ``_report_data`` and the same outline (``report_outline.py``).
HTML_TEMPLATE = Template(
    (Path(__file__).resolve().parents[1] / "templates" / "report.html").read_text(encoding="utf-8"),
    autoescape=True,
)


def _checklist_counts(checks) -> dict:
    """Checklist rows by the verdict the engine actually reached."""
    counted: dict[str, int] = {"passed": 0, "failed": 0, "confirm": 0, "not_assessed": 0}
    for item in checks:
        status = getattr(item, "status", None) or ("pass" if item.passed else "fail")
        if status == "pass":
            counted["passed"] += 1
        elif status == "fail":
            counted["failed"] += 1
        elif status == "confirm_mapping":
            counted["confirm"] += 1
        else:
            counted["not_assessed"] += 1
    return counted


def unnamed_target(vendor) -> str:
    """What to call a firewall whose export states no hostname.

    An SFOS API export carries rules but no hostname, and every figure read
    "Unknown configuration export" beside a Target column of "Unknown" -- as if
    the platform had not been recognised, when the remediation text on the same
    finding named Sophos SFOS.  The platform is known; say it.
    """
    return VENDOR_NAMES.get(str(getattr(vendor, "value", vendor) or ""), "Unknown")


def rule_usage_line(result: ReviewResult) -> str:
    """What the rule-usage export covered, or that none was supplied."""
    summaries = [context.rule_usage for context in result.inventory_contexts if context.rule_usage]
    if not summaries:
        return (
            "not supplied. The review reads the configuration only, so allow rules that are never or no "
            "longer used are not reported; rules that can never match are found from rule order. Supply "
            "the device's hit-count export with the configuration to add them."
        )
    first = summaries[0]
    matched = sum(summary.matched_rules for summary in summaries)
    rules = matched + sum(summary.rules_without_data for summary in summaries)
    zero = sum(summary.zero_hit_rules for summary in summaries)
    source = first.source_format + (f" ({first.source_filename})" if first.source_filename else "")
    period = (
        f"counter period {first.window_days} days, from {first.window_basis}"
        if first.window_days is not None
        else "counter period per rule where the export states it, otherwise unknown"
    )
    taken = f"taken {(first.captured_at or '')[:10]} ({first.captured_basis})" if first.captured_at else ""
    parts = [
        f"supplied, {source}",
        period,
        taken,
        f"hit counts applied to {matched} of {rules} rules, {zero} with no hits",
    ]
    if first.unmatched_count:
        parts.append(f"{first.unmatched_count} usage rows matched no rule in this configuration")
    notes = " ".join(dict.fromkeys(note for summary in summaries for note in summary.notes if not note.startswith("Read from")))
    return "; ".join(part for part in parts if part) + "." + (f" {notes}" if notes else "")


class ReportGenerator:
    #: How many instances of one control a report renders in full.
    #:
    #: A control that fires per rule fires once per rule: on the 38,771-rule
    #: FTD export three controls alone raised 39,470 instances, and the report
    #: rendered a table row with evidence for every one of them.  The
    #: remediation is identical across them, so past the first few dozen the
    #: rows carry no information a reader can act on -- they only make the
    #: report impossible to open.  The instances kept are the
    #: highest-priority ones, and the count that is *not* shown is stated
    #: wherever the truncation happens, because a silently shortened list is
    #: the same lie as an empty one.  Every affected rule is listed per
    #: control in the Action tracker workbook, which is where the remediation
    #: is worked; the report shows the most exposed and the proof for them.
    MAX_RENDERED_INSTANCES = 25

    #: What the remediation plan is made of.  Low and informational findings
    #: stay in the report -- a client asks about them and they are part of the
    #: record -- but they are not interleaved with the work.
    ACTIONABLE_SEVERITIES = ("critical", "high", "medium")

    #: Band order used to decide which instances survive truncation.
    _BAND_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    _SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

    @classmethod
    def _worst_first(cls, instance: dict) -> tuple[int, int, int]:
        """Band, then priority score, then severity.

        Band and severity alone are the same value for every instance of a
        control that fires per rule, so the 50 rows that survived truncation
        were simply the first 50 in rulebase order.  On the Firepower-managed
        ASA that meant 1,154 rules tied at P3/medium and the 8 the export
        places on the internet -- the only ones a reader would start with --
        were not among the rows the report printed.  The risk score already
        separates them (62 internet, 46 untrusted, 35 internal); it just was
        not being read here.
        """
        return (
            cls._BAND_ORDER.get(instance.get("band") or "", 9),
            -(instance.get("score") or 0),
            cls._SEVERITY_ORDER.get(instance.get("severity") or "", 9),
        )

    def html(self, result: ReviewResult) -> str:
        return HTML_TEMPLATE.render(
            ruleref=rule_ref,
            side_ref=side_ref,
            result=result,
            generated_at=self._generated_at(),
            data=self._report_data(result),
            capped=self._join_capped,
            outline=outline,
        )

    def pdf(self, result: ReviewResult) -> bytes:
        from weasyprint import HTML

        return HTML(string=self.html(result)).write_pdf()

    def docx(self, result: ReviewResult) -> bytes:
        data = self._report_data(result)
        document = Document()
        subject = (
            result.inventory.system_settings.hostname
            or result.inventory.device_name
            or result.inventory.device_type
            or result.vendor
        )
        self._setup_docx(document, subject=f"{subject} — configuration security review")

        title = document.add_paragraph()
        title.style = document.styles["Title"]
        title.alignment = WD_ALIGN_PARAGRAPH.LEFT
        title.add_run(outline.report_title(result.device_kind)).bold = True
        subtitle = document.add_paragraph(outline.report_type(result.review_type))
        subtitle.style = document.styles["Subtitle"]
        subtitle.paragraph_format.space_after = Pt(4)
        engine_line = document.add_paragraph(f"Produced by {outline.PRODUCER}")
        engine_line.paragraph_format.space_after = Pt(14)

        self._add_key_value_table(
            document,
            [
                ("Vendor", result.vendor),
                ("Generated", self._generated_at()),
                ("Audited devices", str(data["device_count"])),
                ("Report scope", "Configuration evidence and FICORE executable controls"),
            ],
        )

        document.add_heading(outline.SECTIONS["summary"].title, level=2)
        document.add_paragraph(data["executive_summary"])
        if result.review_type == "rescan":
            resolved = sum(item.status == "resolved" for item in result.rescan_verifications)
            document.add_heading("Original Scan vs Latest Rescan", level=2)
            document.add_paragraph(f"Original scan ID: {result.baseline_review_id}")
            self._add_outline_text(document, "rescan")
            self._add_table(
                document,
                ["Original vulnerability", "Severity", "Latest rescan status"],
                [[item.title, item.severity.value, item.status.replace("_", " ").upper()] for item in result.rescan_verifications],
                [5200, 1400, 2760],
            )
            unverified = sum(item.status == "not_verified" for item in result.rescan_verifications)
            document.add_paragraph(
                f"Original findings: {len(result.rescan_verifications)}; resolved: {resolved}; "
                f"still present: {len(result.rescan_verifications) - resolved - unverified}"
                + (f"; not verified (no rule-usage export with the rescan): {unverified}" if unverified else "")
                + "."
            )
        self._add_table(
            document,
            ["Metric", "Value", "Comment"],
            [
                ("Audited devices", data["device_count"], "Device/context records included in this review."),
                (
                    "Findings",
                    len(data["finding_groups"]),
                    "Distinct security conditions found. A condition that recurs across many rules is one finding.",
                ),
                (
                    "Affected instances",
                    len(result.findings),
                    "Rules, interfaces and settings the findings apply to. This is the size of the remediation, not the number of problems.",
                ),
                ("Failed controls", data["status_counts"]["fail"], "Mapped controls with one or more failed checks."),
                (
                    "High/Critical findings",
                    data["severity_counts"]["critical"] + data["severity_counts"]["high"],
                    "Items requiring priority remediation attention.",
                ),
                ("Overall risk", data["overall_risk"], "Highest deterministic finding severity."),
            ],
            [2300, 1200, 5860],
        )
        self._add_outline_text(document, "overall_risk", callout=True, risk=data["overall_risk"])
        document.add_heading("Control outcomes", level=3)
        self._add_outline_text(document, "control_outcomes", callout=True)
        self._add_table(
            document,
            ["Status", "Controls", "Meaning", "Who acts"],
            [(label, data["status_counts"][key], meaning, who) for key, label, meaning, who in outline.CONTROL_OUTCOMES],
            [1300, 1000, 4660, 2400],
        )
        compliance = data["compliance_status_counts"]
        self._add_outline_text(
            document, "compliance_population", callout=True, fail=compliance["fail"], passed=compliance["pass"],
            manual=compliance["investigate"], informational=compliance["informational"],
        )

        document.add_heading("Contents", level=2)
        self._add_table(
            document,
            ["#", "Section", "What it covers", "Items"],
            [(number, row["title"], row["covers"], row["items"]) for number, row in enumerate(data["contents"], start=1)],
            [500, 3300, 4560, 1000],
        )
        self._add_outline_text(document, "contents")

        document.add_heading(outline.SECTIONS["your-report"].title, level=2)
        self._add_outline_text(document, "disclaimer", callout=True)
        self._add_conventions_table(document)

        document.add_heading(outline.SECTIONS["scope"].title, level=2)
        self._add_table(
            document,
            ["Device", "Name", "Context", "OS", "Type"],
            [
                (
                    item.device_type or item.vendor.value,
                    item.device_name or item.system_settings.hostname or unnamed_target(item.vendor),
                    item.context_name or "Default",
                    " ".join(part for part in [item.os_name, item.os_version] if part) or "Unknown",
                    "Virtual" if item.is_virtual else "Physical",
                )
                for item in result.inventory_contexts
            ],
            [1900, 1900, 1800, 2400, 1360],
        )

        document.add_heading("Findings per audited device", level=3)
        self._add_outline_text(document, "per_device", callout=True)
        self._add_table(
            document,
            ["Device", "Name", "Context", "Rules", "Controls", "Instances", "Highest rating"],
            [
                (
                    row["device"], row["name"],
                    row["context"] + (" (virtual)" if row["kind"] == "Virtual" else ""),
                    row["rules"], row["controls"],
                    row["instances"], row["highest"] + (" + manual" if row["manual"] else ""),
                )
                for row in data["device_finding_rows"]
            ],
            [1800, 1600, 1500, 800, 1000, 1000, 1660],
        )

        document.add_heading(outline.SECTIONS["coverage"].title, level=2)
        document.add_paragraph(result.analysis_coverage.summary)
        self._add_table(
            document,
            ["Coverage score", "Confidence", "Status", "Detected format"],
            [[
                f"{result.analysis_coverage.score}/100",
                result.analysis_coverage.confidence,
                result.analysis_coverage.status,
                result.analysis_coverage.detected_format,
            ]],
            [1900, 1900, 2200, 3360],
        )
        if result.analysis_coverage.gaps:
            document.add_heading("Known gaps", level=3)
            for gap in result.analysis_coverage.gaps:
                document.add_paragraph(gap, style="List Bullet")
        if result.analysis_coverage.unsupported_capabilities:
            document.add_heading("Manual or unsupported areas", level=3)
            for gap in result.analysis_coverage.unsupported_capabilities:
                document.add_paragraph(gap, style="List Bullet")
        self._docx_not_understood(document, data["not_understood"])
        flow = data["flow_assessment"]
        document.add_heading("Rule-level analysis", level=3)
        document.add_paragraph(
            f"Network-flow test cases: {flow['counts']['fail']} failed, {flow['counts']['pass']} passed, "
            f"{flow['counts']['not_assessed']} not assessed, over {flow['evaluated_rule_count']} enabled allow "
            "rules. Failures are reported under Confirmed Vulnerabilities; passes are listed in the Appendix."
            + (
                f" {flow['counts']['implied_only']} of the failures have no rule of their own: they fail only "
                "because rules allow any service, and are fixed by that finding."
                if flow["counts"].get("implied_only") else ""
            ),
            style="List Bullet",
        )
        conflicts = "; ".join(
            f"{group['label'].lower()} on {group['rule_count']} rule{'s' if group['rule_count'] != 1 else ''}"
            for group in data["conflict_groups"]
        )
        document.add_paragraph(
            f"Rule ordering: {conflicts}, reported as findings." if conflicts
            else "Rule ordering: no ordered conflict was confirmed.",
            style="List Bullet",
        )
        reach = "; ".join(
            f"{group['label'].lower()} for {group['count']} polic{'y' if group['count'] == 1 else 'ies'}"
            for group in data["reachability_groups"]
        )
        document.add_paragraph(
            f"NAT and route reachability: {reach}. A path is confirmed only when policy, translation, "
            "routing and egress interface all correlate; a rule with no route at all is a finding."
            if reach else "NAT and route reachability: no paths were traced.",
            style="List Bullet",
        )
        document.add_paragraph(f"Rule usage (hit counts): {data['rule_usage']}", style="List Bullet")
        for note in [*result.policy_conflict_summary.not_analysed, *result.reachability_summary.not_analysed]:
            document.add_paragraph(f"Not assessed: {note}", style="List Bullet")

        document.add_heading(outline.SECTIONS["risk"].title, level=2)
        risk = data["risk_summary"]
        if risk["has_data"]:
            self._add_callout(document, risk["basis"])
            self._add_table(
                document,
                ["Band", "What it means", "Findings"],
                [
                    (band, meaning, risk["bands"].get(band, 0)) for band, meaning in outline.BANDS
                ],
                [900, 6200, 1060],
            )
            document.add_heading("Where the findings sit", level=3)
            self._add_table(
                document,
                ["Exposure", "Findings"],
                [
                    (name.replace("undetermined", "not established from the export"), count)
                    for name, count in risk["exposure"].items()
                ],
                [5000, 3160],
            )
            document.add_heading("Impact against ease of exploitation", level=3)
            self._add_table(
                document,
                ["Severity", "Ease", "Findings"],
                [(c["severity"].title(), c["ease"].title(), c["count"]) for c in risk["matrix"]],
                [2800, 2800, 2560],
            )
        else:
            self._add_outline_text(document, "no_risk", callout=True)

        document.add_heading(outline.SECTIONS["technical-findings"].title, level=2)
        self._add_outline_text(document, "confirmed")
        rows = []
        divider_written = False
        for index, group in enumerate(data["confirmed_groups"], start=1):
            if not group["actionable"] and not divider_written:
                divider_written = True
                rows.append(("", "LOW", "confirmed hygiene issues, below the remediation plan above", "", "", "", ""))
            rows.append(
                (
                    str(index),
                    group["severity"].upper(),
                    group["title"],
                    group["band_label"],
                    str(group["count"]),
                    group["fix"].title() if group["fix"] else "-",
                    group["frameworks"] or "-",
                )
            )
        self._add_table(
            document,
            ["#", "Severity", "Vulnerability", "Priority", "Rules", "Fix", "Frameworks"],
            rows,
            [450, 850, 3500, 750, 650, 800, 2360],
        )
        for group in data["confirmed_groups"]:
            self._docx_finding_group(document, group, result)

        document.add_heading(outline.SECTIONS["manual-validation"].title, level=2)
        if data["manual_groups"]:
            self._add_outline_text(document, "manual")
            self._add_table(
                document,
                ["#", "Severity", "Item to validate", "Items", "Why the export cannot settle it"],
                [
                    (
                        str(index),
                        group["severity"].upper(),
                        group["title"],
                        str(group["validation"]["count"] if group.get("validation") else group["count"]),
                        (group.get("validation") or {}).get("why_manual") or "",
                    )
                    for index, group in enumerate(data["manual_groups"], start=1)
                ],
                [450, 850, 3300, 650, 4110],
            )
            for group in data["manual_groups"]:
                self._docx_finding_group(document, group, result)
        else:
            document.add_paragraph("No item in this review needs manual validation.")

        document.add_heading(outline.SECTIONS["custom-checklist"].title, level=2)
        if result.custom_checks:
            document.add_paragraph(
                f"Checklist status: {len(result.custom_checks)} tested, "
                f"{data['checklist_counts']['passed']} passed, {data['checklist_counts']['failed']} failed."
            )
            self._add_table(
                document,
                ["Item", "Expected", "Operator", "Status", "Evidence"],
                [
                    (
                        item.title,
                        item.expected,
                        item.operator,
                        "Pass" if item.passed else "Fail",
                        item.evidence,
                    )
                    for item in result.custom_checks
                ],
                [2200, 1900, 1200, 1000, 3060],
            )
        else:
            document.add_paragraph("No custom checklist was supplied for this review.")

        document.add_heading(outline.SECTIONS["compliance"].title, level=2)
        self._add_outline_text(document, "compliance", callout=True)
        self._add_outline_text(document, "compliance_basis")
        if data["requirement_sections"]:
            self._add_table(
                document,
                ["Framework", "Control", "Requirement", "Status", "Rating", "Findings", "Supported by"],
                [
                    (
                        section["control"].framework,
                        section["control"].control,
                        section["control"].description,
                        section["control"].status.upper(),
                        section["control"].highest_severity.value.upper(),
                        str(section["total"]),
                        section["finding_titles"],
                    )
                    for section in sorted(
                        data["requirement_sections"],
                        key=lambda item: (item["control"].framework, item["control"].control),
                    )
                ],
                [1300, 900, 2600, 800, 700, 600, 2460],
            )
        else:
            document.add_paragraph("No mapped compliance controls were produced for this review.")

        document.add_heading(outline.SECTIONS["appendix"].title, level=2)
        if data["observation_groups"]:
            document.add_heading("Observations", level=3)
            self._add_outline_text(document, "observations")
            self._add_table(
                document,
                ["#", "Observation", "Affected targets", "Instances", "What was observed"],
                [
                    (str(index), group["title"], group["target_summary"], str(group["count"]), group["description"])
                    for index, group in enumerate(data["observation_groups"], start=1)
                ],
                [450, 2600, 1900, 900, 3510],
            )
        document.add_heading("Benchmark basis", level=3)
        if result.applied_benchmarks:
            self._add_table(
                document,
                ["Benchmark", "Version", "Category", "Controls", "Source / Coverage"],
                [
                    (
                        item.name,
                        item.version or "Unversioned",
                        item.category,
                        f"{item.executable_control_count}/{item.control_count}",
                        f"{item.source_status}; {item.coverage_status}. {item.coverage_note or ''}".strip(),
                    )
                    for item in result.applied_benchmarks
                ],
                [2700, 1200, 1500, 1100, 2860],
            )
        else:
            document.add_paragraph("No benchmark records were applied to this review.")
        if result.knowledge_versions:
            kv = result.knowledge_versions
            document.add_paragraph(
                f"Catalogs used: rule catalog {kv.rule_catalog_version or 'unversioned'} "
                f"(fingerprint {kv.rule_catalog_fingerprint or 'n/a'}); vulnerability catalog "
                f"{kv.vulnerability_catalog_version or 'unversioned'} (fingerprint "
                f"{kv.vulnerability_catalog_fingerprint or 'n/a'}, {kv.vulnerability_record_count} advisories)."
            )

        flow = data["flow_assessment"]
        document.add_heading("Passed network-flow test cases", level=3)
        if flow["passed"]:
            self._add_table(
                document,
                ["ID", "Test case", "Question asked", "Rules checked", "Disabled would match"],
                [
                    (row["id"], row["title"], row["question"], row["evaluated"], row["disabled"] or "-")
                    for row in flow["passed"]
                ],
                [1100, 2300, 3900, 1060, 1000],
            )
        else:
            document.add_paragraph("No network-flow test case passed on the extracted rulebase.")
        self._add_callout(
            document,
            "Coverage matrix details are intentionally excluded from client reports and remain available "
            "inside the FICORE consultant workspace.",
        )
        output = BytesIO()
        document.save(output)
        return output.getvalue()

    def _setup_docx(self, document: Document, subject: str = "") -> None:
        section = document.sections[0]
        section.start_type = WD_SECTION_START.NEW_PAGE
        # A4, to match the HTML/PDF form of the same report.  python-docx
        # defaults to US Letter, so a client received the PDF on A4 and the Word
        # file on Letter, and the two paginated differently.
        section.page_width = Mm(210)
        section.page_height = Mm(297)
        section.top_margin = Mm(18)
        section.bottom_margin = Mm(18)
        section.left_margin = Mm(16)
        section.right_margin = Mm(16)
        section.header_distance = Inches(0.49)
        section.footer_distance = Inches(0.49)

        normal = document.styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(10.5)
        normal.font.color.rgb = RGBColor(32, 33, 36)
        normal.paragraph_format.space_after = Pt(6)
        normal.paragraph_format.line_spacing = 1.1

        title = document.styles["Title"]
        title.font.name = "Calibri"
        title.font.size = Pt(22)
        title.font.color.rgb = RGBColor(23, 35, 60)
        title.paragraph_format.space_after = Pt(4)

        subtitle = document.styles["Subtitle"]
        subtitle.font.name = "Calibri"
        subtitle.font.size = Pt(11)
        subtitle.font.color.rgb = RGBColor(95, 107, 122)

        for name, size, color in [
            ("Heading 1", 16, RGBColor(46, 116, 181)),
            ("Heading 2", 13, RGBColor(46, 116, 181)),
            ("Heading 3", 12, RGBColor(31, 77, 120)),
            ("Heading 4", 10.5, RGBColor(31, 77, 120)),
        ]:
            style = document.styles[name]
            style.font.name = "Calibri"
            style.font.size = Pt(size)
            style.font.color.rgb = color
            style.font.bold = True
            style.paragraph_format.space_before = Pt(10)
            style.paragraph_format.space_after = Pt(5)

        # A 100-page assessment report with no page numbers cannot be cited in
        # a meeting or a remediation ticket.
        footer = section.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        label = footer.add_run("FICORE — Network Device Configuration Review Engine    Page ")
        label.font.size = Pt(8)
        label.font.color.rgb = RGBColor(95, 107, 122)
        self._add_field(footer, "PAGE")
        of_run = footer.add_run(" of ")
        of_run.font.size = Pt(8)
        of_run.font.color.rgb = RGBColor(95, 107, 122)
        self._add_field(footer, "NUMPAGES")

        if subject:
            header = section.header.paragraphs[0]
            header.alignment = WD_ALIGN_PARAGRAPH.LEFT
            header_run = header.add_run(subject)
            header_run.font.size = Pt(8)
            header_run.font.color.rgb = RGBColor(95, 107, 122)

    def _docx_proof_text(self, evidence) -> str:
        if evidence.raw_snippet:
            line_ref = f", line {evidence.raw_line_number}" if evidence.raw_line_number else ""
            context = f" (under {evidence.raw_context})" if evidence.raw_context else ""
            label = "Add it here" if evidence.proof_status == "insertion_point" else "Config proof"
            chain = "".join(
                f"\n  \u2192 line {step.line_number}: {step.snippet} ({step.note})" if step.line_number
                else f"\n  \u2192 vendor predefined: {step.note}"
                for step in evidence.proof_chain
            )
            return f"{label}{line_ref}: {evidence.raw_snippet}{context}{chain}"
        if evidence.proof_status == "absent_from_export":
            return "Not configured in the export."
        if evidence.proof_status == "derived":
            return "Computed across several statements."
        if evidence.proof_status == "usage_export":
            return "From the rule-usage (hit-count) export."
        return ""

    def _docx_finding_group(self, document: Document, group: dict, result: ReviewResult) -> None:
        document.add_heading(group["title"], level=3)
        meta = document.add_paragraph()
        severity = meta.add_run(group["severity"].upper())
        severity.bold = True
        severity.font.color.rgb = self.SEVERITY_COLOURS.get(group["severity"], RGBColor(95, 107, 122))
        status = group["status"].replace("_", " ").title()
        if group.get("state"):
            status += f" ({group['state'].replace('_', ' ')})"
        details = [group["rule_id"]]
        if group["band_label"]:
            details.append(f"Priority {group['band_label']}")
        details.append(
            f"{group['count']} instance{'s' if group['count'] != 1 else ''} across "
            f"{group['target_count']} target{'s' if group['target_count'] != 1 else ''}"
        )
        details.append(status)
        meta_run = meta.add_run("  \u00b7  " + "  \u00b7  ".join(details))
        meta_run.font.size = Pt(9)
        meta_run.font.color.rgb = RGBColor(95, 107, 122)
        if group.get("assessor_comment"):
            comment = document.add_paragraph()
            comment.add_run("Assessor comment: ").bold = True
            comment.add_run(self._docx_text(group["assessor_comment"])).italic = True
            self._docx_label(document, "Description")
        document.add_paragraph(self._docx_text(group["description"]))

        if group["pocs"]:
            self._docx_label(document, "Proof of concept")
            for poc in group["pocs"]:
                caption = document.add_paragraph()
                caption.paragraph_format.space_after = Pt(2)
                caption.paragraph_format.keep_with_next = True
                figure = caption.add_run(f"Figure {poc['figure']}")
                figure.bold = True
                figure.font.size = Pt(9)
                where = f" \u2014 {poc['target']} configuration export"
                if poc["first"]:
                    where += f", lines {poc['first']}\u2013{poc['last']}"
                if poc["line"]:
                    where += f" \u00b7 finding on line {poc['line']}"
                if poc["detail"]:
                    where += f"\n{poc['detail']}"
                caption_run = caption.add_run(self._docx_text(where))
                caption_run.font.size = Pt(9)
                image = render_excerpt(poc["lines"], poc["snippet"], poc["line"])
                width_px = int.from_bytes(image[16:20], "big")
                width = min(Mm(165), Inches(width_px / 2 / 96))
                document.add_picture(BytesIO(image), width=width)
                for step in [step for step in poc.get("chain", []) if step["line"]]:
                    caption = document.add_paragraph()
                    step_run = caption.add_run(self._docx_text(f"\u2192 Line {step['line']}: {step['note']}"))
                    step_run.italic = True
                    step_run.font.size = Pt(9)
                    step_image = render_excerpt(step["lines"], step["snippet"], step["line"])
                    step_px = int.from_bytes(step_image[16:20], "big")
                    document.add_picture(BytesIO(step_image), width=min(Mm(165), Inches(step_px / 2 / 96)))
                if not poc["lines"] and poc["context"]:
                    note = document.add_paragraph(self._docx_text(f"Read from {poc['context']}."))
                    note.runs[0].font.size = Pt(8.5)
                self._docx_explanation(document, poc.get("explanation"))
            if group["count"] > len(group["pocs"]):
                note = document.add_paragraph(
                    f"{len(group['pocs'])} of {group['count']} instances shown, the most exposed first. "
                    "Every instance's own line is quoted in the affected-targets table below."
                )
                note.runs[0].font.size = Pt(8.5)

        if group["impact"]:
            self._docx_label(document, "Impact")
            document.add_paragraph(self._docx_text(group["impact"]))
        if group["recommendation"]:
            self._docx_label(document, "Recommendation")
            document.add_paragraph(self._docx_text(group["recommendation"]))
        for flow in group.get("flow_notes", []):
            note = document.add_paragraph(self._docx_text(
                f"Network-flow test case {flow['id']}"
                + (f" (Nipper: {flow['nipper_issue']})" if flow["nipper_issue"] else "")
                + f" is the same condition and matched {flow['matched']} rule{'s' if flow['matched'] != 1 else ''}."
            ))
            note.runs[0].font.size = Pt(9)
        validation = group.get("validation")
        if validation:
            self._docx_label(document, "How to validate")
            if validation.get("why_manual"):
                document.add_paragraph(self._docx_text(f"Why the export cannot settle this: {validation['why_manual']}"))
            for step in validation["instructions"]:
                document.add_paragraph(self._docx_text(step), style="List Number")
            if validation.get("commands"):
                document.add_paragraph("Commands that answer it:")
                for command in validation["commands"]:
                    document.add_paragraph(self._docx_text(command), style="List Bullet")
            if validation.get("evidence_required"):
                document.add_paragraph("Evidence required:")
                for item in validation["evidence_required"]:
                    document.add_paragraph(self._docx_text(item), style="List Bullet")
            self._add_table(
                document,
                ["Outcome", "Criteria"],
                [("Pass", validation["pass_criteria"]), ("Fail", validation["fail_criteria"])],
                [1200, 8160],
            )
            self._add_table(
                document,
                ["Tracker ID", "Target", "Status"],
                [
                    (
                        task.id,
                        " / ".join(filter(None, [task.device_name, task.context_name])) or "Configuration scope",
                        task.status.replace("_", " ").title(),
                    )
                    for task in validation["tasks"]
                ],
                [3600, 3400, 2360],
            )
        guide = group["remediation_commands"]
        if guide:
            self._docx_label(document, "How the change is made on this platform")
            document.add_paragraph(self._docx_text(guide[0]))
            for line in guide[1]:
                paragraph = document.add_paragraph(self._docx_text(line))
                paragraph.paragraph_format.left_indent = Pt(18)
                paragraph.paragraph_format.space_after = Pt(0)
                for run in paragraph.runs:
                    run.font.name = "Consolas"
                    run.font.size = Pt(8.5)
            document.add_paragraph()

        if not group["instances"]:
            return
        self._docx_label(document, "Affected targets and evidence")
        rows = []
        for index, instance in enumerate(group["instances"], start=1):
            evidence_text = []
            for evidence in instance["evidence"]:
                proof = self._docx_proof_text(evidence)
                evidence_text.append(evidence.detail + (f"\n{proof}" if proof else ""))
            if instance["rule_advice"]:
                evidence_text.append(f"What to do for this rule: {instance['rule_advice']}")
            relation = instance["relation"]
            if relation is not None:
                evidence_text.append(f"Verdict: {relation.verdict}")
            target = instance["target"] + (f"\n{instance['detail']}" if instance["detail"] else "")
            rows.append((str(index), target, instance["location"], "\n".join(evidence_text)))
        self._add_table(document, ["#", "Target", "Location", "Evidence"], rows, [500, 2300, 1900, 4660])
        if group["omitted"]:
            self._add_callout(
                document,
                f"{group['shown']} of {group['count']} affected targets are listed, the most exposed "
                f"first. The remaining {group['omitted']} are the same condition on other targets with "
                "the same remediation, and are counted in every total in this report. Every affected "
                "target is listed in the Action tracker workbook.",
            )
        if group["frameworks"]:
            paragraph = document.add_paragraph()
            label = paragraph.add_run("Maps to: ")
            label.bold = True
            paragraph.add_run(self._docx_text(group["frameworks"]))
        references = self._unique_references(group["references"])
        if references:
            paragraph = document.add_paragraph()
            label = paragraph.add_run("References: ")
            label.bold = True
            paragraph.add_run(self._docx_text("; ".join(
                f"{ref.title} ({ref.url})" if ref.url else ref.title for ref in references
            )))

    @staticmethod
    def _unique_references(references: list) -> list:
        seen: set[tuple] = set()
        unique = []
        for ref in references:
            key = (ref.title, ref.url)
            if key not in seen:
                seen.add(key)
                unique.append(ref)
        return unique

    def _docx_label(self, document: Document, text: str) -> None:
        paragraph = document.add_paragraph()
        paragraph.paragraph_format.space_before = Pt(6)
        paragraph.paragraph_format.space_after = Pt(2)
        paragraph.paragraph_format.keep_with_next = True
        run = paragraph.add_run(text)
        run.bold = True
        run.font.color.rgb = RGBColor(30, 58, 138)

    SEVERITY_COLOURS = {
        "critical": RGBColor(127, 29, 29),
        "high": RGBColor(185, 28, 28),
        "medium": RGBColor(180, 83, 9),
        "low": RGBColor(29, 78, 216),
        "info": RGBColor(95, 107, 122),
    }

    @staticmethod
    def _add_field(paragraph, instruction: str) -> None:
        """A Word field, so the page number is computed when the file opens."""
        run = paragraph.add_run()
        run.font.size = Pt(8)
        run.font.color.rgb = RGBColor(95, 107, 122)
        begin = OxmlElement("w:fldChar")
        begin.set(qn("w:fldCharType"), "begin")
        instr = OxmlElement("w:instrText")
        instr.set(qn("xml:space"), "preserve")
        instr.text = f" {instruction} "
        end = OxmlElement("w:fldChar")
        end.set(qn("w:fldCharType"), "end")
        run._r.append(begin)
        run._r.append(instr)
        run._r.append(end)

    def _add_key_value_table(self, document: Document, rows: list[tuple[str, str]]) -> None:
        self._add_table(document, ["Field", "Value"], rows, [2200, 7160])

    def _add_conventions_table(self, document: Document) -> None:
        """"How to Read This Report": the conventions table, with its bold terms."""
        self._add_table(document, ["Convention", "Description"], [(label, "") for label, _ in outline.CONVENTIONS], [2200, 7160])
        table = document.tables[-1]
        for row, (_, text) in zip(table.rows[1:], outline.CONVENTIONS, strict=True):
            paragraph = row.cells[1].paragraphs[0]
            # After _add_table's cell formatting, which sets every run non-bold.
            self._write_runs(paragraph, outline.docx_runs(text), size=Pt(9))

    def _add_outline_text(self, document: Document, key: str, callout: bool = False, style=None, **values) -> None:
        """A fixed passage from ``report_outline``, with its bold/italic runs."""
        pieces = outline.docx_runs(key, **values)
        if callout:
            self._add_callout(document, "", pieces=pieces)
            return
        paragraph = document.add_paragraph(style=style)
        self._write_runs(paragraph, pieces)

    @staticmethod
    def _write_runs(paragraph, pieces, size=None) -> None:
        for words, bold, italic in pieces:
            run = paragraph.add_run(words)
            run.bold = bold or None
            run.italic = italic or None
            if size is not None:
                run.font.size = size

    def _add_callout(self, document: Document, text: str, pieces=None) -> None:
        table = document.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        table.autofit = False
        self._set_table_widths(table, [9360])
        cell = table.rows[0].cells[0]
        cell.text = ""
        paragraph = cell.paragraphs[0]
        paragraph.paragraph_format.space_after = Pt(0)
        self._write_runs(paragraph, pieces or [(text, False, False)], size=Pt(10))
        self._shade_cell(cell, "F3F7FF")
        self._set_cell_margins(cell, top=120, bottom=120, start=160, end=160)
        document.add_paragraph()

    def _docx_not_understood(self, document, data: dict) -> None:
        if not data.get("measured"):
            return
        document.add_heading("Configuration the tool did not read", level=3)
        document.add_paragraph(self._not_understood_text(data))
        if data["rows"]:
            self._add_table(
                document,
                ["Statement", "Where", "Lines", "Example", "Status"],
                [
                    [row["statement"], row["block"], f"{row['lines']} (line {row['first_lines']})", row["example"],
                     row["status"] + (f": {row['note']}" if row["note"] else "")]
                    for row in data["rows"]
                ],
                [1900, 1500, 1500, 2860, 1600],
            )
        if data["more"]:
            document.add_paragraph(f"{data['more']} more kinds of statement are listed in the review.")

    @staticmethod
    def _not_understood_text(data: dict) -> str:
        text = (
            f"The tool read {data['read']:,} of the {data['total']:,} configuration lines ({data['share']}%). "
            f"{data['not_read']:,} lines, of {data['kinds']} kinds of statement, are not read by any part of the "
            "tool, so no finding in this report can come from them. Each kind was tested by removing it and "
            "reading the configuration again: what the tool knew about the device did not change."
        )
        if data["dismissed"]:
            text += (
                f" {data['dismissed']} of these kinds ({data['dismissed_lines']:,} lines) were reviewed by an "
                "assessor and marked not security relevant; they are not listed."
            )
        if data["rows"]:
            text += " The rest are listed below; any that could weaken the device should be reviewed by hand."
        if data.get("note"):
            text += " " + data["note"]
        return text

    def _add_table(
        self,
        document: Document,
        headers: list[str],
        rows: list[tuple],
        widths: list[int],
    ) -> None:
        table = document.add_table(rows=1, cols=len(headers))
        table.style = "Table Grid"
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        table.autofit = False
        self._set_table_widths(table, widths)
        header_cells = table.rows[0].cells
        for index, header in enumerate(headers):
            header_cells[index].text = self._docx_text(header)
            self._format_cell(header_cells[index], bold=True, fill="E8EEF5")
        # The findings tables run to hundreds of rows; without this the header
        # appears once and every page after the first is unlabelled columns.
        self._repeat_header_row(table.rows[0])
        for row_values in rows:
            row = table.add_row().cells
            for index, value in enumerate(row_values):
                row[index].text = self._docx_text(value)
                self._format_cell(row[index], bold=False)
        document.add_paragraph()

    @staticmethod
    def _join_capped(
        values, limit: int = 8, separator: str = ", ", empty: str = "", flatten: bool = False
    ) -> str:
        """Join a list for a table cell, stating what was left out.

        The reachability table joined every resolved destination, which put a
        **6,336-character** cell into the Word report -- one cell that fills
        more than a page. The count is what the reader needs; the sample only
        has to show its shape.
        """
        values = [str(value) for value in values if str(value).strip()]
        if flatten:
            # One element can be a whole expanded group, so capping the list at
            # eight still left a 6,112-character cell: eight *objects*, one of
            # which carried 400 addresses.
            values = flatten_address_values(values)
        if not values:
            return empty
        shown = separator.join(values[:limit])
        if len(values) > limit:
            shown += f"{separator}and {len(values) - limit} more"
        return shown

    @staticmethod
    def _repeat_header_row(row) -> None:
        """Mark a row as a header Word repeats at the top of each page."""
        properties = row._tr.get_or_add_trPr()
        header = OxmlElement("w:tblHeader")
        header.set(qn("w:val"), "true")
        properties.append(header)

    #: Control characters Word's XML cannot carry.  A terminal capture keeps the
    #: backspaces a pager wrote (``--More--`` followed by ``\x08``), and a
    #: config-proof line quoting one of them made the whole DOCX export fail
    #: with "All strings must be XML compatible" on a real Cisco IOS export.
    _XML_UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

    def _docx_text(self, value: object) -> str:
        return self._XML_UNSAFE.sub("", str(value))

    def _format_cell(self, cell, bold: bool = False, fill: str | None = None) -> None:
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        if fill:
            self._shade_cell(cell, fill)
        self._set_cell_margins(cell, top=90, bottom=90, start=120, end=120)
        for paragraph in cell.paragraphs:
            paragraph.paragraph_format.space_after = Pt(0)
            paragraph.paragraph_format.line_spacing = 1.1
            for run in paragraph.runs:
                run.font.name = "Calibri"
                run.font.size = Pt(9)
                run.font.bold = bold
                run.font.color.rgb = RGBColor(32, 33, 36)

    def _set_table_widths(self, table, widths: list[int]) -> None:
        table_element = table._tbl
        table_pr = table_element.tblPr
        table_width = table_pr.find(qn("w:tblW"))
        if table_width is None:
            table_width = OxmlElement("w:tblW")
            table_pr.append(table_width)
        table_width.set(qn("w:type"), "dxa")
        table_width.set(qn("w:w"), str(sum(widths)))
        for row in table.rows:
            for index, width in enumerate(widths):
                cell = row.cells[index]
                cell.width = Inches(width / 1440)
                tc_pr = cell._tc.get_or_add_tcPr()
                existing_width = tc_pr.find(qn("w:tcW"))
                if existing_width is not None:
                    tc_pr.remove(existing_width)
                tc_pr.append(self._width_element(width))
        grid = table_element.tblGrid
        if grid is None:
            grid = OxmlElement("w:tblGrid")
            table_element.insert(1, grid)
        for child in list(grid):
            grid.remove(child)
        for width in widths:
            grid_col = OxmlElement("w:gridCol")
            grid_col.set(qn("w:w"), str(width))
            grid.append(grid_col)

    def _width_element(self, width: int):
        cell_width = OxmlElement("w:tcW")
        cell_width.set(qn("w:w"), str(width))
        cell_width.set(qn("w:type"), "dxa")
        return cell_width

    def _shade_cell(self, cell, fill: str) -> None:
        shading = OxmlElement("w:shd")
        shading.set(qn("w:fill"), fill)
        cell._tc.get_or_add_tcPr().append(shading)

    def _set_cell_margins(self, cell, top: int, bottom: int, start: int, end: int) -> None:
        tc_pr = cell._tc.get_or_add_tcPr()
        margins = tc_pr.first_child_found_in("w:tcMar")
        if margins is None:
            margins = OxmlElement("w:tcMar")
            tc_pr.append(margins)
        for margin_name, margin_value in {
            "top": top,
            "bottom": bottom,
            "start": start,
            "end": end,
        }.items():
            node = margins.find(qn(f"w:{margin_name}"))
            if node is None:
                node = OxmlElement(f"w:{margin_name}")
                margins.append(node)
            node.set(qn("w:w"), str(margin_value))
            node.set(qn("w:type"), "dxa")

    def _report_data(self, result: ReviewResult) -> dict:
        data = self._report_sections(result)
        data.update(self._vulnerability_tables(result, data))
        data["contents"] = self._contents(result, data)
        return data

    def _contents(self, result: ReviewResult, data: dict) -> list[dict]:
        """The Contents table: every section with what it covers and how many items it holds."""
        items = {
            "scope": len(result.inventory_contexts),
            "risk": f"{data['risk_summary']['bands'].get('P1', 0)} P1",
            "technical-findings": len(data["confirmed_groups"]),
            "manual-validation": len(data["manual_groups"]),
            "custom-checklist": len(result.custom_checks),
            "compliance": len(data["requirement_sections"]),
        }
        return [
            {"key": key, "title": section.title, "covers": section.covers, "items": items.get(key, "–")}
            for key, section in outline.SECTIONS.items()
        ]

    #: The finding a network-flow test case restates. The test cases follow
    #: Nipper's Filter Rules family and several are the same condition as a
    #: finding; those are stated inside the finding rather than listed twice.
    FLOW_EQUIVALENTS = {
        "FRR-FLOW-001": ("FRR-POLICY-006",),
        "FRR-FLOW-002": ("FRR-POLICY-007",),
        "FRR-FLOW-003": ("FRR-POLICY-016",),
        "FRR-FLOW-004": ("FRR-POLICY-001",),
        "FRR-FLOW-005": ("FRR-POLICY-017",),
        "FRR-FLOW-006": ("FRR-POLICY-018",),
        "FRR-FLOW-009": ("FRR-POLICY-008",),
        # A rule on service ALL permits every protocol; the findings report it
        # once, under the permit-any-service control.
        "FRR-FLOW-010": ("FRR-POLICY-015", "FRR-POLICY-008"),
        "FRR-FLOW-011": ("FRR-POLICY-023",),
        "FRR-FLOW-014": ("FRR-POLICY-009",),
        "FRR-FLOW-017": ("FRR-POLICY-014",),
    }

    def _vulnerability_tables(self, result: ReviewResult, data: dict) -> dict:
        """The report's three vulnerability lists: confirmed, manual, compliance.

        The same vulnerability used to be listed in up to six tables -- the
        testcase results, the remediation roadmap, the findings table (which
        also carried every manual item), the action tracker, the network-flow
        test cases and the conflict and reachability sections. Each is now in
        exactly one place.
        """
        groups = data["finding_groups"]
        fixes = {item.finding_id: item.fix for item in result.risk_summary.priorities}
        by_rule = {group["rule_id"]: group for group in groups}
        for group in groups:
            group["fix"] = fixes.get(group["rule_id"], "")
            group["flow_notes"] = []
        confirmed = [group for group in groups if group["status"] == "confirmed"]
        manual = [group for group in groups if group["status"] == "manual_validation"]
        observations = [
            group for group in groups if group["status"] not in {"confirmed", "manual_validation"}
        ]
        for row in data["flow_assessment"]["failed"]:
            # Failing only on rules whose service is unrestricted: those rules
            # are the permit-any-service vulnerability, already reported.
            if not row["matches"]:
                continue
            same = next(
                (by_rule[rule] for rule in self.FLOW_EQUIVALENTS.get(row["id"], ()) if rule in by_rule),
                None,
            )
            if same is not None:
                same["flow_notes"].append(row)
            else:
                confirmed.append(self._flow_group(row))
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        confirmed.sort(
            key=lambda item: (
                0 if item["actionable"] else 1,
                order.get(item["severity"], 9),
                -(item["band_score"] if item["band_score"] is not None else -1),
                -item["count"],
                item["title"],
            )
        )
        validations = {group["rule_id"]: group for group in data["validation_groups"]}
        for group in manual:
            group["validation"] = validations.pop(group["rule_id"], None)
        # A tracker item raised from a finding filed elsewhere still has to be
        # done; it is listed with its instructions alone.
        for validation in validations.values():
            manual.append(self._validation_only_group(validation))
        figure = 0
        for group in [*confirmed, *manual]:
            for poc in group["pocs"]:
                figure += 1
                poc["figure"] = figure
        return {"confirmed_groups": confirmed, "manual_groups": manual, "observation_groups": observations}

    def _flow_group(self, row: dict) -> dict:
        """A failed network-flow test case no finding covers, as a vulnerability."""
        instances = []
        for match in row["matches"][: self.MAX_RENDERED_INSTANCES]:
            evidence = Evidence(
                location=match.rulebase_name or "default",
                detail=match.detail,
                raw_line_number=match.raw_line_number,
                raw_snippet=match.raw_snippet,
                rule_start_line=match.rule_start_line,
                rule_end_line=match.rule_end_line,
                raw_excerpt=match.raw_excerpt,
                proof_status="rule_declaration" if match.raw_line_number else "derived",
            )
            instances.append(
                {
                    "target": row["scope"],
                    "detail": f"{match.policy_name} {rule_ref(match.position, match.sequence) or ''}".strip(),
                    "severity": row["severity"].lower(),
                    "status": "confirmed",
                    "location": match.rulebase_name or "default",
                    "band": "",
                    "score": None,
                    "exposure": "",
                    "evidence": [evidence],
                    "relation": None,
                    "rule_advice": None,
                    "observation": None,
                }
            )
        severity = row["severity"].lower()
        return {
            "rule_id": row["id"],
            "anchor": row["anchor"],
            "title": row["title"],
            "severity": severity,
            # The test case's question is what the assessor asked of the
            # rulebase: shown as the assessor comment, while the description
            # states what was found.
            "assessor_comment": row["question"] if row["statement"] else "",
            "description": f"{row['statement'] or row['question']} {row['rationale']}".strip(),
            "impact": row["impact"],
            "recommendation": row["remediation"],
            "remediation_commands": None,
            "compliance": [],
            "references": [],
            "statuses": {"confirmed"},
            "status": "confirmed",
            "targets": {row["scope"]},
            "target_count": 1,
            "target_summary": row["scope"],
            "instances": instances,
            "count": row["matched"],
            "shown": len(instances),
            "omitted": max(0, row["matched"] - len(instances)),
            "band": None,
            "band_score": None,
            "band_label": "",
            "collapse": row["matched"] > 5,
            "frameworks": f"Nipper: {row['nipper_issue']}" if row["nipper_issue"] else "",
            "actionable": severity in self.ACTIONABLE_SEVERITIES,
            "pocs": self._proofs_of_concept(instances),
            "fix": "",
            "flow_notes": [],
        }

    def _validation_only_group(self, validation: dict) -> dict:
        return {
            "rule_id": validation["rule_id"],
            "anchor": validation["anchor"],
            "title": validation["title"],
            "severity": "info",
            "description": validation.get("why_manual") or "",
            "impact": "",
            "recommendation": "",
            "remediation_commands": None,
            "compliance": [],
            "references": [],
            "status": "manual_validation",
            "target_summary": ", ".join(sorted({t.device_name or "Unknown" for t in validation["tasks"]})),
            "target_count": len({t.device_name for t in validation["tasks"]}),
            "instances": [],
            "count": validation["count"],
            "shown": 0,
            "omitted": 0,
            "band": None,
            "band_score": None,
            "band_label": "",
            "collapse": True,
            "frameworks": "",
            "actionable": False,
            "pocs": [],
            "fix": "",
            "flow_notes": [],
            "validation": validation,
        }

    def _report_sections(self, result: ReviewResult) -> dict:
        sorted_findings = sorted(
            result.findings,
            # Severity first, so the document still reads worst-condition
            # first, then the priority score -- which is what separates two
            # instances of one control that differ only in where the export
            # places the rule.  Without it the sections the DOCX keeps, and
            # the compliance samples below, are the first ones written rather
            # than the ones that matter most.
            key=lambda finding: (
                self._severity_rank(finding),
                -(finding.risk.score if finding.risk else 0),
            ),
        )
        finding_by_id = {finding.id: finding for finding in result.findings}
        # A compliance control maps every finding that supports it, and a
        # control that fires per rule maps one per rule: on the 38,771-rule FTD
        # export FRR-LOG-001 alone raised 38,753, and every framework mapping it
        # restated the whole list.  Each section therefore carries a bounded,
        # worst-first sample plus the true total, and both renderers say how
        # many they are showing.
        requirement_sections = []
        for control in result.compliance_summary.controls:
            mapped = [
                finding_by_id[finding_id]
                for finding_id in control.finding_ids
                if finding_id in finding_by_id
            ]
            mapped.sort(
                key=lambda finding: (
                    self._SEVERITY_ORDER.get(finding.severity.value, 9),
                    -(finding.risk.score if finding.risk else 0),
                )
            )
            shown = mapped[: self.MAX_RENDERED_INSTANCES]
            titles = []
            for finding in shown:
                name = finding.title.split(":")[0].strip()
                if name not in titles:
                    titles.append(name)
            requirement_sections.append(
                {
                    "control": control,
                    "findings": shown,
                    "total": len(mapped),
                    "omitted": len(mapped) - len(shown),
                    # The findings are listed once, above; here they are named
                    # so a reader can see which ones answer this requirement.
                    "finding_titles": "; ".join(titles[:6])
                    + (f"; and {len(titles) - 6} more" if len(titles) > 6 else ""),
                }
            )
        # Four buckets, not three. Collapsing `informational` into `manual`
        # described an observation as something an assessor still has to go and
        # verify, which is a different instruction to the reader.
        compliance_status_counts = {"pass": 0, "fail": 0, "investigate": 0, "informational": 0}
        for control in result.compliance_summary.controls:
            status = control.status
            key = status if status in compliance_status_counts else "investigate"
            if status == "manual":
                key = "investigate"
            compliance_status_counts[key] += 1
        # The summary must count the controls the report goes on to list.
        # Counting mapped compliance controls here instead put "Manual 0"
        # directly above a Testcase Results table holding six MANUAL rows, and
        # "Failed controls 12" above twenty-one failed testcases.
        testcase_rows = self._testcase_rows(result)
        status_counts = {"fail": 0, "pass": 0, "investigate": 0, "info": 0}
        for row in testcase_rows:
            key = {"FAIL": "fail", "PASS": "pass", "MANUAL": "investigate"}.get(row["result"], "info")
            status_counts[key] += 1
        return {
            "device_count": len(result.inventory_contexts) or 1,
            "severity_counts": {
                severity: len([item for item in result.findings if item.severity.value == severity])
                for severity in ["critical", "high", "medium", "low", "info"]
            },
            "status_counts": status_counts,
            "compliance_status_counts": compliance_status_counts,
            # Counting "not passed" as failed turned a row whose control mapping
            # is unsettled, and a test case nothing here checks, into failures
            # the review never observed.
            "checklist_counts": _checklist_counts(result.custom_checks),
            "requirement_sections": requirement_sections,
            "compliance_frameworks": sorted(
                Counter(section["control"].framework for section in requirement_sections).items()
            ),
            "sorted_findings": sorted_findings,
            "overall_risk": self._overall_risk(result),
            "executive_summary": self._executive_summary(result),
            "finding_groups": self._finding_groups(sorted_findings, result.vendor, result),
            "validation_groups": self._validation_groups(result.manual_validation_tasks),
            "conflict_groups": self._conflict_groups(result.policy_conflict_summary),
            "reachability_groups": self._reachability_groups(result.reachability_summary),
            "testcase_rows": testcase_rows,
            "flow_assessment": self._flow_assessment_data(result),
            "not_understood": self._not_understood_data(result),
            "rule_usage": rule_usage_line(result),
            "device_finding_rows": self._device_finding_rows(result),
            "remediation_rows": self._remediation_rows(result, sorted_findings),
            "risk_summary": self._risk_rows(result),
        }

    def _remediation_rows(self, result: ReviewResult, sorted_findings: list) -> list[dict]:
        """The roadmap, ordered by risk rather than by severity alone.

        Ordering by severity listed twelve instances of whichever control fired
        most, all rated identically, which is a list of work rather than a plan.
        Risk orders by the control's severity weighted by where the export
        places the subject, one row per control, so the first row is the thing
        to do first.
        """
        recommendations = {}
        for finding in sorted_findings:
            match = self.RULE_ID.search(finding.id)
            recommendations.setdefault(match.group(0) if match else finding.id, finding.recommendation)
        rows = []
        for item in result.risk_summary.priorities:
            if item.band == "P4":
                continue
            scope = f"{item.instances_at_band} of {item.instances}" if item.instances > 1 else "1"
            rows.append(
                {
                    "title": item.title,
                    "band": item.band,
                    "severity": item.severity.upper(),
                    "exposure": item.exposure if item.exposure != "undetermined" else "not established",
                    "direction": item.exposure_direction,
                    "fix": item.fix,
                    "scope": scope,
                    "recommendation": recommendations.get(item.finding_id, ""),
                }
            )
        return rows[:12]

    def _risk_rows(self, result: ReviewResult) -> dict:
        summary = result.risk_summary
        return {
            "bands": summary.band_counts,
            "exposure": summary.exposure_counts,
            "matrix": [
                {"severity": cell.severity, "ease": cell.ease, "count": cell.count}
                for cell in summary.matrix
            ],
            "basis": summary.basis,
            "has_data": bool(summary.band_counts),
        }

    # A control id is not always digit-suffixed: FRR-VULN-NO-ADVISORY-DATA,
    # FRR-VULN-VERSION-MISSING and FRR-CANDIDATE are not. Requiring \d+ made
    # those three fall back to the per-instance title, so every instance became
    # its own group -- six identical "Firmware was not checked" cards on one
    # FortiGate. ':' is excluded from the class, so a finding id still yields
    # its control and stops before the context suffix.
    RULE_ID = re.compile(r"FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*")

    def _policy_observation(self, result: ReviewResult, finding) -> dict | None:
        """The observation the review recorded for this finding's subject.

        Read from the result rather than recomputed here, so the report, the
        web UI and the API all show the same thing.
        """
        if not finding.evidence:
            return None
        observation = observation_for(finding.evidence[0].location, result.observations)
        if observation is None:
            return None
        return {
            "subject": f"{observation.subject_kind}: {observation.subject_name}",
            "rows": [(row.label, row.value) for row in observation.rows],
        }

    def _device_finding_rows(self, result: ReviewResult) -> list[dict]:
        """One row per audited device or context: how many findings, and how bad.

        A multi-VDOM export reviews five targets and the reader needs to know
        which of them carries the risk. Without this the only per-device figure
        in the report is buried in each control's target list, so a chassis with
        19 findings and a VDOM with 3 read the same at a glance.

        Distinct controls are counted alongside instances for the same reason
        the summary does: a control firing on 60 rules is one problem to fix,
        not 60.
        """
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        rows: dict[str, dict] = {}
        for context in result.inventory_contexts:
            key = f"{context.device_name or ''}\x00{context.context_name or ''}"
            rows[key] = {
                "device": context.device_type or context.vendor,
                "name": context.device_name or context.system_settings.hostname or unnamed_target(context.vendor),
                "context": context.context_name or "Default",
                "kind": "Virtual" if context.is_virtual else "Physical",
                "rules": len(context.security_policies),
                "controls": set(),
                "instances": 0,
                "highest": None,
                "statuses": set(),
            }
        for finding in result.findings:
            key = f"{finding.device_name or ''}\x00{finding.context_name or ''}"
            row = rows.get(key)
            if row is None:
                continue
            row["controls"].add(self._rule_id(finding.id))
            row["instances"] += 1
            row["statuses"].add(finding.assessment_status)
            severity = finding.severity.value
            # An informational finding records a dormant or contextual
            # observation, so it must not set a device's headline rating.
            if finding.assessment_status == "confirmed" and (
                row["highest"] is None or order[severity] < order[row["highest"]]
            ):
                row["highest"] = severity
        output = []
        for row in rows.values():
            row["controls"] = len(row["controls"])
            row["highest"] = (row["highest"] or "none").title()
            row["manual"] = "manual_validation" in row["statuses"]
            output.append(row)
        output.sort(key=lambda item: (order.get(item["highest"].lower(), 9), -item["controls"]))
        return output

    #: Kinds of statement listed in the report; the rest are counted.
    NOT_UNDERSTOOD_LISTED = 40

    def _not_understood_data(self, result: ReviewResult) -> dict:
        """Statements no part of the tool read, with the assessors' latest decisions.

        Kinds an assessor marked "not security relevant" are counted, not
        listed: the report names what may matter and was not assessed.
        """
        understanding = getattr(result, "config_understanding", None)
        if understanding is None or not understanding.measured:
            return {"measured": False}
        try:
            from frr.application.config_understanding import LearnedVocabulary

            decisions = LearnedVocabulary().decisions(result.vendor)
        except OSError:
            decisions = {}
        rows, dismissed, dismissed_lines = [], 0, 0
        for family in understanding.families:
            if family.status != "not_understood":
                continue
            decision = decisions.get(family.key, {}).get("decision", family.decision)
            note = decisions.get(family.key, {}).get("note", family.decision_note)
            if decision == "not_relevant":
                dismissed += 1
                dismissed_lines += family.line_count
                continue
            rows.append(
                {
                    "statement": family.signature,
                    "block": family.block or "Top level",
                    "lines": family.line_count,
                    "first_lines": ", ".join(str(line) for line in family.lines[:6])
                    + (" ..." if family.line_count > 6 else ""),
                    "example": family.samples[0] if family.samples else "",
                    "status": "Needs a check" if decision == "needs_check" else "Not yet reviewed",
                    "note": note,
                }
            )
        rows.sort(key=lambda row: (row["status"] != "Needs a check", -row["lines"], row["statement"]))
        total = understanding.statement_lines or 0
        read = understanding.understood_lines or 0
        return {
            "measured": True,
            "total": total,
            "read": read,
            "share": round(100 * read / total) if total else 0,
            "not_read": understanding.not_understood_lines,
            "kinds": len(rows) + dismissed,
            "rows": rows[: self.NOT_UNDERSTOOD_LISTED],
            "more": max(0, len(rows) - self.NOT_UNDERSTOOD_LISTED),
            "dismissed": dismissed,
            "dismissed_lines": dismissed_lines,
            "note": understanding.note,
        }

    def _flow_assessment_data(self, result: ReviewResult) -> dict:
        """Split the flow test cases into failed, passed and not-assessed lists.

        Both lists are carried into the report on purpose: the passed list is
        what tells a reader which flow conditions were actually asked about, so
        a control that found nothing reads as a result rather than an omission.
        """
        summary = result.flow_assessment
        scopes = list(dict.fromkeys((item.device_name, item.context_name) for item in summary.results))
        rows = {"failed": [], "passed": [], "not_assessed": []}
        for item in summary.results:
            # A per-device suffix keeps the anchor unique when the same test
            # case is reported for several VDOMs or contexts.
            suffix = "" if len(scopes) < 2 else f"-{scopes.index((item.device_name, item.context_name))}"
            # A single-context device names itself as its context too.
            scope = " / ".join(dict.fromkeys(filter(None, [item.device_name, item.context_name]))) or "Configuration scope"
            row = {
                "id": item.id,
                "title": item.title,
                "question": item.question,
                "statement": item.statement,
                "impact": item.impact,
                "nipper_issue": item.nipper_issue,
                "category": item.category,
                "severity": item.severity.value.upper(),
                "status": item.status,
                "scope": scope,
                "evaluated": item.evaluated_rules,
                "matched": item.matched_rules,
                "implied": item.implied_rules,
                "rationale": item.rationale,
                "remediation": item.remediation,
                "scope_note": item.scope_note,
                "definition": item.definition,
                "matches": item.matches,
                "truncated": item.truncated_matches,
                "disabled": item.disabled_matches,
                "disabled_rules": item.disabled_rules,
                "anchor": f"flow-{item.id.lower()}{suffix}",
            }
            rows["failed" if item.status == "fail" else "passed" if item.status == "pass" else "not_assessed"].append(row)
        return {
            "counts": {
                "fail": summary.status_counts.get("fail", 0),
                "pass": summary.status_counts.get("pass", 0),
                "not_assessed": summary.status_counts.get("not_assessed", 0),
                # Failed only because some rule allows every service: no rule
                # names this traffic, so it has no section of its own and is
                # fixed by the "any service / any IP protocol" finding.
                "implied_only": sum(
                    1 for item in summary.results
                    if item.status == "fail" and not item.matched_rules and item.implied_rules
                ),
            },
            "evaluated_rule_count": summary.evaluated_rule_count,
            "excluded_disabled_rule_count": summary.excluded_disabled_rule_count,
            "test_case_count": summary.test_case_count,
            "results": summary.results,
            **rows,
        }

    def _rule_id(self, finding_id: str) -> str:
        match = self.RULE_ID.search(finding_id or "")
        return match.group(0) if match else (finding_id or "unknown")

    def _finding_groups(self, findings: list, vendor: str = "", result: ReviewResult | None = None) -> list[dict]:
        """Collapse repeated instances of one control into a single section.

        A control that fires on many policies produced one full section per
        instance: 88 near-identical "Allow policy exposes RDP service" sections
        in a 954 KB report.  Description, impact, recommendation, compliance and
        references are identical across those instances -- only the target and
        its evidence differ.  Each control therefore becomes one section that
        states the issue once and lists every affected target in a table.
        """
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        groups: dict[str, dict] = {}
        for finding in findings:
            rule_id = self._rule_id(finding.id)
            group = groups.get(rule_id)
            if group is None:
                group = {
                    "rule_id": rule_id,
                    "anchor": f"control-{rule_id.lower()}",
                    # A per-instance title carries the offending object's name;
                    # the group heading uses the part shared by every instance.
                    "title": finding.title.split(":")[0].strip(),
                    "severity": finding.severity.value,
                    "description": finding.description,
                    "impact": finding.impact,
                    # A shadow's recommendation is its pair's verdict, which
                    # differs per instance; the group states the general rule.
                    "recommendation": (
                        "Each instance below names the rule that is matched first (A), the rule it "
                        "hides (B), and which of the two to change."
                        if finding.rule_relation
                        else finding.recommendation
                    ),
                    "benchmark_basis": finding.benchmark_basis,
                    "compliance": finding.compliance,
                    "references": self._unique_references(finding.references),
                    "statuses": set(),
                    "targets": set(),
                    "instances": [],
                    # ``None``, not "P4": a review stored before risk rating
                    # carries no risk on any finding, and defaulting to the
                    # lowest band published three HIGH findings as
                    # "housekeeping".
                    "band": None,
                    "band_score": None,
                    "remediation_commands": commands_for(rule_id, vendor),
                }
                groups[rule_id] = group
            if order.get(finding.severity.value, 9) < order.get(group["severity"], 9):
                group["severity"] = finding.severity.value
            if finding.risk and (group["band_score"] is None or finding.risk.score > group["band_score"]):
                group["band_score"] = finding.risk.score
                group["band"] = finding.risk.band
            group["statuses"].add(finding.assessment_status)
            if finding.configuration_state:
                group["state"] = finding.configuration_state
            target = finding.context_name or finding.device_name or unnamed_target(vendor)
            group["targets"].add(target)
            group["instances"].append(
                {
                    "target": target,
                    "detail": finding.title.split(":", 1)[1].strip()
                    if ":" in finding.title
                    else "",
                    "severity": finding.severity.value,
                    "status": finding.assessment_status,
                    "location": self._instance_location(finding),
                    "band": finding.risk.band if finding.risk else "",
                    "score": finding.risk.score if finding.risk else None,
                    "exposure": (
                        finding.risk.exposure
                        if finding.risk and finding.risk.exposure != "undetermined"
                        else ""
                    ),
                    "evidence": finding.evidence,
                    "relation": finding.rule_relation,
                    "rule_advice": finding.rule_advice,
                    "explanation": getattr(finding, "explanation", None),
                    # Resolved after truncation, not here.  ``observation_for``
                    # scans every observation the review recorded, and an export
                    # with one observation per rule makes that scan as long as
                    # the rulebase: doing it per finding is quadratic, and on
                    # the 38,771-rule FTD export it was ~1.6 billion comparisons
                    # for rows that were then thrown away.  Only the instances
                    # the report actually renders need one.
                    "_finding": finding,
                }
            )

        result_groups = []
        for group in groups.values():
            # ``count`` is the true number of affected targets and is computed
            # before any truncation, so the report states the size of the
            # remediation even when it cannot list every row.
            group["count"] = len(group["instances"])
            group["pocs"] = self._proofs_of_concept(group["instances"])
            if group["count"] > self.MAX_RENDERED_INSTANCES:
                group["instances"].sort(key=self._worst_first)
                group["instances"] = group["instances"][: self.MAX_RENDERED_INSTANCES]
            group["shown"] = len(group["instances"])
            group["omitted"] = group["count"] - group["shown"]
            for instance in group["instances"]:
                finding = instance.pop("_finding")
                instance["observation"] = (
                    self._policy_observation(result, finding) if result else None
                )
            group["target_count"] = len(group["targets"])
            group["target_summary"] = ", ".join(sorted(group["targets"])[:4]) + (
                f" and {len(group['targets']) - 4} more" if len(group["targets"]) > 4 else ""
            )
            group["status"] = (
                "confirmed"
                if "confirmed" in group["statuses"]
                else sorted(group["statuses"])[0]
                if group["statuses"]
                else "confirmed"
            )
            # Collapse a long instance list by default; a handful stays open.
            group["collapse"] = group["count"] > 5
            # No band means the review carries no rating at all, which the Risk
            # Priority section states in full. A per-row "not rated" label just
            # repeats it on every line, so the cell is left empty.
            group["band_label"] = group["band"] or ""
            # The frameworks are a property of the finding, so they belong in
            # the row with it.  Restating every finding again under each
            # framework produced 25 sections and 50 tables on one client
            # device, with the same 162 finding rows spread across them.
            group["frameworks"] = ", ".join(
                sorted({f"{item.framework} {item.control}" for item in group["compliance"]})
            )
            # Critical, high and medium are the remediation plan; low and
            # informational are kept for completeness and are not what the
            # engagement is run on.
            group["actionable"] = group["severity"] in self.ACTIONABLE_SEVERITIES
            result_groups.append(group)
        # Risk first, severity second. Sorting by severity alone put 231 equally
        # rated High findings in an arbitrary order and buried the internet-facing
        # ones among the internal ones.
        # Severity block first -- critical/high/medium are what the client acts
        # on, low and informational are kept below them -- then risk within the
        # block.  Sorting on risk alone interleaved housekeeping with the work.
        result_groups.sort(
            key=lambda item: (
                0 if item["actionable"] else 1,
                order.get(item["severity"], 9),
                -(item["band_score"] if item["band_score"] is not None else -1),
                -item["count"],
                item["title"],
            )
        )
        figure = 0
        for group in result_groups:
            for poc in group["pocs"]:
                figure += 1
                poc["figure"] = figure
        return result_groups

    #: Proof-of-concept excerpts drawn per finding. The rest of the instances
    #: keep their quoted line in the evidence table.
    MAX_POCS = 3

    def _proofs_of_concept(self, instances: list[dict]) -> list[dict]:
        """Up to three excerpts that show the finding in the export.

        Worst instance first, and never the same line twice: a control that
        fires on 60 rules is shown on its three most exposed rules, not on
        three views of one block. Different rules are preferred over
        different lines of one rule.
        """
        chosen: list[dict] = []
        seen_lines: set[tuple] = set()
        seen_blocks: set[tuple] = set()
        candidates = []
        for instance in sorted(instances, key=self._worst_first):
            for evidence in instance["evidence"]:
                if not (evidence.raw_excerpt or evidence.raw_snippet):
                    continue
                if evidence.proof_status == "insertion_point":
                    continue
                candidates.append((instance, evidence))
        for prefer_new_block in (True, False):
            for instance, evidence in candidates:
                if len(chosen) >= self.MAX_POCS:
                    return chosen
                device = evidence.device_name or instance["target"]
                line_key = (device, evidence.raw_line_number, evidence.raw_snippet)
                block_key = (device, evidence.rule_start_line or evidence.raw_line_number)
                if line_key in seen_lines or (prefer_new_block and block_key in seen_blocks):
                    continue
                seen_lines.add(line_key)
                seen_blocks.add(block_key)
                # The window around the finding; a block header can sit a
                # thousand lines above it and would make the range meaningless.
                numbers = [line.number for line in evidence.raw_excerpt if line.number and line.role != "header"]
                chosen.append(
                    {
                        "target": instance["target"],
                        "detail": instance["detail"] or evidence.detail,
                        "line": evidence.raw_line_number,
                        "snippet": evidence.raw_snippet,
                        "context": evidence.raw_context,
                        "lines": evidence.raw_excerpt,
                        "first": min(numbers) if numbers else None,
                        "last": max(numbers) if numbers else None,
                        # How the rule's object reaches the port: each link as
                        # its own excerpt, so the figure shows tcp/80 itself.
                        "chain": [
                            {"line": step.line_number, "snippet": step.snippet, "note": step.note, "lines": step.excerpt}
                            for step in evidence.proof_chain
                        ],
                        # The instance in plain words, printed under its figure.
                        "explanation": instance.get("explanation"),
                    }
                )
        return chosen

    def _docx_explanation(self, document, explanation) -> None:
        """The instance's plain-language explanation, under its figure."""
        if not explanation or not explanation.summary:
            return
        clean = lambda text: self._docx_text(text.replace("`", ""))  # noqa: E731
        heading = document.add_paragraph()
        heading.paragraph_format.space_before = Pt(4)
        heading.add_run("Explanation").bold = True
        document.add_paragraph(clean(explanation.summary))
        sections = (
            ("How the configuration shows it", explanation.chain, "List Number"),
            ("Points to note", explanation.notes, "List Bullet"),
        )
        for label, lines, style in sections:
            if not lines:
                continue
            document.add_paragraph().add_run(label).italic = True
            for line in lines:
                try:
                    document.add_paragraph(clean(line), style=style)
                except KeyError:
                    document.add_paragraph(clean(f"- {line}"))
        if explanation.fix_at:
            fix = document.add_paragraph()
            fix.add_run("Where to fix it: ").italic = True
            fix.add_run(clean(explanation.fix_at))

    CONFLICT_LABELS = {
        "full-shadow": (
            "Fully shadowed rules",
            "An earlier rule already matches everything this rule matches, so this "
            "rule never takes effect. These are dead rules and are the actionable case.",
        ),
        "action-conflict": (
            "Opposite-action ordering",
            "An earlier rule takes the opposite decision on traffic this rule also "
            "matches. Where the earlier rule fully controls that traffic the later "
            "rule is overridden; a partial overlap may still be intentional ordering.",
        ),
        "partial-shadow": (
            "Partial overlap, same action",
            "Part of this rule's traffic is already handled by an earlier rule that "
            "takes the same decision. This is rulebase hygiene rather than a security "
            "weakness: on a large rulebase partial overlap is normal.",
        ),
    }

    def _conflict_groups(self, summary) -> list[dict]:
        """Group ordered-comparison results by type, then by affected rule.

        The section rendered one table row per conflicting pair.  A 1,434-rule
        FortiGate produces 1,957 pairs, which is not a table anyone reads.  A
        rule that collides with eleven earlier rules is one problem with that
        rule, so pairs are collapsed onto the later rule and the types are
        separated because they mean very different things.
        """
        by_type: dict[str, dict] = {}
        for conflict in summary.conflicts:
            bucket = by_type.setdefault(
                conflict.conflict_type,
                {
                    "type": conflict.conflict_type,
                    "anchor": f"conflict-{conflict.conflict_type}",
                    "label": self.CONFLICT_LABELS.get(conflict.conflict_type, (conflict.conflict_type, ""))[0],
                    "meaning": self.CONFLICT_LABELS.get(conflict.conflict_type, ("", ""))[1],
                    "pairs": 0,
                    "rules": {},
                },
            )
            bucket["pairs"] += 1
            rule = bucket["rules"].setdefault(
                conflict.later_policy_id,
                {
                    "name": conflict.later_policy_name,
                    "sequence": conflict.later_sequence,
                    "position": conflict.later_position,
                    "action": conflict.later_action,
                    "scope": conflict.scope,
                    "earlier": [],
                    "explanation": conflict.explanation,
                },
            )
            rule["earlier"].append(
                {
                    "name": conflict.earlier_policy_name,
                    "sequence": conflict.earlier_sequence,
                    "position": conflict.earlier_position,
                    "action": conflict.earlier_action,
                }
            )

        groups = []
        # Dead rules first: they are the case an assessor acts on.
        order = {"full-shadow": 0, "action-conflict": 1, "partial-shadow": 2}
        for bucket in by_type.values():
            rules = []
            for rule in bucket["rules"].values():
                shown = rule["earlier"][:3]
                extra = len(rule["earlier"]) - len(shown)
                rule["earlier_summary"] = ", ".join(
                    f"{item['name']} {rule_ref(item.get('position'), item['sequence']) or '#?'} ({item['action']})" for item in shown
                ) + (f" and {extra} more" if extra > 0 else "")
                rule["earlier_count"] = len(rule["earlier"])
                rules.append(rule)
            rules.sort(key=lambda item: (-item["earlier_count"], str(item["name"])))
            bucket["rule_list"] = rules
            bucket["rule_count"] = len(rules)
            bucket["collapse"] = bucket["rule_count"] > 5
            groups.append(bucket)
        groups.sort(key=lambda item: order.get(item["type"], 9))
        return groups

    REACHABILITY_LABELS = {
        "confirmed": (
            "Reachability proven",
            "Configuration evidence links the policy decision to translation, "
            "longest-prefix routing and an extracted egress interface.",
        ),
        "partial": (
            "Reachability not proven",
            "The path could not be completed from the export alone. Each row lists "
            "the specific evidence that is missing; this is a coverage limit, not a "
            "finding about the device.",
        ),
    }

    MAX_REACHABILITY_ROWS = 25

    def _reachability_groups(self, summary) -> list[dict]:
        """Group reachability paths by status.

        One row per policy meant 1,434 rows in a single table on a large
        FortiGate.  The status is what the reader acts on, and the unproven rows
        share a small number of distinct evidence gaps.
        """
        buckets: dict[str, dict] = {}
        for path in summary.paths:
            label, meaning = self.REACHABILITY_LABELS.get(
                path.status, (path.status.title(), "")
            )
            bucket = buckets.setdefault(
                path.status,
                {
                    "status": path.status,
                    "anchor": f"reach-{path.status}",
                    "label": label,
                    "meaning": meaning,
                    "paths": [],
                    "gaps": {},
                },
            )
            bucket["paths"].append(path)
            for gap in path.gaps or ["No material evidence gap"]:
                bucket["gaps"][gap] = bucket["gaps"].get(gap, 0) + 1
        groups = []
        for bucket in buckets.values():
            bucket["count"] = len(bucket["paths"])
            # The status and its evidence gaps are what a reader acts on; the
            # policy list is a sample of them. Listing every policy put 46,000
            # words of near-identical route rows into one PAN-OS report.
            bucket["omitted"] = max(0, bucket["count"] - self.MAX_REACHABILITY_ROWS)
            bucket["paths"] = bucket["paths"][: self.MAX_REACHABILITY_ROWS]
            bucket["collapse"] = bucket["count"] > 5
            bucket["gap_rows"] = sorted(
                bucket["gaps"].items(), key=lambda item: -item[1]
            )
            groups.append(bucket)
        groups.sort(key=lambda item: 0 if item["status"] == "confirmed" else 1)
        return groups

    def _validation_groups(self, tasks: list) -> list[dict]:
        """Group validation tasks by control.

        Thirteen unconfirmed static routes produced thirteen identical tracker
        entries with the same instructions and criteria; the assessor performs
        one procedure against a list of targets.
        """
        groups: dict[str, dict] = {}
        for task in tasks:
            rule_id = self._rule_id(task.finding_id or task.id)
            group = groups.get(rule_id)
            if group is None:
                group = {
                    "rule_id": rule_id,
                    "anchor": f"validate-{rule_id.lower()}",
                    "title": task.title.split(":")[0].strip(),
                    "why_manual": task.why_manual,
                    "instructions": task.instructions,
                    "commands": task.commands,
                    "evidence_required": task.evidence_required,
                    "pass_criteria": task.pass_criteria,
                    "fail_criteria": task.fail_criteria,
                    "tasks": [],
                }
                groups[rule_id] = group
            group["tasks"].append(task)
        result = list(groups.values())
        for group in result:
            group["count"] = len(group["tasks"])
            group["collapse"] = group["count"] > 5
        result.sort(key=lambda item: (-item["count"], item["title"]))
        return result

    def _instance_location(self, finding) -> str:
        parts = []
        if finding.rulebase_name:
            rule = finding.rulebase_name
            if finding.policy_sequence:
                rule = f"{rule} #{finding.policy_sequence}"
            parts.append(rule)
        if finding.interface_name:
            parts.append(f"interface {finding.interface_name}")
        if finding.zone:
            parts.append(f"zone {finding.zone}")
        if finding.vlan_id is not None:
            parts.append(f"VLAN {finding.vlan_id}")
        if not parts and finding.evidence:
            parts.append(finding.evidence[0].location or "")
        return "; ".join(part for part in parts if part)

    def _testcase_rows(self, result: ReviewResult) -> list[dict[str, str]]:
        tasks = {task.finding_id: task for task in result.manual_validation_tasks}
        rows = []
        for finding in result.findings:
            task = tasks.get(finding.id)
            if finding.assessment_status == "confirmed":
                outcome, css = "FAIL", "fail"
            elif finding.assessment_status == "informational":
                outcome, css = "INFO", "investigate"
            elif task and task.status == "pass":
                outcome, css = "PASS", "pass"
            elif task and task.status == "fail":
                outcome, css = "FAIL", "fail"
            else:
                # "OPEN" did not say what the reader must do.  This is the state
                # where the export cannot settle the control and an assessor has
                # to verify it on the device.
                outcome, css = "MANUAL", "investigate"
            location = " / ".join(filter(None, [finding.device_name, finding.context_name, finding.interface_name, finding.zone])) or "Configuration scope"
            rows.append({"testcase": finding.title, "result": outcome, "result_class": css, "severity": finding.severity.value.upper(), "location": location, "rule_id": self._rule_id(finding.id)})
        for context in result.inventory_contexts:
            services = {str(item).lower() for item in context.management_services}
            if services and not services.intersection({"telnet", "http"}):
                location = " / ".join(filter(None, [context.device_name, context.context_name])) or "Configuration scope"
                rows.append({"testcase": "Secure management communication (SSH/HTTPS)", "result": "PASS", "result_class": "pass", "severity": "-", "location": location})
        for check in result.custom_checks:
            rows.append({"testcase": check.title, "result": "PASS" if check.passed else "FAIL", "result_class": "pass" if check.passed else "fail", "severity": "-", "location": check.evidence})
        return self._collapse_testcase_rows(rows)

    def _collapse_testcase_rows(self, rows: list[dict]) -> list[dict]:
        """Show one row per control with a count and the targets it affected.

        The testcase table is the first thing the reader sees.  Listing every
        instance repeated the same control name down the page -- one FortiGate
        produced 88 identical rows -- which hides how many distinct checks
        actually failed.
        """
        collapsed: dict[tuple, dict] = {}
        for row in rows:
            key = (row.get("rule_id") or row["testcase"], row["result"])
            entry = collapsed.get(key)
            if entry is None:
                entry = dict(row)
                entry["testcase"] = row["testcase"].split(":")[0].strip()
                entry["count"] = 0
                entry["locations"] = []
                collapsed[key] = entry
            entry["count"] += 1
            if row["location"] not in entry["locations"]:
                entry["locations"].append(row["location"])
        for entry in collapsed.values():
            rule_id = entry.get("rule_id")
            # Link the summary row to the control section that lists every
            # affected target, so a count is a way in rather than a dead end.
            entry["anchor"] = f"control-{rule_id.lower()}" if rule_id else None
        for entry in collapsed.values():
            shown = entry["locations"][:3]
            extra = len(entry["locations"]) - len(shown)
            entry["location"] = "; ".join(shown) + (f" and {extra} more" if extra > 0 else "")
        return list(collapsed.values())

    @staticmethod
    def _tracker_rows(result: ReviewResult) -> list:
        try:
            from frr.application.action_tracker import ActionTrackerWorkbook

            return ActionTrackerWorkbook().rows(result)
        except Exception:  # never lose a report to the cross-check
            return []

    def _executive_summary(self, result: ReviewResult) -> str:
        """Lead with the number of distinct conditions, not the instance count.

        Reporting "931 findings" describes the size of the remediation, not how
        much is wrong: on the reference device ten conditions accounted for 899
        of them. Stating the instance count first reads as a far worse device
        than the evidence supports, and invites comparison against tools that
        aggregate to one finding per condition.
        """
        severity_counts = {
            severity: sum(1 for finding in result.findings if finding.severity.value == severity)
            for severity in ("critical", "high", "medium", "low", "info")
        }
        statuses = result.finding_status_counts or {}
        controls = len({self._rule_id(finding.id) or finding.title for finding in result.findings})
        # A network-flow test case with no finding of its own is a section here
        # and a row in the Action tracker; naming them makes the report total
        # and the tracker's row count add up (34 + 2 = 36 on a perimeter FTD).
        flow_rows = sum(
            1 for row in self._tracker_rows(result) if row.control.upper().startswith("FRR-FLOW-")
        )
        targets = len(result.inventory_contexts) or 1
        instances = len(result.findings)
        bands = result.risk_summary.band_counts or {}
        fix_first = bands.get("P1", 0)
        plan_now = bands.get("P2", 0)

        parts = [
            f"This review found {_plural(controls, 'distinct finding')} across "
            f"{_plural(targets, 'review target')}, affecting "
            f"{_plural(instances, 'rule, interface or setting', 'rules, interfaces or settings')}"
            + (
                f", plus {_plural(flow_rows, 'failed network-flow test case')} with no finding of "
                f"{'its' if flow_rows == 1 else 'their'} own "
                f"({controls + flow_rows} items in all, one per Action tracker row)."
                if flow_rows else "."
            )
        ]
        # Lead with what to do, not with how much there is: the severity counts
        # below are instances and read as a far worse device than the evidence
        # supports if they come first.
        if fix_first or plan_now:
            parts.append(
                f"Of those {instances}, {fix_first} {'is' if fix_first == 1 else 'are'} rated P1 and should be "
                f"fixed first; {plan_now} {'is' if plan_now == 1 else 'are'} rated P2 and should be planned now. "
                "The Risk Priority section explains how that ordering was reached."
            )
        parts.append(
            "Severity across all instances: "
            + ", ".join(f"{name.title()} {count}" for name, count in severity_counts.items() if count)
            + "."
        )
        if statuses:
            parts.append(
                "Assessment status: "
                + ", ".join(
                    f"{name.replace('_', ' ').title()} {count}" for name, count in statuses.items() if count
                )
                + "."
            )
        parts.append(
            "Controls marked MANUAL could not be settled from the export and require assessor evidence "
            "before the final security conclusion is closed."
        )
        source = getattr(result, "source_document", None) or {}
        if source.get("summary"):
            parts.append(source["summary"])
        return " ".join(parts)

    def _overall_risk(self, result: ReviewResult) -> str:
        if any(finding.severity.value == "critical" for finding in result.findings):
            return "Critical"
        if any(finding.severity.value == "high" for finding in result.findings):
            return "High"
        if any(finding.severity.value == "medium" for finding in result.findings):
            return "Medium"
        if any(finding.severity.value == "low" for finding in result.findings):
            return "Low"
        return "Informational"

    def _severity_rank(self, finding: ExplainedFinding) -> int:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return order.get(finding.severity.value, 5)

    def _generated_at(self) -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
