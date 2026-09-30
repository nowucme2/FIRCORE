import re
from collections import Counter
from datetime import datetime, timezone
from io import BytesIO

from docx import Document
from docx.enum.section import WD_SECTION_START
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Mm, Pt, RGBColor
from jinja2 import Template

from frr.application.rule_positions import rule_ref


def side_ref(side) -> str:
    """"#50 of 170, ID 27": the place in the list first, the export's number after."""
    if side.position is None:
        return rule_ref(None, side.sequence) or "position not known"
    text = f"#{side.position}" + (f" of {side.total}" if side.total else "")
    if side.sequence is not None and side.sequence != side.position:
        text += f", {rule_ref(None, side.sequence)}"
    return text

from frr.application.flow_semantics import flatten_address_values
from frr.application.observation import observation_for
from frr.application.remediation_commands import commands_for
from frr.application.proof_image import render_excerpt
from frr.domain.findings import Evidence, ExplainedFinding, ReviewResult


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


HTML_TEMPLATE = Template(
    """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>FICORE — Firewall Configuration Review Engine Report</title>
  <style>
    /* Print the colours the report was designed with.  Browsers drop background
       graphics by default, which turned the cover (white text on navy) and all
       66 severity badges (white text on a colour) into white-on-white.  The
       print block below then makes the report legible on a mono printer, where
       the colour carries no information at all. */
    body { font-family: Arial, Helvetica, sans-serif; margin: 0; color: #202124; background: #f5f7fb;
           -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .page { max-width: 1120px; margin: 0 auto; padding: 36px; background: #ffffff; }
    .cover { background: #17233c; color: #ffffff; padding: 34px; margin: -36px -36px 28px; }
    .cover h1 { color: #ffffff; margin: 0 0 12px; }
    .cover p { margin: 6px 0; color: #dbe7ff; }
    h1, h2, h3 { color: #17233c; }
    h2 { margin-top: 30px; border-bottom: 2px solid #d5d9e2; padding-bottom: 8px; }
    h3 { margin-top: 22px; }
    .summary-grid { display: flex; flex-wrap: wrap; gap: 12px; margin: 18px 0; }
    .summary-card { box-sizing: border-box; flex: 1 1 165px; min-width: 150px; border: 1px solid #d5d9e2; padding: 12px; background: #f8fafc; }
    .summary-card span { display: block; color: #5f6b7a; font-size: 12px; text-transform: uppercase; }
    .summary-card strong { display: block; margin-top: 6px; font-size: 18px; }
    .notice { border-left: 4px solid #1d5fd1; background: #f3f7ff; padding: 14px; }
    .finding { border: 1px solid #d5d9e2; border-left: 5px solid #1d5fd1; padding: 16px; margin: 16px 0; background: #ffffff; page-break-inside: avoid; }
    .severity, .status { display: inline-block; font-weight: bold; text-transform: uppercase; background: #eef4ff; color: #17233c; padding: 4px 8px; }
    .pass { color: #137333; font-weight: bold; text-transform: uppercase; }
    .fail { color: #b3261e; font-weight: bold; text-transform: uppercase; }
    .investigate, .manual { color: #9a6700; font-weight: bold; text-transform: uppercase; }
    .informational { color: #5f6b7a; font-weight: bold; text-transform: uppercase; }
    table { border-collapse: collapse; width: 100%; margin-top: 10px; }
    td, th { border: 1px solid #d5d9e2; padding: 8px; text-align: left; vertical-align: top; }
    th { background: #eef2f7; color: #435061; font-size: 12px; text-transform: uppercase; }
    code { background: #f1f5f9; padding: 2px 4px; }
    .contents a { color: #1d5fd1; text-decoration: none; }
    .toc a { color: #1d5fd1; text-decoration: none; font-weight: bold; }
    .toc td:first-child { width: 34px; color: #5f6b7a; }
    td.count, th.count { text-align: right; width: 74px; font-variant-numeric: tabular-nums; }
    .findings-index td.count { text-align: right; font-variant-numeric: tabular-nums; width: 74px; }
    .findings-index a { color: #1d5fd1; text-decoration: none; font-weight: bold; }
    /* Severity is carried by the word inside the badge, never by colour alone:
       #9a6700 (medium) and #5f6b7a (info) converted to the identical grey, so a
       mono print could not tell them apart.  The four actionable severities are
       dark badges and the two advisory ones are light, which survives greyscale
       and also reads for a colour-blind reader. */
    .sev-badge { display: inline-block; min-width: 66px; text-align: center; padding: 3px 8px;
      border-radius: 3px; font-size: 11px; font-weight: bold; text-transform: uppercase;
      color: #ffffff; border: 1px solid transparent; }
    .sev-critical { background: #6d0f1a; }
    .sev-high { background: #b3261e; }
    .sev-medium { background: #9a6700; }
    .sev-low { background: #e8eee4; color: #2f4526; border-color: #9db292; }
    .sev-info { background: #eceff2; color: #3c4756; border-color: #b6c0cc; border-style: dashed; }
    .control { border: 1px solid #d5d9e2; border-left: 5px solid #1d5fd1; margin: 14px 0; background: #ffffff; page-break-inside: avoid; }
    /* The browser's own disclosure marker is used: a CSS-escaped triangle
       rendered as a missing glyph in the report font. */
    .control > summary { cursor: pointer; padding: 12px 16px;
      background: #f8fafc; border-bottom: 1px solid #d5d9e2; }
    .control > summary:hover { background: #eef2f7; }
    .control-title { font-weight: bold; color: #17233c; }
    .control-meta { display: block; margin-top: 4px; color: #5f6b7a; font-size: 12px; }
    .control-body { padding: 4px 16px 16px; }
    .instance-table { font-size: 13px; }
    /* Rule A shadows rule B: blue is matched first, amber is never matched. */
    .relation-table { width: 100%; margin-top: 6px; border-collapse: collapse; font-size: 12px; }
    .relation-table th, .relation-table td { padding: 3px 6px; border-bottom: 1px solid #dde3ea; text-align: left; vertical-align: top; }
    .relation-table .rule-a { border-left: 3px solid #2f6ee8; }
    .relation-table .rule-b { border-left: 3px solid #d98a1c; color: #5a4a36; }
    .relation-table thead .rule-a { color: #2f6ee8; }
    .relation-table thead .rule-b { color: #b36b00; }
    .relation-verdict { margin-top: 6px; padding: 6px 8px; border-left: 3px solid #2f6ee8; background: #eef4ff; }
    .relation-verdict.serious { border-left-color: #c62828; background: #fdecea; }
    .observation { margin: 4px 0 8px; }
    .observation > summary { cursor: pointer; color: #24478f; }
    .observation-table th { width: 34%; text-align: left; font-weight: 600; color: #3c4756;
                            background: #f7f9fc; white-space: nowrap; }
    .observation-table td, .observation-table th { padding: 4px 8px; font-size: 12px; }
    .config-block { background: #f4f6f9; border: 1px solid #dde3ea; border-radius: 4px; padding: 10px 12px;
                    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
                    white-space: pre-wrap; overflow-x: auto; margin: 8px 0; }
    .instance-table code { font-size: 12px; }
    /* Proof of concept: the export as it sits in the file, line numbers down
       the side and the finding's line marked -- a screenshot of the config. */
    .poc { margin: 10px 0 16px; border: 1px solid #c9d3e0; border-radius: 6px; overflow: hidden;
           page-break-inside: avoid; break-inside: avoid; }
    .poc figcaption { background: #eef2f7; border-bottom: 1px solid #c9d3e0; padding: 6px 10px;
                      font-size: 12px; color: #334155; }
    .poc figcaption .poc-detail { display: block; color: #5f6b7a; margin-top: 2px; }
    .poc-code { background: #fbfcfe; overflow-x: auto; }
    .poc-code table { border: 0; margin: 0; width: 100%; border-collapse: collapse; }
    .poc-code td { border: 0; padding: 0 10px; font-family: ui-monospace, SFMono-Regular, Menlo, "DejaVu Sans Mono", monospace;
                   font-size: 11.5px; line-height: 1.55; white-space: pre; vertical-align: top; }
    .poc-code td.ln { width: 1%; text-align: right; color: #8a96a8; background: #f1f4f8; border-right: 1px solid #dde3ea;
                      user-select: none; }
    .poc-code tr.poc-header td.tx { color: #1e3a8a; }
    .poc-code tr.poc-gap td { color: #8a96a8; }
    .poc-code tr.poc-proof td { background: #fff4cc; font-weight: 700; }
    .poc-code tr.poc-proof td.ln { background: #fde68a; color: #7c2d12; box-shadow: inset 3px 0 0 #dc2626; }
    .poc-code .poc-mark { color: #b91c1c; font-weight: 700; font-family: Arial, sans-serif; font-size: 11px; }
    .bulk-toggle { display: flex; gap: 8px; margin: 10px 0; }
    .bulk-toggle button { font: inherit; font-size: 12px; padding: 5px 12px; border: 1px solid #c9d3e0; border-radius: 4px;
                          background: #f7f9fc; color: #1e3a8a; cursor: pointer; }
    .bulk-toggle button:hover { background: #eef2f7; }
    @media print { .bulk-toggle { display: none; } }
    .proof-tag { display: inline-block; margin-top: 3px; padding: 1px 7px; border-radius: 10px; background: #eef2f7;
                 color: #475569; font-size: 11px; }
    .poc-note { font-size: 12px; color: #5f6b7a; margin: -6px 0 12px; }
    @media print {
      .poc-code td.tx { white-space: pre-wrap; word-break: break-all; }
      .poc-code td.ln { white-space: nowrap; width: 3.2em; }
      /* The rule snapshot restates what the evidence text and the proof of
         concept already show; on paper it tripled every row. It stays one
         click away in the HTML. */
      details.observation { display: none; }
    }
    @media print {
      /* Everything must be visible in the PDF, whatever the reader collapsed. */
      .control { page-break-inside: auto; }
      .control > .control-body { display: block !important; }
      .control > summary { list-style: none; }
      /* A long table must not lose its header on the second page. */
      thead { display: table-header-group; }
      tr, td, th { page-break-inside: avoid; }
      h2, h3 { page-break-after: avoid; }
      /* Legible if the reader prints in black and white, or with background
         graphics switched off: the cover keeps its text and every badge keeps
         its word. */
      .cover { background: #ffffff !important; color: #17233c !important;
               border: 2px solid #17233c; margin: 0 0 20px; padding: 20px; }
      .cover h1, .cover p { color: #17233c !important; }
      .page { padding: 0; }
      a { color: #17233c; text-decoration: none; }
    }
    @page { size: A4; margin: 16mm 14mm; }
    .small { color: #5f6b7a; font-size: 13px; }
    .summary-text { line-height: 1.55; max-width: 980px; }
    /* Six cards, five 12px gaps: a 17% basis overflows the print column and
       drops "Overall risk" onto a row of its own. */
    @media print { .summary-grid { gap: 8px; } .summary-card { flex: 1 1 14%; min-width: 0; padding: 8px; } }
    .framework-filter { margin: 12px 0 18px; }
  .framework-filter label { font-weight: 700; margin-right: 8px; }
  .framework-filter select { padding: 6px 10px; font: inherit; border: 1px solid #c9d3e0; border-radius: 4px; }
  @media print { .framework-filter { display: none; } }
</style>
</head>
<body>
{% macro finding_details(group) -%}
  <details class="control" id="{{ group.anchor }}"{% if not group.collapse %} open{% endif %}>
    <summary>
      <span class="sev-badge sev-{{ group.severity }}">{{ group.severity }}</span>
      <span class="control-title">{{ group.title }}</span>
      <span class="control-meta">
        {{ group.rule_id }} &middot;
        {{ group.band_label }} &middot;
        {{ group.count }} instance{% if group.count != 1 %}s{% endif %} across
        {{ group.target_count }} target{% if group.target_count != 1 %}s{% endif %} &middot;
        {{ group.status | replace("_", " ") | title }}{% if group.state %} &middot; <strong>{{ group.state | replace("_", " ") | title }}</strong>{% endif %}
      </span>
    </summary>
    <div class="control-body">
      <p>{{ group.description }}</p>
      {% if group.pocs %}
      <h4>Proof of concept</h4>
      {% for poc in group.pocs %}
      <figure class="poc">
        <figcaption><strong>Figure {{ poc.figure }}</strong> &mdash; {{ poc.target }} configuration export{% if poc.first %}, lines {{ poc.first }}&ndash;{{ poc.last }}{% endif %}{% if poc.line %} &middot; finding on line {{ poc.line }}{% endif %}
          {% if poc.detail %}<span class="poc-detail">{{ poc.detail }}</span>{% endif %}</figcaption>
        <div class="poc-code"><table>
          {% if poc.lines %}{% for row in poc.lines %}<tr class="poc-{{ row.role }}"><td class="ln">{% if row.number %}{{ row.number }}{% else %}&#8943;{% endif %}</td><td class="tx">{% if row.role != "gap" %}{{ row.text }}{% endif %}{% if row.role == "proof" %}   <span class="poc-mark">&#9664; finding</span>{% endif %}</td></tr>
          {% endfor %}{% else %}<tr class="poc-proof"><td class="ln">{{ poc.line or "&mdash;" | safe }}</td><td class="tx">{{ poc.snippet }}   <span class="poc-mark">&#9664; finding</span></td></tr>{% endif %}
        </table></div>
      </figure>
      {% if not poc.lines and poc.context %}<p class="poc-note">Read from {{ poc.context }}.</p>{% endif %}
      {% endfor %}
      {% if group.count > group.pocs | length %}<p class="poc-note">{{ group.pocs | length }} of {{ group.count }} instances shown, the most exposed first. Every instance's own line is quoted in <em>Affected targets and evidence</em> below.</p>{% endif %}
      {% endif %}
      {% if group.impact %}<h4>Impact</h4>
      <p>{{ group.impact }}</p>{% endif %}
      {% if group.recommendation %}<h4>Recommendation</h4>
      <p>{{ group.recommendation }}</p>{% endif %}
      {% for flow in group.flow_notes %}<p class="small"><strong>Network-flow test case {{ flow.id }}</strong>{% if flow.nipper_issue %} (Nipper: {{ flow.nipper_issue }}){% endif %}
         is the same condition and matched {{ flow.matched }} rule{% if flow.matched != 1 %}s{% endif %}{% if flow.matched != group.count %}; its definition differs slightly, so the counts need not agree{% endif %}.</p>{% endfor %}
      {% if caller is defined %}{{ caller() }}{% endif %}
      {% if group.remediation_commands %}
      <h4>How the change is made on this platform</h4>
      <p class="small">{{ group.remediation_commands[0] }}</p>
      <pre class="config-block">{% for line in group.remediation_commands[1] %}{{ line }}
{% endfor %}</pre>
      {% endif %}

      {% if group.instances %}
      <h4>Affected targets and evidence</h4>
      <table class="instance-table">
        <thead><tr><th>#</th><th>Target</th><th>Location</th><th>Evidence</th></tr></thead>
        <tbody>
          {% for instance in group.instances %}
          <tr>
            <td>{{ loop.index }}</td>
            <td>{{ instance.target }}{% if instance.detail %}<br><span class="small">{{ instance.detail }}</span>{% endif %}</td>
            <td>{{ instance.location }}</td>
            <td>
              {% if instance.observation %}
              <details class="observation"><summary class="small">What was analysed &mdash; {{ instance.observation.subject }}</summary>
                <table class="instance-table observation-table">
                  <tbody>{% for label, value in instance.observation.rows %}<tr><th>{{ label }}</th><td>{{ value }}</td></tr>{% endfor %}</tbody>
                </table>
              </details>
              {% endif %}
              {% for item in instance.evidence %}
                {{ item.detail }}
                {% if item.raw_snippet %}<br><strong>{% if item.proof_status == "insertion_point" %}Add it here{% else %}Config proof{% endif %}{% if item.raw_line_number %}, line {{ item.raw_line_number }}{% endif %}:</strong>
                  <code>{{ item.raw_snippet }}</code>{% if item.raw_context %}<br><span class="small">declared under <code>{{ item.raw_context }}</code></span>{% endif %}
                {% elif item.proof_status == "absent_from_export" %}<br><span class="proof-tag">Not configured in the export</span>
                {% elif item.proof_status == "derived" %}<br><span class="proof-tag">Computed across several statements</span>
                {% endif %}
                {% if not loop.last %}<br>{% endif %}
              {% endfor %}
              {% if instance.rule_advice %}<div class="relation-verdict"><strong>What to do for this rule:</strong> {{ instance.rule_advice }}</div>{% endif %}
              {% if instance.relation %}{% set rel = instance.relation %}
              <table class="relation-table">
                <thead><tr><th></th>
                  <th class="rule-a">A &mdash; {{ rel.earlier.name }} ({{ side_ref(rel.earlier) }}{% if rel.earlier.start_line %}, line {{ rel.earlier.start_line }}{% endif %}) &middot; matched first</th>
                  <th class="rule-b">B &mdash; {{ rel.later.name }} ({{ side_ref(rel.later) }}{% if rel.later.start_line %}, line {{ rel.later.start_line }}{% endif %}) &middot; {% if rel.kind == "full-shadow" %}never matched{% else %}never applied{% endif %}</th>
                  <th>Why</th></tr></thead>
                <tbody>{% for row in rel.fields %}<tr><th>{{ row.field }}</th><td class="rule-a">{{ row.earlier }}</td><td class="rule-b">{{ row.later }}</td>
                  <td>{% if row.relation == "same" %}same{% elif row.relation == "inside" %}inside A{% else %}opposite{% endif %}</td></tr>{% endfor %}</tbody>
              </table>
              {% if rel.also_covered_by %}<span class="small">Also covered by: {{ rel.also_covered_by | join(", ") }}</span>{% endif %}
              <div class="relation-verdict{% if rel.verdict_kind == "conflict_permits" %} serious{% endif %}"><strong>Verdict:</strong> {{ rel.verdict }}</div>
              {% endif %}
            </td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% if group.omitted %}
      <p class="notice"><strong>{{ group.shown }} of {{ group.count }} affected targets are listed above</strong>,
         chosen by risk priority so the most serious appear first. The remaining {{ group.omitted }} are the same
         condition on other targets and carry the same remediation; they are counted in every total in this report
         and are not a separate problem. Every affected target is listed in the Action tracker workbook.</p>
      {% endif %}
      {% endif %}

      {% if group.compliance %}<h4>Compliance Mapping</h4>
      <ul>{% for item in group.compliance %}<li>{{ item.framework }} {{ item.control }}: {{ item.description }}</li>{% endfor %}</ul>{% endif %}
      {% if group.references %}<h4>References</h4>
      <ul>{% for ref in group.references %}<li>{{ ref.title }} - {{ ref.source }}{% if ref.url %} ({{ ref.url }}){% endif %}</li>{% endfor %}</ul>{% endif %}
    </div>
  </details>
{%- endmacro %}
  <main class="page">
  <section class="cover">
    <h1>FICORE Firewall Configuration Review Report</h1>
    <p><strong>Produced by:</strong> FICORE — Firewall Configuration Review Engine</p>
    <p><strong>Vendor:</strong> {{ result.vendor }}</p>
    <p><strong>Generated:</strong> {{ generated_at }}</p>
    <p><strong>Report Type:</strong> Configuration security review with compliance mapping</p>
  </section>

  <h2 id="summary">Summary</h2>
  <p class="summary-text">{{ data.executive_summary }}</p>
  {% if result.review_type == "rescan" %}
  <section class="notice">
    <h3>Original Scan vs Latest Rescan</h3>
    <p><strong>Original scan ID:</strong> {{ result.baseline_review_id }}</p>
    <p>This final remediation report verifies only vulnerabilities recorded in the original scan. Findings discovered only in the latest configuration are not included.</p>
  </section>
  <div class="summary-grid">
    <div class="summary-card"><span>Original Findings</span><strong>{{ result.rescan_verifications | length }}</strong></div>
    <div class="summary-card"><span>Resolved</span><strong>{{ result.rescan_verifications | selectattr("status", "equalto", "resolved") | list | length }}</strong></div>
    <div class="summary-card"><span>Still Present</span><strong>{{ result.rescan_verifications | selectattr("status", "equalto", "still_present") | list | length }}</strong></div>
  </div>
  <table>
    <thead><tr><th>Original Vulnerability</th><th>Severity</th><th>Latest Rescan Status</th></tr></thead>
    <tbody>{% for item in result.rescan_verifications %}<tr><td>{{ item.title }}</td><td>{{ item.severity }}</td><td class="{% if item.status == 'resolved' %}pass{% else %}fail{% endif %}">{{ item.status | replace("_", " ") }}</td></tr>{% endfor %}</tbody>
  </table>
  {% endif %}
  <div class="summary-grid">
    <div class="summary-card"><span>Audited Devices</span><strong>{{ data.device_count }}</strong></div>
    <div class="summary-card"><span>Findings</span><strong>{{ data.finding_groups | length }}</strong></div>
    <div class="summary-card"><span>Affected Instances</span><strong>{{ result.findings | length }}</strong></div>
    <div class="summary-card"><span>Failed Controls</span><strong>{{ data.status_counts.fail }}</strong></div>
    <div class="summary-card"><span>High/Critical</span><strong>{{ data.severity_counts.critical + data.severity_counts.high }}</strong></div>
    <div class="summary-card"><span>Overall Risk</span><strong>{{ data.overall_risk }}</strong></div>
  </div>
  <p class="notice"><strong>Overall risk:</strong> {{ data.overall_risk }}. This rating is based on the highest deterministic finding severity and must be confirmed by the assessor against business context.</p>
  <h3>Control outcomes</h3>
  <p class="small">One row per control evaluated. A control that fired on many rules counts once here.</p>
  <table>
    <thead><tr><th>Status</th><th class="count">Controls</th><th>Meaning</th><th>Who acts</th></tr></thead>
    <tbody>
      <tr><td class="fail">Fail</td><td class="count">{{ data.status_counts.fail }}</td><td>Configuration evidence shows the control is not met. This is a finding.</td><td>Remediate on the device.</td></tr>
      <tr><td class="pass">Pass</td><td class="count">{{ data.status_counts.pass }}</td><td>Configuration evidence shows the control is met, or it does not apply.</td><td>No action.</td></tr>
      <tr><td class="investigate">Manual</td><td class="count">{{ data.status_counts.investigate }}</td><td>The export cannot settle this control. Not a pass and not a fail.</td><td>Assessor verifies on the device.</td></tr>
      <tr><td class="investigate">Info</td><td class="count">{{ data.status_counts.info }}</td><td>An observation recorded for context. No pass or fail judgement is made.</td><td>Read only.</td></tr>
    </tbody>
  </table>
  <p class="small">Mapped compliance controls are counted separately in <a href="#compliance">Compliance Mapping</a>:
    {{ data.compliance_status_counts.fail }} fail, {{ data.compliance_status_counts.pass }} pass,
    {{ data.compliance_status_counts.investigate }} manual,
    {{ data.compliance_status_counts.informational }} informational. That is a different population — one benchmark
    control can be satisfied by several checks — so the two tables are not expected to agree.</p>

  <h2 id="contents">Contents</h2>
  <table class="toc">
    <thead><tr><th>#</th><th>Section</th><th>What it covers</th><th class="count">Items</th></tr></thead>
    <tbody>
      <tr><td>1</td><td><a href="#summary">Summary</a></td><td>Overall risk and control outcomes</td><td class="count">&ndash;</td></tr>
      <tr><td>2</td><td><a href="#your-report">How to Read This Report</a></td><td>Ratings, priorities and how proofs are shown</td><td class="count">&ndash;</td></tr>
      <tr><td>3</td><td><a href="#scope">Audit Scope</a></td><td>Devices and contexts assessed</td><td class="count">{{ result.inventory_contexts | length }}</td></tr>
      <tr><td>4</td><td><a href="#coverage">Analysis Coverage and Limitations</a></td><td>What the export did and did not allow</td><td class="count">&ndash;</td></tr>
      <tr><td>5</td><td><a href="#risk">Risk Priority</a></td><td>Where the findings sit and how they are prioritised</td><td class="count">{{ data.risk_summary.bands.get("P1", 0) }} P1</td></tr>
      <tr><td>6</td><td><a href="#technical-findings">Confirmed Vulnerabilities</a></td><td>Every confirmed vulnerability with its proof of concept</td><td class="count">{{ data.confirmed_groups | length }}</td></tr>
      <tr><td>7</td><td><a href="#manual-validation">Items Requiring Manual Validation</a></td><td>What an assessor must check on the device</td><td class="count">{{ data.manual_groups | length }}</td></tr>
      <tr><td>8</td><td><a href="#custom-checklist">Custom Checklist</a></td><td>Client-supplied checks</td><td class="count">{{ result.custom_checks | length }}</td></tr>
      <tr><td>9</td><td><a href="#compliance">Compliance Mapping</a></td><td>One row per framework control</td><td class="count">{{ data.requirement_sections | length }}</td></tr>
      <tr><td>10</td><td><a href="#appendix">Appendix</a></td><td>Observations, benchmark basis and passed network-flow test cases</td><td class="count">&ndash;</td></tr>
    </tbody>
  </table>
  <p class="small">Counts are groups, not raw instances: a control that fires on many rules is one entry. Sections with a
     &#9656; marker expand to show every affected target.</p>

  <h2 id="your-report">How to Read This Report</h2>
  <p class="notice">
    This report is based on the active FICORE executable controls and extracted configuration evidence.
    It is not a full PCI DSS, NIST, CIS, or STIG certification report unless the complete official benchmark
    package has been imported, mapped to executable checks, and reviewed by an authorized assessor.
  </p>
  <table>
    <thead><tr><th>Convention</th><th>Description</th></tr></thead>
    <tbody>
      <tr><td>Severity</td><td><strong>Critical</strong> could enable administrative compromise or severe loss of control;
        <strong>High</strong> is a significant exposure with practical attack or outage potential; <strong>Medium</strong> is a
        meaningful weakness with limiting conditions; <strong>Low</strong> is a hygiene issue or minor information leakage;
        <strong>Info</strong> is an observation for awareness.</td></tr>
      <tr><td>Priority</td><td>Where the finding actually sits: <strong>P1</strong> fix first, <strong>P2</strong> plan now,
        <strong>P3</strong> schedule, <strong>P4</strong> housekeeping. Internet-facing and untrusted exposure raise it;
        internal-only and hard-to-exploit conditions lower it.</td></tr>
      <tr><td>Proof of concept</td><td>Each finding shows up to three excerpts of the configuration export as it sits in the
        file: line numbers down the side, the block the setting belongs to, and the line the finding rests on highlighted and
        marked <span class="poc-mark">&#9664; finding</span>. The most exposed instances are shown; every other instance
        quotes its own line in the finding's evidence table.</td></tr>
      <tr><td>Config proof</td><td>The export line the check read, quoted verbatim with its line number. A line is quoted
        only when one states the condition. <em>Not configured in the export</em> means the finding is the absence of a
        setting, so there is no line to quote; <em>Computed across several statements</em> means no single line states it,
        and the evidence text gives the values it was computed from.</td></tr>
      <tr><td>Platform commands</td><td>The change commands under each finding use placeholders in angle brackets for the
        engineer to fill in. Nothing is executed by this tool, and every change should follow normal change control.</td></tr>
      <tr><td>Consultant review</td><td>Items requiring environmental, physical, or procedural validation are listed in the
        Action Tracker and must be confirmed by the reviewer.</td></tr>
    </tbody>
  </table>

  <h2 id="scope">Audit Scope</h2>
  <table>
    <thead><tr><th>Device</th><th>Name</th><th>Context</th><th>OS</th><th>Type</th></tr></thead>
    <tbody>
      {% for item in result.inventory_contexts %}
      <tr>
        <td>{{ item.device_type or item.vendor }}</td>
        <td>{{ item.device_name or item.system_settings.hostname or "Unknown" }}</td>
        <td>{{ item.context_name or "Default" }}</td>
        <td>{{ item.os_name or "" }} {{ item.os_version or "" }}</td>
        <td>{% if item.is_virtual %}Virtual{% else %}Physical{% endif %}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h3>Findings per audited device</h3>
  <p class="small">Which of the audited targets actually carries the risk. <strong>Controls</strong> counts distinct
     security conditions &mdash; a control firing on 60 rules is one problem to fix, not 60 &mdash; and
     <strong>instances</strong> counts the rules, interfaces and settings they apply to. The highest rating is taken
     from confirmed findings only, so a dormant rule or a contextual observation does not set a device's headline.</p>
  <table>
    <thead><tr><th>Device</th><th>Name</th><th>Context</th><th class="count">Rules</th><th class="count">Controls</th><th class="count">Instances</th><th>Highest rating</th></tr></thead>
    <tbody>
      {% for row in data.device_finding_rows %}
      <tr>
        <td>{{ row.device }}</td>
        <td>{{ row.name }}</td>
        <td>{{ row.context }}{% if row.kind == "Virtual" %} <span class="small">(virtual)</span>{% endif %}</td>
        <td class="count">{{ row.rules }}</td>
        <td class="count">{{ row.controls }}</td>
        <td class="count">{{ row.instances }}</td>
        <td class="{% if row.highest in ['Critical', 'High'] %}fail{% elif row.highest == 'None' %}pass{% endif %}">{{ row.highest }}{% if row.manual %} <span class="small">+ manual</span>{% endif %}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h2 id="coverage">Analysis Coverage and Limitations</h2>
  <p>{{ result.analysis_coverage.summary }}</p>
  <table><thead><tr><th>Coverage score</th><th>Confidence</th><th>Status</th><th>Detected format</th></tr></thead>
  <tbody><tr><td>{{ result.analysis_coverage.score }}/100</td><td>{{ result.analysis_coverage.confidence }}</td><td>{{ result.analysis_coverage.status }}</td><td>{{ result.analysis_coverage.detected_format }}</td></tr></tbody></table>
  {% if result.analysis_coverage.gaps %}<h3>Known gaps</h3><ul>{% for gap in result.analysis_coverage.gaps %}<li>{{ gap }}</li>{% endfor %}</ul>{% endif %}
  {% if result.analysis_coverage.unsupported_capabilities %}<h3>Manual or unsupported areas</h3><ul>{% for gap in result.analysis_coverage.unsupported_capabilities %}<li>{{ gap }}</li>{% endfor %}</ul>{% endif %}

  <h3>Rule-level analysis</h3>
  <ul class="small">
    <li><strong>Network-flow test cases:</strong> {{ data.flow_assessment.counts.fail }} failed, {{ data.flow_assessment.counts.pass }} passed,
      {{ data.flow_assessment.counts.not_assessed }} not assessed, over {{ data.flow_assessment.evaluated_rule_count }} enabled allow rules.
      Failures are reported under <a href="#technical-findings">Confirmed Vulnerabilities</a>; passes are listed in the Appendix.</li>
    <li><strong>Rule ordering:</strong> {% if data.conflict_groups %}{% for group in data.conflict_groups %}{{ group.label | lower }} on {{ group.rule_count }} rule{% if group.rule_count != 1 %}s{% endif %}{% if not loop.last %}; {% endif %}{% endfor %}, reported as findings (shadowed, contradicting and overlapping rules){% else %}no ordered conflict was confirmed{% endif %}.</li>
    <li><strong>NAT and route reachability:</strong> {% if data.reachability_groups %}{% for group in data.reachability_groups %}{{ group.label | lower }} for {{ group.count }} polic{% if group.count == 1 %}y{% else %}ies{% endif %}{% if not loop.last %}; {% endif %}{% endfor %}. A path is confirmed only when policy, translation, routing and egress interface all correlate; a rule with no route at all is a finding{% else %}no paths were traced{% endif %}.</li>
  </ul>
  {% if result.policy_conflict_summary.not_analysed %}
  <p class="notice"><strong>Not assessed in this review.</strong> Rule-ordering analysis compares every
  rule against every earlier rule in the same evaluation domain, which is not tractable on a very large
  rulebase. The following were left unassessed, and their absence from the table above is not a
  statement that they are free of shadowing:</p>
  <ul>{% for note in result.policy_conflict_summary.not_analysed %}<li>{{ note }}</li>{% endfor %}</ul>
  {% endif %}
  {% if result.reachability_summary.not_analysed %}
  <p class="notice"><strong>Not assessed in this review.</strong> Tracing a path per rule expands every
  endpoint of that rule against NAT and the routing table, which is not tractable on a very large
  rulebase. The following were left untraced, and their absence above is not a statement that their
  traffic is reachable or unreachable:</p>
  <ul>{% for note in result.reachability_summary.not_analysed %}<li>{{ note }}</li>{% endfor %}</ul>
  {% endif %}
  {% if result.reachability_summary.orphan_nat_policy_ids %}<p class="small">NAT policies without a correlated security policy: {{ result.reachability_summary.orphan_nat_policy_ids | join(", ") }}</p>{% endif %}

  <h2 id="risk">Risk Priority</h2>
  {% if data.risk_summary.has_data %}
  <p class="small">{{ data.risk_summary.basis }}</p>
  <table><thead><tr><th>Band</th><th>What it means</th><th>Findings</th></tr></thead><tbody>
    <tr><td><strong>P1</strong></td><td>Fix first — high impact and reachable across a trust boundary.</td><td class="count">{{ data.risk_summary.bands.get("P1", 0) }}</td></tr>
    <tr><td><strong>P2</strong></td><td>Plan now — significant impact, or an easy weakness on an exposed path.</td><td class="count">{{ data.risk_summary.bands.get("P2", 0) }}</td></tr>
    <tr><td><strong>P3</strong></td><td>Schedule — real but either contained or hard to exploit.</td><td class="count">{{ data.risk_summary.bands.get("P3", 0) }}</td></tr>
    <tr><td><strong>P4</strong></td><td>Housekeeping — hygiene and record-keeping.</td><td class="count">{{ data.risk_summary.bands.get("P4", 0) }}</td></tr>
  </tbody></table>
  <h3>Where the findings sit</h3>
  <table><thead><tr><th>Exposure</th><th>Findings</th></tr></thead><tbody>
  {% for name, count in data.risk_summary.exposure.items() %}
    <tr><td>{{ name | replace("undetermined", "not established from the export") }}</td><td class="count">{{ count }}</td></tr>
  {% endfor %}
  </tbody></table>
  <h3>Impact against ease of exploitation</h3>
  <table><thead><tr><th>Severity</th><th>Ease</th><th>Findings</th></tr></thead><tbody>
  {% for cell in data.risk_summary.matrix %}<tr><td>{{ cell.severity | title }}</td><td>{{ cell.ease | title }}</td><td class="count">{{ cell.count }}</td></tr>{% endfor %}
  </tbody></table>
  {% else %}<p class="notice">This review carries no risk rating, so its findings are not prioritised.
     Reviews produced before risk rating was added show this; re-run the scan on the same
     configuration to prioritise them. Severity below is the control's own rating and does not
     account for where the affected rule sits.</p>{% endif %}

  <h2 id="technical-findings">Confirmed Vulnerabilities</h2>
  <p class="small">Every condition the configuration evidence confirms, one row per vulnerability, most urgent
     first. A vulnerability that fires on many rules is one row with every affected rule listed in its section.
     Network-flow test cases are included here: where one tests the same condition as a finding it is stated
     inside that finding, and where it tests something no finding covers it is a row of its own. Items the export
     cannot settle are in <a href="#manual-validation">Items Requiring Manual Validation</a>.</p>
  <div class="bulk-toggle"><button type="button" data-toggle="confirmed" data-open="1">Expand all</button><button type="button" data-toggle="confirmed" data-open="0">Collapse all</button></div>
  <table class="findings-index">
    <thead><tr><th>#</th><th>Severity</th><th>Priority</th><th>Vulnerability</th><th>Affected targets</th><th class="count">Rules</th><th>Fix</th><th>Frameworks</th></tr></thead>
    <tbody>
      {% set ns = namespace(divider=false) %}
      {% for group in data.confirmed_groups %}
      {% if not group.actionable and not ns.divider %}
        {% set ns.divider = true %}
      <tr class="severity-divider">
        <td colspan="8"><strong>Low</strong> &mdash; confirmed hygiene issues, below the remediation plan above.</td>
      </tr>
      {% endif %}
      <tr>
        <td class="count">{{ loop.index }}</td>
        <td><span class="sev-badge sev-{{ group.severity }}">{{ group.severity }}</span></td>
        <td><strong>{{ group.band_label }}</strong></td>
        <td><a href="#{{ group.anchor }}">{{ group.title }}</a><br><span class="small"><code>{{ group.rule_id }}</code>{% if group.state %} &middot; {{ group.state | replace("_", " ") }}{% endif %}</span></td>
        <td>{{ group.target_summary }}</td>
        <td class="count">{{ group.count }}</td>
        <td>{{ (group.fix | title) if group.fix else "&mdash;" | safe }}</td>
        <td class="small">{{ group.frameworks or "&mdash;" | safe }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  <div data-group="confirmed">
  {% for group in data.confirmed_groups %}{{ finding_details(group) }}{% endfor %}
  </div>

  <h2 id="manual-validation">Items Requiring Manual Validation</h2>
  {% if data.manual_groups %}
  <p class="small">The export cannot settle these. Each is neither a pass nor a fail until an assessor checks it on
     the device and records the evidence; a failed check is then treated as a confirmed vulnerability. The same items
     are rows of the Action tracker workbook, where the result is recorded.</p>
  <div class="bulk-toggle"><button type="button" data-toggle="manual" data-open="1">Expand all</button><button type="button" data-toggle="manual" data-open="0">Collapse all</button></div>
  <table class="findings-index">
    <thead><tr><th>#</th><th>Severity</th><th>Item to validate</th><th>Affected targets</th><th class="count">Items</th><th>Why the export cannot settle it</th></tr></thead>
    <tbody>
      {% for group in data.manual_groups %}
      <tr>
        <td class="count">{{ loop.index }}</td>
        <td><span class="sev-badge sev-{{ group.severity }}">{{ group.severity }}</span></td>
        <td><a href="#{{ group.anchor }}">{{ group.title }}</a><br><span class="small"><code>{{ group.rule_id }}</code></span></td>
        <td>{{ group.target_summary }}</td>
        <td class="count">{{ group.validation.count if group.validation else group.count }}</td>
        <td class="small">{{ group.validation.why_manual if group.validation and group.validation.why_manual else "" }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  <div data-group="manual">
  {% for group in data.manual_groups %}{% call finding_details(group) %}{% set v = group.validation %}{% if v %}
      <h4>How to validate</h4>
      {% if v.why_manual %}<p class="small"><strong>Why the export cannot settle this:</strong> {{ v.why_manual }}</p>{% endif %}
      <ol>{% for step in v.instructions %}<li>{{ step }}</li>{% endfor %}</ol>
      {% if v.commands %}<p class="small"><strong>Commands that answer it:</strong></p>
      <ul class="small">{% for item in v.commands %}<li><code>{{ item }}</code></li>{% endfor %}</ul>{% endif %}
      {% if v.evidence_required %}<p class="small"><strong>Evidence required:</strong></p>
      <ul class="small">{% for item in v.evidence_required %}<li>{{ item }}</li>{% endfor %}</ul>{% endif %}
      <p class="small"><strong>Pass:</strong> {{ v.pass_criteria }}<br><strong>Fail:</strong> {{ v.fail_criteria }}</p>
      <table class="instance-table">
        <thead><tr><th>#</th><th>Tracker ID</th><th>Target</th><th>Status</th><th>Assessor notes</th></tr></thead>
        <tbody>
          {% for task in v.tasks %}
          <tr>
            <td>{{ loop.index }}</td>
            <td><code>{{ task.id }}</code></td>
            <td>{{ task.device_name or "Unknown" }}{% if task.context_name %} / {{ task.context_name }}{% endif %}</td>
            <td>{{ task.status | replace("_", " ") | title }}</td>
            <td>{{ task.assessor_notes or "" }}{% if task.evidence_record %}<br><strong>Evidence:</strong> {{ task.evidence_record }}{% endif %}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>{% endif %}{% endcall %}{% endfor %}
  </div>
  {% else %}<p>No item in this review needs manual validation.</p>{% endif %}

  <h2 id="custom-checklist">Custom Checklist</h2>
  {% if result.custom_checks %}
  <p><strong>Total:</strong> {{ result.custom_checks | length }} |
     <strong>Passed:</strong> {{ data.checklist_counts.passed }} |
     <strong>Failed:</strong> {{ data.checklist_counts.failed }}
     {% if data.checklist_counts.confirm %}| <strong>Confirm mapping:</strong> {{ data.checklist_counts.confirm }}{% endif %}
     {% if data.checklist_counts.not_assessed %}| <strong>Not assessed:</strong> {{ data.checklist_counts.not_assessed }}{% endif %}</p>
  <table>
    <thead><tr><th>Item</th><th>Expected</th><th>Operator</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>
      {% for item in result.custom_checks %}
      <tr>
        <td>{{ item.title }}</td>
        <td>{{ item.expected }}</td>
        <td>{{ item.operator }}</td>
        <td class="{% if item.status == 'pass' %}pass{% elif item.status == 'fail' %}fail{% else %}manual{% endif %}">
          {% if item.status == 'pass' %}Pass{% elif item.status == 'fail' %}Fail
          {% elif item.status == 'confirm_mapping' %}Confirm mapping
          {% elif item.status == 'unmapped' %}Not assessed
          {% elif item.status == 'unreadable' %}Unreadable
          {% else %}{% if item.passed %}Pass{% else %}Fail{% endif %}{% endif %}</td>
        <td>{{ item.evidence }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p>No custom checklist was supplied for this review.</p>
  {% endif %}

  <h2 id="compliance">Compliance Mapping</h2>
  <p class="notice">One row per framework control. The vulnerabilities themselves are in
     <a href="#technical-findings">Confirmed Vulnerabilities</a> and
     <a href="#manual-validation">Items Requiring Manual Validation</a>, where each one names the
     frameworks it maps to.</p>
  <p class="small">A control fails here because a finding above supports it. It adds no new evidence,
     and one framework control can be satisfied by several checks, so these counts do not match the
     control outcomes in the summary.</p>
  {% if data.requirement_sections %}
  <table>
    <thead><tr><th>Framework</th><th>Control</th><th>Requirement</th><th>Status</th><th>Rating</th><th class="count">Findings</th><th>Supported by</th></tr></thead>
    <tbody>
      {% for section in data.requirement_sections %}
      <tr>
        <td>{{ section.control.framework }}</td>
        <td><code>{{ section.control.control }}</code></td>
        <td class="small">{{ section.control.description }}</td>
        <td><span class="status {{ section.control.status }}">{{ section.control.status }}</span></td>
        <td>{{ section.control.highest_severity }}</td>
        <td class="count">{{ section.total }}</td>
        <td class="small">{{ section.finding_titles }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
    <p>No mapped compliance controls were produced for this review.</p>
  {% endif %}

  <h2 id="appendix">Appendix</h2>
  {% if data.observation_groups %}
  <h3 id="observations">Observations</h3>
  <p class="small">Recorded for context. No pass or fail judgement is made and nothing here needs remediation.</p>
  <table>
    <thead><tr><th>#</th><th>Observation</th><th>Affected targets</th><th class="count">Instances</th><th>What was observed</th></tr></thead>
    <tbody>{% for group in data.observation_groups %}<tr><td class="count">{{ loop.index }}</td><td>{{ group.title }}<br><span class="small"><code>{{ group.rule_id }}</code></span></td>
      <td>{{ group.target_summary }}</td><td class="count">{{ group.count }}</td><td class="small">{{ group.description }}</td></tr>{% endfor %}</tbody>
  </table>
  {% endif %}
  <h3 id="benchmarks">Benchmark basis</h3>
  {% if result.applied_benchmarks %}
  <table>
    <thead>
      <tr><th>Benchmark</th><th>Version</th><th>Category</th><th>Executable Controls</th><th>Source Status</th><th>Coverage Status</th><th>Applies To</th><th>Note</th></tr>
    </thead>
    <tbody>
      {% for item in result.applied_benchmarks %}
      <tr>
        <td>{{ item.name }}</td>
        <td>{{ item.version or "" }}</td>
        <td>{{ item.category }}</td>
        <td>{{ item.executable_control_count }}/{{ item.control_count }}</td>
        <td>{{ item.source_status }}</td>
        <td>{{ item.coverage_status }}</td>
        <td>{{ item.applies_to | join(", ") }}</td>
        <td>{{ item.coverage_note or "" }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <p>No benchmark records were applied to this review.</p>
  {% endif %}
  {% if result.knowledge_versions %}{% set kv = result.knowledge_versions %}
  <p>Catalogs used: rule catalog {{ kv.rule_catalog_version or "unversioned" }} (fingerprint {{ kv.rule_catalog_fingerprint or "n/a" }}); vulnerability catalog {{ kv.vulnerability_catalog_version or "unversioned" }} (fingerprint {{ kv.vulnerability_catalog_fingerprint or "n/a" }}, {{ kv.vulnerability_record_count }} advisories). A finding that differs from an earlier review of the same configuration can be traced to a catalog change by these values.</p>
  {% endif %}

  <h3 id="passed-flows">Passed network-flow test cases</h3>
  {% if data.flow_assessment.passed %}
  <table>
    <thead><tr><th>ID</th><th>Test case</th><th>Question asked</th><th class="count">Rules checked</th><th class="count">Disabled would match</th><th>Scope</th></tr></thead>
    <tbody>
      {% for row in data.flow_assessment.passed %}
      <tr><td>{{ row.id }}</td><td class="pass">{{ row.title }}</td><td class="small">{{ row.question }}</td><td class="count">{{ row.evaluated }}</td><td class="count">{{ row.disabled or "&ndash;" | safe }}</td><td>{{ row.scope }}</td></tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}<p>No network-flow test case passed on the extracted rulebase.</p>{% endif %}

  <p class="small">Coverage matrix details are intentionally excluded from client reports and remain available inside the FICORE consultant workspace.</p>
  </main>
<script>
// A linked control may be collapsed. Open the targeted section (and any
// section containing the target) so a link from the summary tables always
// lands on visible content.
(function () {
  function revealTarget() {
    var id = window.location.hash.slice(1);
    if (!id) { return; }
    var node = document.getElementById(id);
    if (!node) { return; }
    var element = node;
    while (element) {
      if (element.tagName === "DETAILS") { element.open = true; }
      element = element.parentElement;
    }
    node.scrollIntoView();
  }
  window.addEventListener("hashchange", revealTarget);
  // Expand or collapse every vulnerability of one table at once.
  document.addEventListener("click", function (event) {
    var button = event.target.closest ? event.target.closest("button[data-toggle]") : null;
    if (!button) { return; }
    var group = document.querySelector('[data-group="' + button.getAttribute("data-toggle") + '"]');
    if (!group) { return; }
    var open = button.getAttribute("data-open") === "1";
    Array.prototype.forEach.call(group.querySelectorAll(":scope > details.control"), function (item) {
      item.open = open;
    });
  });
  window.addEventListener("DOMContentLoaded", revealTarget);
})();
</script>
</body>
</html>
""",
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
        title.add_run("FICORE Firewall Configuration Review Report").bold = True
        subtitle = document.add_paragraph(
            "Original scan and latest rescan remediation report"
            if result.review_type == "rescan"
            else "Configuration security review with compliance mapping"
        )
        subtitle.style = document.styles["Subtitle"]
        subtitle.paragraph_format.space_after = Pt(4)
        engine_line = document.add_paragraph("Produced by FICORE — Firewall Configuration Review Engine")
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

        document.add_heading("Summary", level=2)
        document.add_paragraph(result.summary)
        if result.review_type == "rescan":
            resolved = sum(item.status == "resolved" for item in result.rescan_verifications)
            document.add_heading("Original Scan vs Latest Rescan", level=2)
            document.add_paragraph(f"Original scan ID: {result.baseline_review_id}")
            document.add_paragraph(
                "This final remediation report verifies only vulnerabilities recorded in the original scan. "
                "Findings discovered only in the latest configuration are not included."
            )
            self._add_table(
                document,
                ["Original vulnerability", "Severity", "Latest rescan status"],
                [[item.title, item.severity.value, item.status.replace("_", " ").upper()] for item in result.rescan_verifications],
                [5200, 1400, 2760],
            )
            document.add_paragraph(
                f"Original findings: {len(result.rescan_verifications)}; resolved: {resolved}; "
                f"still present: {len(result.rescan_verifications) - resolved}."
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
            ],
            [2300, 1200, 5860],
        )
        document.add_heading("Control outcomes", level=3)
        self._add_callout(
            document,
            "One row per control evaluated, matching the Testcase Results table. A control that fired "
            "on many rules counts once here.",
        )
        self._add_table(
            document,
            ["Status", "Controls", "Meaning", "Who acts"],
            [
                ("Fail", data["status_counts"]["fail"], "Configuration evidence shows the control is not met.",
                 "Remediate on the device."),
                ("Pass", data["status_counts"]["pass"], "Configuration evidence shows the control is met, or it does not apply.",
                 "No action."),
                (
                    "Manual",
                    data["status_counts"]["investigate"],
                    "The export cannot settle this control. Not a pass and not a fail.",
                    "Assessor verifies on the device.",
                ),
                (
                    "Info",
                    data["status_counts"]["info"],
                    "An observation recorded for context. No pass or fail judgement is made.",
                    "Read only.",
                ),
            ],
            [1300, 1000, 4660, 2400],
        )
        self._add_callout(
            document,
            "Mapped compliance controls are counted separately in the Compliance section: "
            f"{data['compliance_status_counts']['fail']} fail, "
            f"{data['compliance_status_counts']['pass']} pass, "
            f"{data['compliance_status_counts']['investigate']} manual, "
            f"{data['compliance_status_counts']['informational']} informational. "
            "That is a different population — "
            "one benchmark control can be satisfied by several checks — so the two tables are not "
            "expected to agree.",
        )

        document.add_heading("Contents", level=2)
        for number, item in enumerate(
            [
                "Summary",
                "How to Read This Report",
                "Audit Scope",
                "Analysis Coverage and Limitations",
                "Risk Priority",
                "Confirmed Vulnerabilities",
                "Items Requiring Manual Validation",
                "Custom Checklist",
                "Compliance Mapping",
                "Appendix \u2014 observations, benchmark basis and passed network-flow test cases",
            ],
            start=1,
        ):
            document.add_paragraph(f"{number}. {item}", style=None)

        document.add_heading("How to Read This Report", level=2)
        self._add_callout(
            document,
            "This report is based on the active FICORE executable controls and extracted "
            "configuration evidence. It is not a full PCI DSS, NIST, CIS, or STIG certification "
            "report unless the complete official benchmark package has been imported, mapped to "
            "executable checks, and reviewed by an authorized assessor.",
        )
        self._add_table(
            document,
            ["Convention", "Description"],
            [
                ("Severity", "Critical could enable administrative compromise or severe loss of control; High is a "
                 "significant exposure with practical attack or outage potential; Medium is a meaningful weakness "
                 "with limiting conditions; Low is a hygiene issue or minor information leakage; Info is an "
                 "observation for awareness."),
                ("Priority", "Where the finding actually sits: P1 fix first, P2 plan now, P3 schedule, P4 "
                 "housekeeping. Internet-facing and untrusted exposure raise it; internal-only and "
                 "hard-to-exploit conditions lower it."),
                ("Proof of concept", "Each finding shows up to three excerpts of the configuration export as it "
                 "sits in the file: line numbers down the side, the block the setting belongs to, and the line "
                 "the finding rests on highlighted and marked \u25c0 finding. The most exposed instances are "
                 "shown; every other instance quotes its own line in the finding's evidence table."),
                ("Config proof", "The export line the check read, quoted verbatim with its line number. \"Not "
                 "configured in the export\" means the finding is the absence of a setting, so there is no line "
                 "to quote; \"Computed across several statements\" means no single line states it."),
                ("Platform commands", "Change commands use placeholders in angle brackets for the engineer to "
                 "fill in. Nothing is executed by this tool; every change should follow normal change control."),
                ("Consultant review", "Items requiring environmental, physical, or procedural validation are "
                 "listed in the Action Tracker and must be confirmed by the reviewer."),
            ],
            [2200, 7160],
        )

        document.add_heading("Audit Scope", level=2)
        self._add_table(
            document,
            ["Device", "Name", "Context", "OS", "Type"],
            [
                (
                    item.device_type or item.vendor.value,
                    item.device_name or item.system_settings.hostname or "Unknown",
                    item.context_name or "Default",
                    " ".join(part for part in [item.os_name, item.os_version] if part) or "Unknown",
                    "Virtual" if item.is_virtual else "Physical",
                )
                for item in result.inventory_contexts
            ],
            [1900, 1900, 1800, 2400, 1360],
        )

        document.add_heading("Findings per audited device", level=3)
        self._add_callout(
            document,
            "Which of the audited targets carries the risk. Controls counts distinct security "
            "conditions — a control firing on 60 rules is one problem to fix, not 60 — and instances "
            "counts the rules, interfaces and settings they apply to. The highest rating is taken from "
            "confirmed findings only.",
        )
        self._add_table(
            document,
            ["Name", "Context", "Rules", "Controls", "Instances", "Highest rating"],
            [
                (
                    row["name"], row["context"], row["rules"], row["controls"],
                    row["instances"], row["highest"] + (" + manual" if row["manual"] else ""),
                )
                for row in data["device_finding_rows"]
            ],
            [2100, 2000, 900, 1000, 1100, 2260],
        )

        document.add_heading("Analysis Coverage and Limitations", level=2)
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
        flow = data["flow_assessment"]
        document.add_heading("Rule-level analysis", level=3)
        document.add_paragraph(
            f"Network-flow test cases: {flow['counts']['fail']} failed, {flow['counts']['pass']} passed, "
            f"{flow['counts']['not_assessed']} not assessed, over {flow['evaluated_rule_count']} enabled allow "
            "rules. Failures are reported under Confirmed Vulnerabilities; passes are listed in the Appendix.",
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
        for note in [*result.policy_conflict_summary.not_analysed, *result.reachability_summary.not_analysed]:
            document.add_paragraph(f"Not assessed: {note}", style="List Bullet")

        document.add_heading("Risk Priority", level=2)
        risk = data["risk_summary"]
        if risk["has_data"]:
            self._add_callout(document, risk["basis"])
            self._add_table(
                document,
                ["Band", "What it means", "Findings"],
                [
                    (band, meaning, risk["bands"].get(band, 0))
                    for band, meaning in (
                        ("P1", "Fix first \u2014 high impact and reachable across a trust boundary."),
                        ("P2", "Plan now \u2014 significant impact, or an easy weakness on an exposed path."),
                        ("P3", "Schedule \u2014 real but either contained or hard to exploit."),
                        ("P4", "Housekeeping \u2014 hygiene and record-keeping."),
                    )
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
            self._add_callout(
                document,
                "This review carries no risk rating, so its findings are not prioritised. Reviews "
                "produced before risk rating was added show this; re-run the scan on the same "
                "configuration to prioritise them. Severity below is the control's own rating and "
                "does not account for where the affected rule sits.",
            )

        document.add_heading("Confirmed Vulnerabilities", level=2)
        document.add_paragraph(
            "Every condition the configuration evidence confirms, one row per vulnerability, most urgent "
            "first. Network-flow test cases are included: where one tests the same condition as a finding it "
            "is stated inside that finding, and where it tests something no finding covers it is a row of its "
            "own. Items the export cannot settle are in Items Requiring Manual Validation."
        )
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

        document.add_heading("Items Requiring Manual Validation", level=2)
        if data["manual_groups"]:
            document.add_paragraph(
                "The export cannot settle these. Each is neither a pass nor a fail until an assessor checks it "
                "on the device and records the evidence; a failed check is then treated as a confirmed "
                "vulnerability. The same items are rows of the Action tracker workbook."
            )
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

        document.add_heading("Custom Checklist", level=2)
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

        document.add_heading("Compliance Mapping", level=2)
        self._add_callout(
            document,
            "One row per framework control, and nothing else: the findings themselves are in the "
            "single findings table above, where each one carries the frameworks it maps to. This "
            "section used to restate every finding again under every framework it touched, which "
            "scattered the vulnerabilities instead of listing them. A control fails here because a "
            "finding above supports it; it adds no new evidence, and one framework control can be "
            "satisfied by several checks, so these counts do not match the control outcomes in the "
            "summary.",
        )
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

        document.add_heading("Appendix", level=2)
        if data["observation_groups"]:
            document.add_heading("Observations", level=3)
            document.add_paragraph(
                "Recorded for context. No pass or fail judgement is made and nothing here needs remediation."
            )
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
        label = footer.add_run("FICORE — Firewall Configuration Review Engine    Page ")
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
            return f"{label}{line_ref}: {evidence.raw_snippet}{context}"
        if evidence.proof_status == "absent_from_export":
            return "Not configured in the export."
        if evidence.proof_status == "derived":
            return "Computed across several statements."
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
                if not poc["lines"] and poc["context"]:
                    note = document.add_paragraph(self._docx_text(f"Read from {poc['context']}."))
                    note.runs[0].font.size = Pt(8.5)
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

    def _add_callout(self, document: Document, text: str) -> None:
        table = document.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.LEFT
        table.autofit = False
        self._set_table_widths(table, [9360])
        cell = table.rows[0].cells[0]
        cell.text = ""
        paragraph = cell.paragraphs[0]
        paragraph.paragraph_format.space_after = Pt(0)
        run = paragraph.add_run(text)
        run.font.size = Pt(10)
        self._shade_cell(cell, "F3F7FF")
        self._set_cell_margins(cell, top=120, bottom=120, start=160, end=160)
        document.add_paragraph()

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
        return data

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
        for rule_id, validation in validations.items():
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
            "description": f"{row['question']} {row['rationale']}".strip(),
            "impact": "",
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
                "name": context.device_name or context.system_settings.hostname or "Unknown",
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
            target = finding.context_name or finding.device_name or "Unknown"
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
                    }
                )
        return chosen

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
        targets = len(result.inventory_contexts) or 1
        instances = len(result.findings)
        bands = result.risk_summary.band_counts or {}
        fix_first = bands.get("P1", 0)
        plan_now = bands.get("P2", 0)

        parts = [
            f"This review found {_plural(controls, 'distinct finding')} across "
            f"{_plural(targets, 'review target')}, affecting "
            f"{_plural(instances, 'rule, interface or setting', 'rules, interfaces or settings')}."
        ]
        # Lead with what to do, not with how much there is: the severity counts
        # below are instances and read as a far worse device than the evidence
        # supports if they come first.
        if fix_first or plan_now:
            parts.append(
                f"{_plural(fix_first, 'finding')} {'is' if fix_first == 1 else 'are'} rated P1 and should be "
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
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
