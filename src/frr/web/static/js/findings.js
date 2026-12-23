// Results: findings register, finding panel, checklist, compliance, flow test cases.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

function renderResult() {
  resetFindingFilters();
  const result = state.result;
  const findings = result.findings || [];
  elements.emptyState.classList.add("hidden");
  elements.summaryBlock.classList.remove("hidden");
  const counts = result.finding_status_counts || {};
  const severityCounts = (result.findings || []).reduce((acc, finding) => { acc[finding.severity] = (acc[finding.severity] || 0) + 1; return acc; }, {});
  // Same sentence the report writes. The workspace used to build its own copy,
  // which kept the "33 distinct finding(s) across 1 review target(s)" wording
  // and the run-on clauses after the report had dropped both, so the two halves
  // of the product described the same review differently.
  const bands = (result.risk_summary || {}).band_counts || {};
  const fixFirst = bands.P1 || 0;
  const planNow = bands.P2 || 0;
  const distinct = new Set((result.findings || []).map((finding) => controlIdOf(finding) || finding.title)).size;
  const targetCount = (result.inventory_contexts || []).length || 1;
  const parts = [
    `This review found ${plural(distinct, "distinct finding")} across ${plural(targetCount, "review target")}, ` +
      `affecting ${plural((result.findings || []).length, "rule, interface or setting", "rules, interfaces or settings")}.`,
  ];
  const rated = (result.findings || []).some((finding) => finding.risk);
  if (fixFirst || planNow) {
    parts.push(
      `${plural(fixFirst, "finding")} ${fixFirst === 1 ? "is" : "are"} rated P1 and should be fixed first; ` +
        `${planNow} ${planNow === 1 ? "is" : "are"} rated P2 and should be planned now.`
    );
  } else if (!rated) {
    // Saying nothing here is how a stale review came to look like a clean one.
    parts.push(
      "This review was produced before risk rating was added, so its findings carry no priority. " +
        "Re-run the scan on the same configuration to prioritise them."
    );
  }
  const severityText = Object.entries(severityCounts)
    .map(([name, count]) => `${name.charAt(0).toUpperCase() + name.slice(1)} ${count}`)
    .join(", ");
  if (severityText) parts.push(`Severity across all instances: ${severityText}.`);
  const statusText = Object.entries(counts)
    .map(([name, count]) => `${name.replaceAll("_", " ")} ${count}`)
    .join(", ");
  if (statusText) parts.push(`Assessment status: ${statusText}.`);
  parts.push(
    "Controls marked MANUAL could not be settled from the export and require assessor evidence " +
      "before the final security conclusion is closed."
  );
  // A configuration extracted from a Word/PDF document says so first: line
  // numbers refer to the extracted copy, not to the document's pages.
  if (result.source_document?.summary) parts.unshift(result.source_document.summary);
  elements.summaryBlock.textContent = result.review_type === "rescan" ? result.summary : parts.join(" ");
  paintHeadlineMetrics(result, findings);
  state.lastReport = null;
  renderReportLocation();

  for (const button of [
    elements.htmlReportButton,
    elements.docxReportButton,
    elements.pdfReportButton,
    elements.xlsxReportButton,
  ]) {
    button.disabled = false;
  }

  renderFindingControls(findings);
  renderFilteredFindings();
  window.setTimeout(openFindingFromHash, 0);
  renderInventory(result.inventory, result.inventory_contexts || []);
  renderNetworkMap(result.topology);
  // Each review has its own conversation.
  renderAssistantConversation();
  renderAnalysisCoverage(result.analysis_coverage, result.manual_validation_tasks || [], result.finding_status_counts || {});
  renderChecklist(result.custom_checks || []);
  renderCompliance(result.compliance_summary);
  renderRelationships();
  renderFlowTestCases(result.flow_assessment);
  renderUnderstanding(result);
}

function renderReportLocation() {
  if (!state.lastReport?.id) {
    elements.reportLocationPanel.classList.add("hidden");
    elements.reportLocationText.textContent = "No report generated yet.";
    elements.reportStoredDownloadButton.disabled = true;
    return;
  }

  elements.reportLocationPanel.classList.remove("hidden");
  elements.reportLocationText.textContent = `${state.lastReport.format} saved in Stored files > ${formatReportPath(
    state.lastReport.id
  )}`;
  elements.reportStoredDownloadButton.disabled = false;
}

function formatReportPath(fileId) {
  return String(fileId || "").replace(/^_?reports\//, "reports/");
}

function currentTimestamp() {
  const now = new Date();
  const pad = (value) => String(value).padStart(2, "0");
  return `${now.getUTCFullYear()}${pad(now.getUTCMonth() + 1)}${pad(now.getUTCDate())}${pad(
    now.getUTCHours()
  )}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
}

/** The file name the server gave a download, from Content-Disposition. */
function downloadName(response) {
  const header = response.headers.get("Content-Disposition") || "";
  const encoded = header.match(/filename\*=UTF-8''([^;]+)/i);
  if (encoded) {
    try { return decodeURIComponent(encoded[1]); } catch (error) { return ""; }
  }
  const plain = header.match(/filename="?([^";]+)"?/i);
  return plain ? plain[1] : "";
}

function timestampFromStoredFile(filename) {
  const match = String(filename || "").match(/^(\d{14})-/);
  return match ? match[1] : "";
}

function reviewNameFromFile(filename) {
  const cleaned = String(filename || "")
    .replace(/^No file selected$/i, "")
    .replace(/^\d{14}-[a-f0-9]{8}-/i, "")
    .replace(/\.[^.]+$/, "")
    .replace(/(-config|-checklist|-frr-report|_report)$/i, "")
    .trim();
  return cleaned || "frr-review";
}

function switchWorkspaceTab(tabName) {
  const panels = {
    dashboard: elements.dashboardWorkspacePanel,
    upload: elements.uploadWorkspacePanel,
    results: elements.resultsWorkspacePanel,
    relationships: elements.relationshipsWorkspacePanel,
    rescan: elements.rescanWorkspacePanel,
    stored: elements.storedWorkspacePanel,
    admin: elements.adminWorkspacePanel,
    profile: elements.profileWorkspacePanel,
    help: elements.helpWorkspacePanel,
  };
  const buttons = {
    dashboard: elements.dashboardWorkspaceButton,
    upload: elements.uploadWorkspaceButton,
    results: elements.resultsWorkspaceButton,
    relationships: elements.relationshipsWorkspaceButton,
    rescan: elements.rescanWorkspaceButton,
    stored: elements.storedWorkspaceButton,
    admin: elements.adminWorkspaceButton,
    profile: elements.profileWorkspaceButton,
    help: elements.helpWorkspaceButton,
  };
  Object.entries(panels).forEach(([name, panel]) => {
    panel.classList.toggle("hidden", name !== tabName);
  });
  Object.entries(buttons).forEach(([name, button]) => {
    button.classList.toggle("active", name === tabName);
  });
  if (tabName === "dashboard") {
    startDashboardRefresh();
  } else {
    stopDashboardRefresh();
  }
  if (tabName === "stored") {
    loadStoredFiles();
  }
  if (tabName === "rescan") {
    loadReviewHistory(true);
  }
  // The tiles summarise a result, so they belong with the result. Upload and
  // Rescan both switch to Results the moment one exists, which means the tiles
  // were only ever seen there reading "Not reviewed / 0 / 0 / 0" -- 135px of
  // zeros above the configuration window, which wants the height.
  document.querySelector(".metrics-row").classList.toggle("hidden", tabName !== "results");

  if (tabName === "admin") {
    // A consultant has no Knowledge sub-tab, so Administration always opens on
    // Users for them rather than on a panel that is not there.
    const current = document.querySelector("[data-admin-tab].active");
    const usable =
      current && !current.classList.contains("hidden") ? current.dataset.adminTab : "users";
    switchAdminTab(usable);
  }
  if (tabName === "profile") {
    renderProfile();
  }
  if (tabName === "relationships") {
    paintRelationshipsPage();
  }
}

/** The Network map page: the open review's name, or how to open one. */
function paintRelationshipsPage() {
  const result = state.result;
  document.querySelector("#relationshipsEmpty")?.classList.toggle("hidden", Boolean(result));
  const line = document.querySelector("#relationshipsReview");
  if (line) {
    line.innerHTML = result
      ? `Review of ${entityTag(deviceKindOf(result.vendor, result.device_kind), result.inventory?.device_name || "the device")}${state.reviewName && state.reviewName !== result.inventory?.device_name ? ` · ${escapeHtml(state.reviewName)}` : ""}`
      : "";
  }
  if (!result) {
    elements.netmapCard?.classList.add("hidden");
    return;
  }
  // The canvas measures its width when drawn; the page was hidden until now.
  state.netmapView = null;
  paintNetworkMap();
}

function renderFindingControls(findings) {
  elements.findingsControls.classList.toggle("hidden", !findings.length);
  const firewalls = [...new Set(findings.map(findingTarget))].sort();
  elements.findingFirewallFilter.innerHTML = [
    '<option value="all">All devices</option>',
    ...firewalls.map((name) => `<option value="${escapeAttribute(name)}">${escapeHtml(name)}</option>`),
  ].join("");
  elements.findingFirewallFilter.value = firewalls.includes(state.findingFirewall) ? state.findingFirewall : "all";
  // One entry per condition, not per instance. Listing every instance gave a
  // 350-row dropdown for 39 distinct conditions on one device, the same name
  // repeating dozens of times -- and it contradicted the rest of the workspace,
  // which counts a condition once however many rules it affects.
  const seen = new Map();
  findings.forEach((finding, index) => {
    const key = controlIdOf(finding) || finding.title;
    if (!seen.has(key)) {
      seen.set(key, { index, finding, count: 0 });
    }
    seen.get(key).count += 1;
  });
  const entries = [...seen.values()].sort(
    (a, b) =>
      severityRank(a.finding.severity) - severityRank(b.finding.severity) ||
      b.count - a.count
  );
  elements.findingJumpSelect.innerHTML = [
    '<option value="">Select finding</option>',
    ...entries.map(({ index, finding, count }) => {
      const name = finding.title.split(":")[0].trim();
      const affected = count > 1 ? ` (${count})` : "";
      return `<option value="${index}">${escapeHtml(
        finding.severity.toUpperCase()
      )} - ${escapeHtml(name)}${affected}</option>`;
    }),
  ].join("");
}

function renderFilteredFindings() {
  const findings = filteredFindings();
  const verifications = state.result?.rescan_verifications || [];
  const verificationTable = verifications.length ? `<section class="coverage-card"><h3>Original vulnerability verification</h3><div class="table-scroll"><table><thead><tr><th>Original vulnerability</th><th>Severity</th><th>Verification</th></tr></thead><tbody>${verifications.map((item) => `<tr><td>${escapeHtml(item.title)}</td><td>${escapeHtml(item.severity)}</td><td><span class="status-badge">${item.status === "resolved" ? "RESOLVED" : item.status === "not_verified" ? "NOT VERIFIED" : "STILL PRESENT"}</span></td></tr>`).join("")}</tbody></table></div><p class="muted-text">Only findings from the selected original scan are included. New findings detected during analysis are excluded from this rescan.</p></section>` : "";
  if (!state.result?.findings?.length) {
    elements.findingsList.innerHTML = verificationTable || '<p class="muted-text">No findings generated.</p>';
    return;
  }
  const statusLegend = `<details class="status-legend"><summary>What FAIL, PASS, MANUAL and INFO mean</summary><div class="table-scroll"><table><thead><tr><th>Status</th><th>Meaning</th><th>Who acts</th></tr></thead><tbody>
    <tr><td class="status-fail">FAIL</td><td>Configuration evidence shows the control is not met.</td><td>Remediate on the device.</td></tr>
    <tr><td class="status-pass">PASS</td><td>Configuration evidence shows the control is met, or it does not apply.</td><td>No action.</td></tr>
    <tr><td class="status-manual">MANUAL</td><td>The export does not contain enough evidence to decide. Not a pass and not a fail.</td><td>Assessor verifies on the device and records evidence.</td></tr>
    <tr><td class="status-info">INFO</td><td>An observation recorded for context. No pass or fail judgement is made.</td><td>Read only.</td></tr>
  </tbody></table></div></details>`;
  elements.findingsList.innerHTML = findings.length
    ? verificationTable + renderFindingRegister(findings) + statusLegend
    : (state.findingSeverity === "critical"
      ? '<p class="muted-text">No Critical findings were detected from the supplied configuration evidence.</p>'
      : '<p class="muted-text">No findings match the selected filters.</p>');
}

// ----- findings register ----------------------------------------------------
//
// The tab used to render every finding as a full card inside the page: about
// 1,600px each, so opening one control of 11 shadowed rules made the page
// 22,895px long and opening every control made it 411,667px. The register is
// one compact row per control, expanding to one row per instance; a finding's
// detail opens in a panel over the list with its own scroll.


function findingResult(finding, taskByFinding = findingTaskIndex()) {
  const task = taskByFinding[finding.id];
  if (finding.assessment_status === "confirmed") return "FAIL";
  if (finding.assessment_status === "informational") return "INFO";
  if (task?.status === "pass") return "PASS";
  if (task?.status === "fail") return "FAIL";
  // The export cannot settle the control; an assessor must verify it.
  return "MANUAL";
}

function findingTaskIndex() {
  return Object.fromEntries((state.result?.manual_validation_tasks || []).map((task) => [task.finding_id, task]));
}

function findingTarget(finding) {
  return finding.context_name || finding.device_name || "Default";
}

/** The part of the title that names this instance -- the rule, the setting. */
function findingInstanceLabel(finding) {
  const at = finding.title.indexOf(":");
  return at >= 0 ? finding.title.slice(at + 1).trim() : finding.title;
}

function resultPill(result) {
  return `<span class="result-pill result-${escapeAttribute(result.toLowerCase())}">${escapeHtml(result)}</span>`;
}

function severityPill(severity) {
  return `<span class="severity-chip ${escapeAttribute(severity)}">${escapeHtml(severity)}</span>`;
}

// The band alone: a bare score beside it read as an instance count. The score
// is shown in the finding panel, next to the reasons that produce it.
function priorityChip(band) {
  if (!band) return '<span class="muted-text">&mdash;</span>';
  return `<span class="risk-chip risk-${escapeAttribute(band)}">${escapeHtml(band)}</span>`;
}

function firewallChips(targets) {
  const shown = targets.slice(0, 2).map((name) => `<span class="fw-chip fw-chip-tagged" title="${escapeAttribute(name)}"><b class="ent-mini ent-${ENTITY_KINDS[targetKind(name)]?.family || "device"}">${escapeHtml(entityTagLabel(targetKind(name)))}</b><span class="fw-chip-name">${escapeHtml(name)}</span></span>`).join("");
  return shown + (targets.length > 2 ? `<span class="fw-chip fw-chip-more">+${targets.length - 2}</span>` : "");
}

/**
 * Why an instance ranks above its siblings, on the row itself: most of a
 * control's instances score alike, and the ones reachable from the internet
 * or an untrusted zone are the reason the order changes.
 */
function exposureChip(finding) {
  const risk = finding.risk;
  if (!risk || !["internet", "untrusted"].includes(risk.exposure)) return "";
  const label = risk.exposure === "internet" ? "Internet-facing" : "Untrusted zone";
  const direction = ["inbound", "outbound"].includes(risk.exposure_direction) ? ` \u00b7 ${risk.exposure_direction}` : "";
  return ` <span class="exposure-chip exposure-${escapeAttribute(risk.exposure)}" title="Priority raised: reachable from ${escapeAttribute(risk.exposure === "internet" ? "the internet" : "an untrusted zone")}">${label}${direction}</span>`;
}

function stateTag(finding) {
  return finding.configuration_state
    ? ` <span class="status-badge state-${escapeAttribute(finding.configuration_state)}">${escapeHtml(finding.configuration_state.replaceAll("_", " "))}</span>`
    : "";
}

/** Actionable severities first, then risk: the order the report uses. */
function priorityCompare(a, b) {
  const block = (severity) => (severityRank(severity) <= 2 ? 0 : 1);
  return (
    block(a.severity) - block(b.severity) ||
    (b.score ?? -1) - (a.score ?? -1) ||
    severityRank(a.severity) - severityRank(b.severity)
  );
}

/** Worst severity first, then risk: the report's order. */
function severityCompare(a, b) {
  return severityRank(a.severity) - severityRank(b.severity) || (b.score ?? -1) - (a.score ?? -1);
}

function registerCompare(a, b) {
  const { key, dir } = state.findingSort;
  let order = 0;
  if (key === "severity") order = severityCompare(a, b);
  else if (key === "instances") order = (b.count ?? 1) - (a.count ?? 1);
  else if (key === "finding") order = a.title.localeCompare(b.title);
  else order = priorityCompare(a, b);
  order = order || (b.count ?? 1) - (a.count ?? 1) || a.title.localeCompare(b.title);
  return dir === "asc" ? -order : order;
}

function instanceItem(finding, taskByFinding) {
  return {
    finding,
    title: findingInstanceLabel(finding),
    severity: finding.severity,
    band: finding.risk?.band || null,
    score: finding.risk?.score ?? null,
    result: findingResult(finding, taskByFinding),
    target: findingTarget(finding),
  };
}

function buildControlRows(findings, taskByFinding) {
  const groups = new Map();
  findings.forEach((finding) => {
    const key = controlIdOf(finding);
    if (!groups.has(key)) {
      // `band: null`, not "P4": a review stored before risk rating carries no
      // risk, and defaulting to P4 called three HIGH findings housekeeping.
      groups.set(key, { key, title: finding.title.split(":")[0].trim(), severity: finding.severity, band: null, score: null, items: [], results: new Set(), targets: [] });
    }
    const group = groups.get(key);
    const item = instanceItem(finding, taskByFinding);
    group.items.push(item);
    group.results.add(item.result);
    if (!group.targets.includes(item.target)) group.targets.push(item.target);
    // The worst instance speaks for the control, as it does in the report.
    if (severityRank(finding.severity) < severityRank(group.severity)) group.severity = finding.severity;
    if (item.score !== null && (group.score === null || item.score > group.score)) {
      group.score = item.score;
      group.band = item.band;
    }
  });
  return [...groups.values()].map((group) => {
    group.count = group.items.length;
    group.items.sort((a, b) => severityCompare(a, b) || a.title.localeCompare(b.title));
    return group;
  });
}

function registerHeader(showCount = true) {
  const sortable = (key, label, cls = "") => {
    const active = state.findingSort.key === key;
    const arrow = active ? (state.findingSort.dir === "desc" ? " ↓" : " ↑") : "";
    return `<th class="${cls}${active ? " sort-active" : ""}"><button type="button" class="sort-button" data-sort="${key}">${label}${arrow}</button></th>`;
  };
  return `<thead><tr>
    <th class="reg-caret-col"></th>
    ${sortable("priority", "Priority", "reg-priority-col")}
    ${sortable("finding", "Finding")}
    ${sortable("severity", "Severity")}
    <th>Result</th>
    <th>Device</th>
    ${showCount ? sortable("instances", "Instances", "count-col") : '<th class="count-col">Rule</th>'}
  </tr></thead>`;
}

/**
 * One instance. Under a control row it carries only what the control row does
 * not already say: severity and result never differ between instances of one
 * control, so repeating "P2 HIGH FAIL" on 88 rows was noise. The priority
 * band is shown only where it differs from the control's -- an exception
 * worth seeing. Rows standing alone (All findings, By rule) show everything.
 */
/** One line under a rule-pair row saying why, so the list is readable without opening each. */
function findingReason(finding) {
  const why = finding.rule_relation?.summary;
  if (!why) return "";
  const tone = finding.rule_relation.verdict_kind === "conflict_permits" || finding.rule_relation.verdict_kind === "temporary_made_permanent" ? " is-serious" : "";
  return `<small class="reg-reason${tone}">${escapeHtml(why)}</small>`;
}

function instanceRow(item, cls = "reg-instance", label = item.title, parent = null, order = "") {
  const finding = item.finding;
  const rule = finding.policy_sequence != null || finding.policy_position != null
    ? `<span title="Place in the rule list${RULE_NUMBER_WORD[state.result?.vendor] && finding.policy_sequence != null ? `; ${RULE_NUMBER_WORD[state.result?.vendor]} in the configuration: ${finding.policy_sequence}` : ""}">${escapeHtml(ruleNumber(finding.policy_position, finding.policy_sequence))}</span>`
    : "";
  const priority = !parent ? priorityChip(item.band) : item.band && item.band !== parent.band ? priorityChip(item.band) : "";
  const severity = !parent || item.severity !== parent.severity ? severityPill(item.severity) : "";
  const result = !parent || parent.results.size > 1 ? resultPill(item.result) : "";
  return `<tr class="reg-row ${cls}" data-open-finding="${escapeAttribute(finding.id)}" data-order="${escapeAttribute(order)}" tabindex="0">
    <td class="reg-caret"></td>
    <td class="reg-priority">${priority}</td>
    <td class="reg-title">${label === item.title ? entityTag(findingSubjectKind(finding), label) : `<span>${escapeHtml(label)}</span>`}${stateTag(finding)}${exposureChip(finding)}${findingReason(finding)}</td>
    <td>${severity}</td>
    <td>${result}</td>
    <td>${firewallChips([item.target])}</td>
    <td class="count-col mono">${rule}</td>
  </tr>`;
}

function controlBody(group, expandKey) {
  const single = group.count === 1;
  const open = !single && state.expandedControls.has(expandKey);
  const results = ["FAIL", "MANUAL", "PASS", "INFO"].filter((r) => group.results.has(r)).map(resultPill).join(" ");
  // Previous / Next in the panel walk this control's instances.
  state.panelOrders[expandKey] = { ids: group.items.map((item) => item.finding.id), label: group.title };
  const action = single
    ? `data-open-finding="${escapeAttribute(group.items[0].finding.id)}" data-order="${escapeAttribute(expandKey)}"`
    : `data-toggle-control="${escapeAttribute(expandKey)}" aria-expanded="${open}"`;
  const shown = open ? group.items.slice(0, state.expandedLimits[expandKey] || FINDING_PAGE) : [];
  const more = open && group.items.length > shown.length
    ? `<tr class="reg-more"><td></td><td colspan="6"><button type="button" class="link-button" data-expand-more="${escapeAttribute(expandKey)}">${moreLabel(group.items.length - shown.length, "instances")}</button></td></tr>`
    : "";
  return `<tbody class="reg-control${open ? " is-open" : ""}" id="group-${escapeAttribute(group.key.toLowerCase())}" data-control="${escapeAttribute(group.key)}">
    <tr class="reg-row reg-control-row" ${action} tabindex="0">
      <td class="reg-caret">${single ? "" : `<span class="caret">${open ? "▾" : "▸"}</span>`}</td>
      <td class="reg-priority">${priorityChip(group.band)}</td>
      <td class="reg-title"><span>${escapeHtml(group.title)}</span>${single ? stateTag(group.items[0].finding) : ""}<small class="mono">${escapeHtml(group.key)}</small></td>
      <td>${severityPill(group.severity)}</td>
      <td>${results}</td>
      <td>${firewallChips(group.targets)}</td>
      <td class="count-col">${group.count}</td>
    </tr>
    ${shown.map((item) => instanceRow(item, "reg-instance", item.title, group, expandKey)).join("")}
    ${more}
  </tbody>`;
}

function policyNameIndex() {
  const names = {};
  (state.result?.inventory_contexts || []).forEach((context) => {
    (context.security_policies || []).forEach((policy) => {
      names[policy.id] = { name: policy.name, sequence: policy.sequence, position: policy.position, context: context.context_name || context.device_name || "" };
    });
  });
  return names;
}

function renderFindingRegister(findings) {
  const taskByFinding = findingTaskIndex();
  const controls = buildControlRows(findings, taskByFinding).sort(registerCompare);
  const firewalls = [...new Set(findings.map(findingTarget))];
  const policies = policyNameIndex();
  const ruleOf = (finding) => (finding.evidence || []).map((e) => e.location).find((location) => policies[location]);
  const ruleCount = new Set(findings.map(ruleOf).filter(Boolean)).size;
  const counts = { control: controls.length, all: findings.length, firewall: firewalls.length, rule: ruleCount };
  const toggle = FINDING_VIEWS.map(
    ([key, label]) =>
      `<button type="button" class="view-toggle${state.findingView === key ? " active" : ""}" data-finding-view="${key}">${label} <span>${counts[key]}</span></button>`
  ).join("");
  const sortLabel = { priority: "priority — highest risk first", severity: "severity — worst first, then priority", instances: "instances", finding: "name" }[state.findingSort.key];

  // The order the panel steps through with Previous / Next: the order shown,
  // narrowed to the control or rule a finding was opened from.
  const order = [];
  state.panelOrders = {};
  let body = "";
  if (state.findingView === "all") {
    const items = findings.map((f) => instanceItem(f, taskByFinding)).sort(registerCompare);
    const shown = items.slice(0, state.findingLimit);
    shown.forEach((item) => order.push(item.finding.id));
    state.panelOrders.all = { ids: shown.map((item) => item.finding.id), label: "all findings" };
    body = `<tbody>${shown.map((item) => instanceRow(item, "reg-flat", item.title, null, "all")).join("")}</tbody>` + registerMore(items.length - shown.length);
  } else if (state.findingView === "firewall") {
    body = firewalls.sort().map((firewall) => {
      const own = findings.filter((f) => findingTarget(f) === firewall);
      const groups = buildControlRows(own, taskByFinding).sort(registerCompare);
      groups.forEach((g) => g.items.forEach((item) => order.push(item.finding.id)));
      return `<tbody class="reg-section"><tr><th colspan="7">${escapeHtml(firewall)} <span>${plural(own.length, "finding")} · ${plural(groups.length, "control")}</span></th></tr></tbody>`
        + groups.map((group) => controlBody(group, `${firewall}|${group.key}`)).join("");
    }).join("");
  } else if (state.findingView === "rule") {
    const byRule = new Map();
    findings.forEach((f) => {
      const rule = ruleOf(f);
      if (rule) {
        if (!byRule.has(rule)) byRule.set(rule, []);
        byRule.get(rule).push(f);
      }
    });
    const rules = [...byRule.entries()]
      .map(([id, list]) => ({ id, list: list.map((f) => instanceItem(f, taskByFinding)).sort(severityCompare) }))
      .sort((a, b) => b.list.length - a.list.length || severityCompare(a.list[0], b.list[0]));
    const shown = rules.slice(0, state.findingLimit);
    body = shown.map(({ id, list }) => {
      const policy = policies[id];
      list.forEach((item) => order.push(item.finding.id));
      state.panelOrders[`rule:${id}`] = { ids: list.map((item) => item.finding.id), label: `rule ${policy.name}` };
      return `<tbody class="reg-section"><tr><th colspan="7"><span class="mono">${escapeHtml(ruleNumber(policy.position, policy.sequence))}</span> ${escapeHtml(policy.name)} <span>${escapeHtml(policy.context)} · ${plural(list.length, "finding")}</span></th></tr></tbody>`
        + `<tbody>${list.map((item) => instanceRow(item, "reg-instance", item.finding.title.split(":")[0].trim(), null, `rule:${id}`)).join("")}</tbody>`;
    }).join("") + registerMore(rules.length - shown.length, "rules");
  } else {
    controls.forEach((g) => g.items.forEach((item) => order.push(item.finding.id)));
    body = controls.map((group) => controlBody(group, group.key)).join("");
  }
  state.panelOrder = order;

  return `<section class="finding-register">
    <div class="register-head">
      <div class="view-toggles" role="tablist">${toggle}</div>
      <div class="register-meta">
        <span>Sorted by ${escapeHtml(sortLabel)}</span>
        <details class="scoring-logic"><summary>How priority is scored</summary>
          <p><strong>Severity</strong> is the control's rating and never changes. <strong>Priority</strong> (P1–P4 and a score) places that severity where the rule or setting actually sits: internet-facing and untrusted exposure raise it, internal-only and hard-to-exploit conditions lower it. Open a finding to see the reasons for its score.</p>
          <p>P1 fix first · P2 plan now · P3 schedule · P4 housekeeping. Critical, high and medium are listed before low and info whatever their score.</p>
        </details>
      </div>
    </div>
    <div class="table-scroll"><table class="register-table">${registerHeader(state.findingView !== "all" && state.findingView !== "rule")}${body}</table></div>
  </section>`;
}

/** "Show the remaining 38 instances", or "Show 50 more of 120 remaining ...". */
function moreLabel(remaining, noun) {
  return remaining <= FINDING_PAGE
    ? `Show the remaining ${remaining} ${noun}`
    : `Show ${FINDING_PAGE} more of ${remaining} remaining ${noun}`;
}

function registerMore(remaining, noun = "findings") {
  return remaining > 0
    ? `<tbody><tr class="reg-more"><td></td><td colspan="6"><button type="button" class="link-button" data-register-more>${moreLabel(remaining, noun)}</button></td></tr></tbody>`
    : "";
}

// ----- finding detail panel -------------------------------------------------

function findingById(id) {
  return (state.result?.findings || []).find((finding) => finding.id === id);
}

function openFindingPanel(id, { tab = null, order = null } = {}) {
  const finding = findingById(id);
  if (!finding) return;
  const group = order ? state.panelOrders[order] : null;
  if (group) {
    state.panelOrder = group.ids;
    state.panelOrderLabel = group.label;
  } else if (!state.panelOrder.includes(id)) {
    state.panelOrder = [id];
    state.panelOrderLabel = "";
  }
  state.panelFindingId = id;
  state.panelTab = tab || (finding.rule_relation ? "comparison" : "overview");
  paintFindingPanel();
  elements.findingPanel.classList.remove("hidden");
  elements.findingPanelBackdrop.classList.remove("hidden");
  document.body.classList.add("panel-open");
  // A finding has an address, so it can be sent to a colleague.
  history.replaceState(null, "", `#finding=${encodeURIComponent(id)}`);
  elements.findingPanel.querySelector(".panel-close")?.focus();
  // "this" in the assistant now means this finding.
  updateAssistantContext();
}

function closeFindingPanel() {
  elements.findingPanel.classList.add("hidden");
  elements.findingPanelBackdrop.classList.add("hidden");
  document.body.classList.remove("panel-open");
  state.panelFindingId = null;
  if (location.hash.startsWith("#finding=")) history.replaceState(null, "", location.pathname + location.search);
  updateAssistantContext();
}

function stepFindingPanel(delta) {
  const index = state.panelOrder.indexOf(state.panelFindingId);
  const next = state.panelOrder[index + delta];
  if (next) openFindingPanel(next);
}

function manualTaskFor(finding) {
  const manualTask = (state.result?.manual_validation_tasks || []).find(
    (task) => task.finding_id === finding.id || task.title === finding.title
  );
  if (manualTask) return { task: manualTask, generated: false };
  if (finding.assessment_status !== "manual_validation") return null;
  return {
    generated: true,
    task: {
      instructions: [
        "Review the cited configuration evidence in the target device or VDOM.",
        "Run the vendor-equivalent show/diagnostic command and record the complete output.",
        "Compare the observed setting with the finding recommendation and attach the evidence to this assessment.",
      ],
      evidence_required: ["Command output or screenshot showing the effective setting", "Assessor notes identifying the device and VDOM/context"],
      pass_criteria: "The control is present and meets the recommended secure setting.",
      fail_criteria: "The control is absent, ineffective, or cannot be verified.",
    },
  };
}

function renderEvidenceList(finding) {
  return renderList(
    finding.evidence.map((item) => {
      const ruleName = ruleNameForLocation(finding, item.location);
      const normalized = `${escapeHtml(item.context_name || finding.context_name || "Default")} - ${escapeHtml(
        ruleName || item.location
      )}: ${escapeHtml(item.detail)}`;
      if (!item.raw_snippet && !item.raw_excerpt?.length) {
        const note = item.proof_status === "absent_from_export"
          ? "This evidence concerns a setting absent from the export; there is no configuration line to display."
          : item.proof_status === "derived"
          ? "This evidence is derived from configuration analysis; no single configuration line was saved."
          : item.proof_status === "usage_export"
          ? "From the rule-usage (hit-count) export supplied with the configuration, not from the configuration itself."
          : "No configuration lines were saved for this evidence. Rescan the original file to regenerate its evidence.";
        return `${normalized}<p class="muted-text">${note}</p>`;
      }
      // The proof line opens the configuration window on that line. Checking
      // that the export really says this is the reader's job, and without a
      // way in it means searching a 139,000-line file by hand.
      // The line opens the configuration right here, under the evidence, so
      // the reader keeps their place; the full file is one link further.
      const relation = finding.rule_relation;
      const role = relation?.earlier.policy_id === item.location ? "shadowing"
        : relation?.later.policy_id === item.location ? "shadowed" : "";
      const proofLine = item.raw_line_number || item.raw_excerpt?.find((row) => row.role === "proof")?.number;
      const line = ` <button type="button" class="proof-jump inline-proof" data-inline-line="${escapeAttribute(
            proofLine || ""
          )}" data-inline-start="${escapeAttribute(item.rule_start_line || "")}" data-inline-end="${escapeAttribute(
            item.rule_end_line || ""
          )}" data-inline-role="${role}" title="Show the configuration here">${proofLine ? `line ${escapeHtml(proofLine)}` : "View evidence"}</button>`;
      // A missing setting has no line of its own: the line shown is the block
      // it belongs in, so it is labelled as where to add it, not as proof.
      const label = item.proof_status === "insertion_point" ? "Add it here" : "Config proof";
      const saved = escapeAttribute(JSON.stringify({
        lines: item.raw_excerpt || [], snippet: item.raw_snippet || "",
        line: proofLine, insertion: item.proof_status === "insertion_point",
      }));
      return `${normalized}<br><strong>${label}${line}:</strong> <code>${escapeHtml(item.raw_snippet || "")}</code><div class="snippet-slot" data-saved-proof="${saved}"></div>${proofChain(item)}`;
    })
  );
}

/**
 * How the rule's service reaches the port the finding is about: the group's
 * member line, then the object's port line. The rule line alone names a group
 * (`set service "MV-SIPN-Swift"`) and does not show tcp/80.
 */
function proofChain(item) {
  const steps = item.proof_chain || [];
  if (!steps.length) return "";
  const rows = steps.map((step) => {
    // The object's own lines; a block header can sit far above them.
    const numbers = (step.excerpt || [])
      .filter((line) => line.number && line.role !== "header" && line.role !== "gap")
      .map((line) => line.number);
    const start = numbers.length ? Math.min(...numbers) : "";
    const end = numbers.length ? Math.max(...numbers) : "";
    if (!step.line_number) {
      return `<li><span class="proof-tag">Vendor predefined</span> <code>${escapeHtml(step.snippet)}</code> <span class="muted-text">— ${escapeHtml(step.note)}</span></li>`;
    }
    const saved = escapeAttribute(JSON.stringify({ lines: step.excerpt || [], snippet: step.snippet || "", line: step.line_number }));
    return `<li><button type="button" class="proof-jump inline-proof" data-inline-line="${escapeAttribute(step.line_number)}" data-inline-start="${escapeAttribute(start)}" data-inline-end="${escapeAttribute(end)}" title="Show the configuration here">line ${escapeHtml(step.line_number)}</button> <code>${escapeHtml(step.snippet)}</code> <span class="muted-text">— ${escapeHtml(step.note)}</span><div class="snippet-slot" data-saved-proof="${saved}"></div></li>`;
  });
  return `<div class="proof-chain"><strong>How the rule reaches the port:</strong><ol>${rows.join("")}</ol></div>`;
}

function renderManualTask(entry) {
  const { task, generated } = entry;
  const id = escapeAttribute(task.id || "");
  return `<div class="manual-task-box"><h4>Assessor manual-validation task${generated ? " (generated fallback)" : ""}</h4><label>Status <select class="manual-status-select" data-task-id="${id}"><option value="open" ${task.status === "open" ? "selected" : ""}>Open</option><option value="pass" ${task.status === "pass" ? "selected" : ""}>Pass</option><option value="fail" ${task.status === "fail" ? "selected" : ""}>Fail</option><option value="not_applicable" ${task.status === "not_applicable" ? "selected" : ""}>Not applicable</option><option value="unable_to_verify" ${task.status === "unable_to_verify" ? "selected" : ""}>Unable to verify</option></select></label><ol>${task.instructions.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol><p><strong>Evidence required:</strong> ${task.evidence_required.map(escapeHtml).join("; ")}</p><textarea class="manual-notes" data-task-id="${id}" placeholder="Assessor notes">${escapeHtml(task.assessor_notes || "")}</textarea><textarea class="manual-evidence" data-task-id="${id}" placeholder="Evidence reference">${escapeHtml(task.evidence_record || "")}</textarea><button class="secondary-action manual-save" data-task-id="${id}">Save validation</button><p><strong>Pass:</strong> ${escapeHtml(task.pass_criteria)}</p><p><strong>Fail:</strong> ${escapeHtml(task.fail_criteria)}</p></div>`;
}

/**
 * The Remediation tab: the steps to fix this finding on this device, where to
 * make the change, how to prove it is fixed and what can break. Standards and
 * references are listed once each.
 */
function renderRemediationPlan(plan) {
  const standards = (plan.standards || []).map(
    (item) => `<li><strong>${escapeHtml(item.framework)} ${escapeHtml(item.control)}</strong> — ${escapeHtml(item.description)}</li>`
  );
  const references = (plan.references || []).map((item) => {
    const label = escapeHtml(item.title);
    return `<li>${item.url ? `<a href="${escapeAttribute(item.url)}" target="_blank" rel="noopener noreferrer">${label}</a>` : label}${
      item.source && !item.url ? ` <span class="muted-text">· ${escapeHtml(item.source)}</span>` : ""
    }</li>`;
  });
  return `
    <section class="plan-block">
      <h4>Steps${plan.specific ? "" : " <span class=\"muted-text\">(general guidance for this control)</span>"}</h4>
      <ol class="plan-steps">${plan.steps.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol>
    </section>
    ${plan.where ? `<section class="plan-where"><span class="plan-label">Where${plan.vendor ? ` on ${escapeHtml(plan.vendor)}` : ""}</span><code>${escapeHtml(plan.where)}</code></section>` : ""}
    <div class="plan-grid">
      ${plan.verify ? `<section class="plan-card plan-verify"><h4>How to verify</h4><p>${escapeHtml(plan.verify)}</p></section>` : ""}
      ${plan.caution ? `<section class="plan-card plan-caution"><h4>Watch out for</h4><p>${escapeHtml(plan.caution)}</p></section>` : ""}
    </div>
    ${standards.length || references.length ? `<div class="plan-grid">
      ${standards.length ? `<section class="plan-card"><h4>Standards</h4><ul>${standards.join("")}</ul></section>` : ""}
      ${references.length ? `<section class="plan-card"><h4>References</h4><ul>${references.join("")}</ul></section>` : ""}
    </div>` : ""}`;
}

function paintFindingPanel() {
  const finding = findingById(state.panelFindingId);
  if (!finding) {
    closeFindingPanel();
    return;
  }
  const manual = manualTaskFor(finding);
  const position = state.panelOrder.indexOf(finding.id);
  const tabs = [
    ["overview", "Overview"],
    ...(finding.rule_relation ? [["comparison", "Rule comparison"]] : []),
    ["evidence", `Evidence (${finding.evidence.length})`],
    ["remediation", "Remediation"],
    ...(manual ? [["validation", "Validation"]] : []),
  ];
  if (!tabs.some(([key]) => key === state.panelTab)) state.panelTab = "overview";
  const risk = finding.risk;
  const plan = finding.remediation;
  const target = [
    finding.vlan_id != null ? `VLAN ${escapeHtml(finding.vlan_id)}` : "",
    finding.interface_name ? `Interface ${escapeHtml(finding.interface_name)}` : "",
    finding.zone ? `Zone ${escapeHtml(finding.zone)}` : "",
    finding.rulebase_name ? `Rulebase ${escapeHtml(finding.rulebase_name)}${finding.policy_sequence != null || finding.policy_position != null ? ` ${escapeHtml(ruleNumber(finding.policy_position, finding.policy_sequence))}` : ""}` : "",
  ].filter(Boolean).map((text) => `<span>${text}</span>`).join("");
  const references = renderList(
    finding.references.map((item) => {
      const text = `${escapeHtml(item.title)} - ${escapeHtml(item.source)}`;
      return item.url ? `<a href="${escapeAttribute(item.url)}" target="_blank" rel="noreferrer">${text}</a>` : text;
    })
  );
  const content = {
    // What is specific to this finding comes first; the control's general
    // text -- the same on every instance of it -- is folded away beneath.
    overview: `
      ${target ? `<div class="finding-target">${target}</div>` : ""}
      ${renderExplanation(finding.explanation)}
      ${plan
        ? `<div class="plan-summary${finding.rule_relation?.verdict_kind === "conflict_permits" ? " plan-serious" : ""}">
            <p class="plan-action"><strong>What to do:</strong> ${escapeHtml(finding.rule_relation ? finding.rule_relation.verdict : plan.action)}</p>
            <p class="plan-risk"><strong>Why it matters:</strong> ${escapeHtml(plan.business_risk)}</p>
            <button type="button" class="link-button" data-panel-goto="remediation">How to fix it, step by step →</button>
          </div>`
        : finding.rule_relation
          ? `<div class="rule-verdict"><strong>Verdict:</strong> ${escapeHtml(finding.rule_relation.verdict)}</div>`
          : `<div class="rule-verdict"><strong>What to do:</strong> ${escapeHtml(finding.rule_advice || finding.recommendation)}</div>`}
      ${risk ? `<div class="panel-risk"><h4>Why priority ${escapeHtml(risk.band)} (score ${escapeHtml(Math.max(0, risk.score))})</h4><p>${escapeHtml(risk.meaning || "")}</p>${renderList((risk.rationale || []).map(escapeHtml))}</div>` : ""}
      <details class="about-control"${finding.rule_advice || finding.rule_relation ? "" : " open"}>
        <summary>About this control <span>${escapeHtml(controlIdOf(finding))} \u00b7 the same for every instance</span></summary>
        <p>${escapeHtml(finding.description)}</p>
        <p><strong>Impact:</strong> ${escapeHtml(finding.impact || "Impact analysis not available.")}</p>
      </details>
      <div class="finding-ai-actions">
        <button class="secondary-action finding-ai-button" type="button" data-ai-finding="${escapeAttribute(finding.title)}">Explain this finding with AI</button>
        <small>AI explains the deterministic result; it cannot change severity or evidence.</small>
      </div>`,
    comparison: finding.rule_relation ? renderRuleRelation(finding.rule_relation) : "",
    evidence: `${renderObservation(finding)}${renderEvidenceList(finding)}`,
    remediation: plan ? renderRemediationPlan(plan) : `
      <p><strong>Recommendation:</strong> ${escapeHtml(finding.rule_advice || finding.recommendation)}</p>
      <div class="detail-grid">
        <div class="detail-box"><h4>Compliance</h4>${renderList(finding.compliance.map((item) => `${escapeHtml(item.framework)} ${escapeHtml(item.control)}: ${escapeHtml(item.description)}`))}</div>
        <div class="detail-box"><h4>References</h4>${references}</div>
      </div>`,
    validation: manual ? renderManualTask(manual) : "",
  };
  elements.findingPanel.innerHTML = `
    <header class="panel-head">
      <div class="panel-nav">
        <button type="button" class="secondary-action panel-prev" ${position > 0 ? "" : "disabled"} aria-label="Previous finding">← Previous</button>
        <span class="panel-position">${position >= 0 && state.panelOrder.length > 1 ? `${position + 1} of ${state.panelOrder.length}${state.panelOrderLabel ? ` \u00b7 ${escapeHtml(state.panelOrderLabel)}` : ""}` : ""}</span>
        <button type="button" class="secondary-action panel-next" ${position >= 0 && position < state.panelOrder.length - 1 ? "" : "disabled"} aria-label="Next finding">Next →</button>
        <button type="button" class="secondary-action panel-copy-link" title="Copy a link to this finding">Copy link</button>
        <button type="button" class="panel-close" aria-label="Close">✕</button>
      </div>
      <h2 id="findingPanelTitle">${(() => {
        const at = finding.title.indexOf(":");
        const kind = findingSubjectKind(finding);
        if (at < 0 || !kind) return escapeHtml(finding.title);
        return `${escapeHtml(finding.title.slice(0, at))}: ${entityTag(kind, finding.title.slice(at + 1).trim())}`;
      })()}</h2>
      <div class="panel-chips">
        ${priorityChip(risk?.band)}
        ${severityPill(finding.severity)}
        ${resultPill(findingResult(finding))}
        ${stateTag(finding)}${exposureChip(finding)}
        ${entityTag(targetKind(findingTarget(finding)), findingTarget(finding))}
        <small class="mono">${escapeHtml(controlIdOf(finding))}</small>
      </div>
      <nav class="panel-tabs" role="tablist">${tabs
        .map(([key, label]) => `<button type="button" role="tab" class="panel-tab${state.panelTab === key ? " active" : ""}" data-panel-tab="${key}" aria-selected="${state.panelTab === key}">${escapeHtml(label)}</button>`)
        .join("")}</nav>
    </header>
    <div class="panel-body">${content[state.panelTab]}</div>`;
}

function filteredFindings() {
  const findings = state.result?.findings || [];
  const search = state.findingSearch.trim().toLowerCase();
  return findings.filter((finding) => {
    if (state.findingSeverity !== "all" && finding.severity !== state.findingSeverity) {
      return false;
    }
    if (state.findingStatus !== "all" && (finding.assessment_status || "confirmed") !== state.findingStatus) {
      return false;
    }
    if (state.findingFirewall !== "all" && findingTarget(finding) !== state.findingFirewall) {
      return false;
    }
    if (!search) {
      return true;
    }
    const evidence = (finding.evidence || [])
      .map((item) => `${item.location} ${item.detail} ${item.raw_snippet || ""}`)
      .join(" ");
    const target = `VLAN ${finding.vlan_id ?? ""} ${finding.interface_name || ""} ${finding.zone || ""} ${finding.rulebase_name || ""} ${finding.direction || ""}`;
    const haystack = `${finding.title} ${finding.description} ${finding.impact || ""} ${finding.recommendation || ""} ${target} ${evidence}`.toLowerCase();
    return haystack.includes(search);
  });
}

function jumpToFinding(indexValue) {
  const finding = state.result?.findings?.[Number(indexValue)];
  if (finding) openFindingPanel(finding.id);
}

function switchResultTab(tabName) {
  if (tabName === "relationships" || tabName === "map") {
    switchWorkspaceTab("relationships");
    return;
  }
  const showReview = tabName === "review";
  const showInventory = tabName === "inventory";
  const showCoverage = tabName === "coverage";
  const showChecklist = tabName === "checklist";
  const showCompliance = tabName === "compliance";
  const showAssistant = tabName === "assistant";
  const showUnderstanding = tabName === "understanding";
  elements.findingsTabButton.classList.toggle(
    "active",
    !showReview && !showInventory && !showCoverage && !showChecklist && !showCompliance && !showAssistant && !showUnderstanding
  );
  elements.understandingTabButton?.classList.toggle("active", showUnderstanding);
  elements.understandingTabPanel?.classList.toggle("hidden", !showUnderstanding);
  elements.ruleReviewTabButton?.classList.toggle("active", showReview);
  elements.relationshipTabPanel?.classList.toggle("hidden", !showReview);
  if (showReview) paintRuleReview();
  elements.inventoryTabButton.classList.toggle("active", showInventory);
  elements.coverageTabButton.classList.toggle("active", showCoverage);
  elements.checklistTabButton.classList.toggle("active", showChecklist);
  elements.complianceTabButton.classList.toggle("active", showCompliance);
  elements.assistantTabButton.classList.toggle("active", showAssistant);
  elements.findingsTabPanel.classList.toggle(
    "hidden",
    showReview || showInventory || showCoverage || showChecklist || showCompliance || showAssistant || showUnderstanding
  );
  elements.inventoryTabPanel.classList.toggle("hidden", !showInventory);
  elements.coverageTabPanel.classList.toggle("hidden", !showCoverage);
  elements.checklistTabPanel.classList.toggle("hidden", !showChecklist);
  elements.complianceTabPanel.classList.toggle("hidden", !showCompliance);
  elements.assistantTabPanel.classList.toggle("hidden", !showAssistant);
}

function renderChecklist(checks) {
  if (!checks.length) {
    elements.checklistSummary.classList.add("hidden");
    elements.checklistList.innerHTML =
      '<p class="muted-text">No custom checklist was provided for this review.</p>';
    return;
  }

  // `failed = total - passed` turned every non-pass into a failure: a row whose
  // control mapping is not settled, and a test case nothing here checks, both
  // displayed as FAIL. The engine distinguishes them; this has to as well.
  const by = (status) => checks.filter((item) => (item.status || (item.passed ? "pass" : "fail")) === status).length;
  const passed = by("pass");
  const failed = by("fail");
  const confirm = by("confirm_mapping");
  const unassessed = by("unmapped") + by("unreadable");
  const summaryItems = [
    ["Total checks", checks.length],
    ["Passed", passed],
    ["Failed", failed],
  ];
  if (confirm) summaryItems.push(["Confirm mapping", confirm]);
  if (unassessed) summaryItems.push(["Not assessed", unassessed]);
  summaryItems.push([
    "Result",
    failed
      ? "Action needed"
      : confirm || unassessed
        ? "Needs assessor input"
        : "All custom checks passed",
  ]);

  elements.checklistSummary.classList.remove("hidden");
  elements.checklistSummary.innerHTML = summaryItems
    .map(
      ([label, value]) => `
        <div class="inventory-metric">
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(value)}</strong>
        </div>
      `
    )
    .join("");

  const LABELS = {
    pass: ["Pass", "pass", "passed"],
    fail: ["Fail", "fail", "failed"],
    confirm_mapping: ["Confirm", "manual", "needs-input"],
    unmapped: ["Not assessed", "manual", "needs-input"],
    unreadable: ["Unreadable", "manual", "needs-input"],
  };
  elements.checklistList.innerHTML = checks
    .map((item) => {
      const status = item.status || (item.passed ? "pass" : "fail");
      const [label, badge, tone] = LABELS[status] || LABELS.fail;
      // A test case carries its own wording; "test_case" is the engine's name
      // for that, not something to print at the reader.
      const expected =
        item.operator && item.operator !== "test_case"
          ? `<p><strong>Expected:</strong> ${escapeHtml(item.operator)} ${escapeHtml(item.expected)}</p>`
          : "";
      const readAs = item.interpreted_as
        ? `<p class="checklist-reading"><strong>Read as:</strong> ${escapeHtml(item.interpreted_as)}</p>`
        : "";
      return `
        <article class="checklist-item ${tone}">
          <div class="compact-title-row">
            <strong>${escapeHtml(item.title)}</strong>
            <span class="check-status ${badge}">${escapeHtml(label)}</span>
          </div>
          ${expected}
          ${readAs}
          <p><strong>Evidence:</strong> ${escapeHtml(item.evidence)}</p>
        </article>
      `;
    })
    .join("");
}

function checklistResultToText(checks) {
  return checks
    .map((item) => {
      if (item.operator === "not_contains") {
        return `not: ${item.expected}`;
      }
      return `contains: ${item.expected}`;
    })
    .join("\n");
}

const COMPLIANCE_STATUS_MEANING = {
  fail: "Configuration evidence shows the control is not met.",
  pass: "Configuration evidence shows the control is met, or it does not apply.",
  manual: "The export cannot settle this control. Not a pass and not a fail.",
  informational: "Observations only. No pass or fail judgement is made.",
};

const COMPLIANCE_STATUS_ORDER = { fail: 0, manual: 1, informational: 2, pass: 3 };

function complianceStatusOf(item) {
  const status = String(item.status || "fail").toLowerCase();
  return COMPLIANCE_STATUS_MEANING[status] ? status : "manual";
}

function renderCompliance(summary) {
  const controls = summary?.controls || [];
  if (!controls.length) {
    elements.complianceSummary.classList.add("hidden");
    elements.complianceList.innerHTML =
      '<p class="muted-text">No compliance mappings were generated for this review.</p>';
    return;
  }

  const statusCounts = summary.status_counts || {};
  const frameworks = Object.keys(summary.framework_counts || {}).sort();

  // Statuses first and framed as outcomes, then the frameworks. The strip used
  // to concatenate framework_counts and status_counts into one row of
  // identical tiles, so "PCI DSS 5 controls" and "fail 8 controls" read as the
  // same kind of thing.
  const statusTiles = ["fail", "manual", "informational", "pass"]
    .filter((status) => statusCounts[status])
    .map(
      (status) => `
        <div class="inventory-metric compliance-metric compliance-metric-${escapeAttribute(status)}">
          <span>${escapeHtml(status === "informational" ? "informational" : status)}</span>
          <strong>${escapeHtml(statusCounts[status])} control${Number(statusCounts[status]) === 1 ? "" : "s"}</strong>
        </div>`
    )
    .join("");
  const frameworkTiles = frameworks
    .map(
      (framework) => `
        <div class="inventory-metric">
          <span>${escapeHtml(framework)}</span>
          <strong>${escapeHtml(summary.framework_counts[framework])} control${
            Number(summary.framework_counts[framework]) === 1 ? "" : "s"
          }</strong>
        </div>`
    )
    .join("");

  const failing = Number(statusCounts.fail || 0);
  const unproven = Number(statusCounts.manual || 0);
  // Only a proven failure is a failure. This sentence exists because the
  // engine used to publish every mapped control as "fail", including controls
  // backed solely by "not extracted" -- 40 of 89 across the real exports.
  const lead = `${failing} control${failing === 1 ? " is" : "s are"} failed by configuration evidence.` +
    (unproven
      ? ` ${unproven} more cannot be settled from this export and need assessor evidence; ${
          unproven === 1 ? "it is" : "they are"
        } not counted as failures.`
      : "");

  elements.complianceSummary.classList.remove("hidden");
  elements.complianceSummary.innerHTML = statusTiles + frameworkTiles;

  const filterOptions = ["all", ...frameworks]
    .map(
      (framework) =>
        `<option value="${escapeAttribute(framework)}"${
          state.complianceFramework === framework ? " selected" : ""
        }>${escapeHtml(framework === "all" ? `All frameworks (${controls.length})` : framework)}</option>`
    )
    .join("");

  const visible = controls
    .filter(
      (item) =>
        state.complianceFramework === "all" || item.framework === state.complianceFramework
    )
    .slice()
    .sort(
      (a, b) =>
        (COMPLIANCE_STATUS_ORDER[complianceStatusOf(a)] ?? 9) -
          (COMPLIANCE_STATUS_ORDER[complianceStatusOf(b)] ?? 9) ||
        a.framework.localeCompare(b.framework) ||
        String(a.control).localeCompare(String(b.control), undefined, { numeric: true })
    );

  const cards = visible
    .map((item) => {
      const status = complianceStatusOf(item);
      const findings = item.finding_ids || [];
      const titles = item.finding_titles || [];
      // One row per control, not per instance. CIS 12.2 is backed by 83
      // instances of 6 controls on the Sophos export; listing all 83 titles
      // made the card a wall and repeated the same sentence dozens of times.
      const byControl = new Map();
      titles.forEach((title, index) => {
        // The same grouping key the Findings tab uses, so every link resolves.
        // A control id without trailing digits -- FRR-VULN-VERSION-MISSING --
        // falls back to the title there too; duplicating the regex here left
        // those rows as dead text.
        const key = controlIdOf({ id: findings[index], title });
        const entry = byControl.get(key);
        if (entry) entry.count += 1;
        else byControl.set(key, { title: String(title).split(":")[0].trim(), count: 1, key });
      });
      const links = [...byControl.values()]
        .sort((a, b) => b.count - a.count)
        .map((entry) => {
          const times = entry.count > 1 ? ` <span class="muted-text">&times;${entry.count}</span>` : "";
          return `<li><a href="#" data-compliance-finding="${escapeAttribute(entry.key)}">${escapeHtml(
            entry.title
          )}${times}</a></li>`;
        })
        .join("");
      const distinct = byControl.size;
      return `
        <article class="compliance-card compliance-card-${escapeAttribute(status)}">
          <div class="compact-title-row">
            <div>
              <h3>${escapeHtml(item.framework)} ${escapeHtml(item.control)}</h3>
              <p>${escapeHtml(item.description)}</p>
            </div>
            <span class="compliance-status compliance-status-${escapeAttribute(status)}">${escapeHtml(status)}</span>
          </div>
          <p class="compliance-meaning">${escapeHtml(COMPLIANCE_STATUS_MEANING[status])}</p>
          ${
            status === "pass"
              ? '<p class="muted-text">No finding mapped to this control.</p>'
              : `<p class="compliance-meta">Backed by <strong>${escapeHtml(distinct)}</strong> control${
                  distinct === 1 ? "" : "s"
                } across <strong>${escapeHtml(item.finding_count ?? findings.length)}</strong> instance${
                  (item.finding_count ?? findings.length) === 1 ? "" : "s"
                } on ${escapeHtml((item.devices || []).join(", ") || "a target the export does not attribute")}</p>
          <div class="compliance-findings"><ul>${links}</ul></div>`
          }
        </article>`;
    })
    .join("");

  elements.complianceList.innerHTML = `
    <p class="compliance-lead">${escapeHtml(lead)}</p>
    <div class="compliance-filter">
      <label for="complianceFrameworkFilter">Framework</label>
      <select id="complianceFrameworkFilter">${filterOptions}</select>
    </div>
    ${cards || '<p class="muted-text">No controls match this framework.</p>'}`;

  const filter = document.querySelector("#complianceFrameworkFilter");
  if (filter) {
    filter.addEventListener("change", (event) => {
      state.complianceFramework = event.target.value;
      renderCompliance(summary);
    });
  }
  elements.complianceList.querySelectorAll("[data-compliance-finding]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      openFindingControl(link.dataset.complianceFinding);
    });
  });
}

function openFindingControl(controlId) {
  switchResultTab("findings");
  revealControl(String(controlId));
}

/** Show a control in the register, expanded, whichever view was active. */
function revealControl(controlId) {
  const key = controlId.toUpperCase();
  if (state.findingView !== "control") {
    state.findingView = "control";
  }
  state.expandedControls.add(key);
  renderFilteredFindings();
  const target = document.querySelector(`#group-${CSS.escape(controlId.toLowerCase())}`);
  if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
}

/** Nipper-aligned flow test cases, under the findings they summarise; built when opened. */
function renderFlowTestCases(summary) {
  const box = document.querySelector("#flowTestCases");
  if (!box) return;
  const count = (summary?.results || []).length;
  box.classList.toggle("hidden", !count);
  box.innerHTML = count
    ? `<details class="inventory-section flow-test-cases" data-flow-tests><summary class="inventory-section-head"><h3>Network flow test cases</h3><span class="status-badge">${escapeHtml(count)}</span></summary></details>`
    : "";
}

function flowProofList(item) {
  // The first few matched rules with their line in the supplied export, so a
  // count in this table is somewhere to go rather than a dead end.
  const rules = [...(item.matches || []), ...(item.disabled_rules || [])].slice(0, 5);
  if (!rules.length) return "";
  const rows = rules
    .map((rule) => {
      const where = rule.raw_line_number ? `line ${escapeHtml(rule.raw_line_number)}` : "not located";
      const dormant = rule.basis === "explicit" && (item.disabled_rules || []).includes(rule) ? " (disabled)" : "";
      return `<li>${escapeHtml(rule.policy_name)} ${escapeHtml(ruleNumber(rule.position, rule.sequence))}${dormant} &mdash; ${where}</li>`;
    })
    .join("");
  const more = (item.matched_rules || 0) + (item.disabled_matches || 0) - rules.length;
  return `<details><summary>Show rules</summary><ul class="muted-text">${rows}${
    more > 0 ? `<li>and ${escapeHtml(more)} more</li>` : ""
  }</ul></details>`;
}

function renderFlowAssessment(summary) {
  const results = summary?.results || [];
  if (!results.length) return "";
  const counts = summary.status_counts || {};
  // Failed first, then passed, then not assessed. The passed list is the point
  // of this panel: it is what shows which flow conditions were actually asked
  // about, so a control that found nothing reads as a result and not as a gap.
  const order = { fail: 0, pass: 1, not_assessed: 2 };
  const ordered = [...results].sort((a, b) => (order[a.status] ?? 3) - (order[b.status] ?? 3) || a.id.localeCompare(b.id));
  const label = (status) => (status === "not_assessed" ? "Not assessed" : status);
  const statusClass = (status) => (status === "fail" ? "fail" : status === "pass" ? "pass" : "");
  const scope = (item) => [item.device_name, item.context_name].filter(Boolean).join(" / ") || "Configuration scope";
  return `
    <section class="policy-conflict-panel">
      <div class="topology-heading">
        <div><p class="eyebrow">Traffic filtering</p><h3>Network flow test cases</h3></div>
        <p>Every flow test case is listed whether it failed or passed. The population is the ${escapeHtml(plural(summary.evaluated_rule_count || 0, "enabled allow rule"))}; deny rules are excluded, and so are ${escapeHtml(plural(summary.excluded_disabled_rule_count || 0, "disabled rule"))}, which permit no traffic. Test cases are aligned to the Nipper Filter Rules issue family.</p>
      </div>
      <div class="conflict-metrics">
        <span><strong>${escapeHtml(counts.fail || 0)}</strong> failed</span>
        <span><strong>${escapeHtml(counts.pass || 0)}</strong> passed</span>
        <span><strong>${escapeHtml(counts.not_assessed || 0)}</strong> not assessed</span>
      </div>
      <div class="table-scroll">
        <table>
          <thead><tr><th>ID</th><th>Test case</th><th>Result</th><th>Severity</th><th>Rules</th><th>Implied</th><th>Disabled</th><th>Scope</th></tr></thead>
          <tbody>
            ${ordered.map((item) => `
              <tr>
                <td>${escapeHtml(item.id)}</td>
                <td>${escapeHtml(item.title)}<br /><small>${escapeHtml(item.rationale || item.question)}</small>${flowProofList(item)}</td>
                <td><span class="check-status ${statusClass(item.status)}">${escapeHtml(label(item.status))}</span></td>
                <td>${escapeHtml((item.severity || "").toUpperCase())}</td>
                <td>${escapeHtml(item.matched_rules || 0)}</td>
                <td>${escapeHtml(item.implied_rules || 0)}</td>
                <td>${escapeHtml(item.disabled_matches || 0)}</td>
                <td>${escapeHtml(scope(item))}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
      <p class="muted-text"><strong>Rules</strong> counts the rules that name the condition. <strong>Implied</strong> counts rules that permit it only because their service is unrestricted; those are resolved by the any-port and any-protocol test cases. <strong>Disabled</strong> counts rules that permit no traffic today but would match if re-enabled &mdash; they never change the result, and are reported in full under FRR-POLICY-019.</p>
    </section>`;
}

// The finding in plain words: what was found, the proof lines as sentences,
// the points a reader would otherwise have to work out, and where to fix it.
// Written by the review from proven facts (no AI); `generated_by` says so.
function renderExplanation(explanation) {
  if (!explanation || !explanation.summary) return "";
  // `code` spans keep config statements legible inside the sentences.
  const text = (value) => escapeHtml(value).replace(/`([^`]+)`/g, "<code>$1</code>");
  const chain = (explanation.chain || []).length
    ? `<h5>How the configuration shows it</h5><ol>${explanation.chain.map((line) => `<li>${text(line)}</li>`).join("")}</ol>`
    : "";
  const notes = (explanation.notes || []).length
    ? `<h5>Points to note</h5><ul>${explanation.notes.map((line) => `<li>${text(line)}</li>`).join("")}</ul>`
    : "";
  const fix = explanation.fix_at ? `<h5>Where to fix it</h5><p>${text(explanation.fix_at)}</p>` : "";
  const source = explanation.generated_by === "ai" ? "Reviewed AI wording" : "Written from the configuration";
  return `<section class="finding-explanation">
      <h4>Explanation <span>${escapeHtml(source)}</span></h4>
      <p class="explanation-summary">${text(explanation.summary)}</p>
      ${chain}${notes}${fix}
    </section>`;
}
