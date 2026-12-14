// Config viewer (gutter, highlight, find), observations, coverage, inventory, entity tags.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

// ----- the configuration window -------------------------------------------

/**
 * Line numbers beside an editable configuration, and a way to reach a line.
 *
 * A consultant checking a finding's proof reads "line 429: set allowaccess
 * ping https ssh snmp" and has to satisfy themselves the export really says
 * that -- on one real FortiGate that is a 138,961-line file. So the gutter renders
 * only the rows on screen: drawing 139,000 numbers freezes the tab, and the
 * cost here is the height of the viewport, not the size of the file.
 *
 * Numbers line up with rows only while nothing wraps, which is why the textarea
 * is `wrap="off"` with `white-space: pre` and no vertical padding.
 */
const configView = {
  lineHeight: 20,
  offsets: null,
  matches: [],
  matchIndex: -1,
  lastQuery: "",
};

function configLineHeight() {
  const measured = parseFloat(getComputedStyle(elements.configText).lineHeight);
  if (Number.isFinite(measured) && measured > 0) {
    configView.lineHeight = measured;
  }
  return configView.lineHeight;
}

function configLineCount() {
  const value = elements.configText.value;
  return value ? value.split("\n").length : 0;
}

/** Character offset of the start of each line, built once per edit. */
function configLineOffsets() {
  if (configView.offsets) {
    return configView.offsets;
  }
  const value = elements.configText.value;
  const offsets = [0];
  let at = value.indexOf("\n");
  while (at !== -1) {
    offsets.push(at + 1);
    at = value.indexOf("\n", at + 1);
  }
  configView.offsets = offsets;
  return offsets;
}

function paintConfigGutter() {
  if (!elements.configGutter || !elements.configText) {
    return;
  }
  const height = configLineHeight();
  const total = configLineCount();
  const scrollTop = elements.configText.scrollTop;
  const first = Math.max(0, Math.floor(scrollTop / height));
  const visible = Math.ceil(elements.configText.clientHeight / height) + 2;
  const last = Math.min(total, first + visible);
  const numbers = [];
  for (let line = first + 1; line <= last; line += 1) {
    numbers.push(line);
  }
  elements.configGutter.innerHTML = `<div class="config-gutter-inner" style="transform: translateY(${
    first * height - scrollTop
  }px)">${numbers.join("\n")}</div>`;
  if (elements.configLineCount) {
    elements.configLineCount.textContent = plural(total, "line");
  }
  // An empty window was a black rectangle with a line-number column beside it
  // counting nothing. Say what belongs there instead.
  const empty = total === 0;
  elements.configEditor.classList.toggle("is-empty", empty);
  if (elements.configEmpty) {
    elements.configEmpty.classList.toggle("hidden", !empty);
  }
  paintConfigHighlight();
}

function paintConfigHighlight() {
  const height = configLineHeight();
  const scrollTop = elements.configText.scrollTop;
  const place = (element, from, to) => {
    if (!element || element.classList.contains("hidden")) {
      return;
    }
    element.style.top = `${(from - 1) * height - scrollTop}px`;
    element.style.height = `${(to - from + 1) * height}px`;
  };
  const band = elements.configHighlight;
  if (band && band.dataset.line !== undefined) {
    place(band, Number(band.dataset.line), Number(band.dataset.line));
  }
  const block = elements.configBlock;
  if (block && block.dataset.start !== undefined) {
    place(block, Number(block.dataset.start), Number(block.dataset.end));
  }
  const pair = elements.configBlockPair;
  if (pair && pair.dataset.start !== undefined) {
    place(pair, Number(pair.dataset.start), Number(pair.dataset.end));
  }
}

/**
 * Put a line in view and mark it.
 *
 * Selecting the line's text as well as banding it means the reader can copy
 * the proof straight out of the window, which is what they paste into a ticket.
 */
function goToConfigLine(lineNumber, { select = true, block = null, pair = null } = {}) {
  const total = configLineCount();
  const line = Math.min(Math.max(1, Math.round(lineNumber)), Math.max(1, total));
  if (!total) {
    return false;
  }
  const height = configLineHeight();
  const textarea = elements.configText;
  // Where a rule is known, open at its first line: a reader wants the rule's
  // name and action before the setting that raises the finding. Otherwise a
  // third down the viewport, so the lines above the proof are visible too.
  const top =
    block && block.start
      ? (block.start - 1) * height - height
      : (line - 1) * height - textarea.clientHeight / 3;
  textarea.scrollTop = Math.max(0, top);
  if (select) {
    const offsets = configLineOffsets();
    const start = offsets[line - 1] ?? 0;
    const end = line < offsets.length ? offsets[line] - 1 : textarea.value.length;
    textarea.setSelectionRange(start, end);
  }
  const band = elements.configHighlight;
  if (band) {
    band.dataset.line = String(line);
    band.classList.remove("hidden");
  }
  // The rule around the proof, banded softly. One highlighted line names a
  // condition; the block shows what the rule does with it -- its action, its
  // zones, the service list -- which is what a reader is actually checking.
  const blockBand = elements.configBlock;
  if (blockBand) {
    if (block && block.start && block.end && block.end >= block.start) {
      blockBand.dataset.start = String(block.start);
      blockBand.dataset.end = String(Math.min(block.end, Math.max(1, total)));
      blockBand.classList.remove("hidden");
    } else {
      blockBand.classList.add("hidden");
      delete blockBand.dataset.start;
    }
  }
  // A shadow names two rules. The one that takes the traffic is banded blue
  // beside the one it hides, which keeps the amber of an ordinary rule.
  const pairBand = elements.configBlockPair;
  if (pairBand) {
    if (pair && pair.start && pair.end && pair.end >= pair.start) {
      pairBand.dataset.start = String(pair.start);
      pairBand.dataset.end = String(Math.min(pair.end, Math.max(1, total)));
      pairBand.classList.remove("hidden");
    } else {
      pairBand.classList.add("hidden");
      delete pairBand.dataset.start;
    }
  }
  // Whichever rule was opened, the shadowing one is blue and the other amber.
  const openedShadowing = Boolean(block && block.role === "shadowing");
  if (blockBand) {
    blockBand.classList.toggle("rule-shadowing", openedShadowing);
  }
  if (pairBand) {
    pairBand.classList.toggle("rule-shadowing", !openedShadowing);
  }
  paintConfigGutter();
  return true;
}

function setConfigFindStatus(message) {
  if (elements.configFindStatus) {
    elements.configFindStatus.textContent = message;
  }
}

function lineOfOffset(offset) {
  const offsets = configLineOffsets();
  let low = 0;
  let high = offsets.length - 1;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (offsets[mid] <= offset) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return low + 1;
}

const MAX_CONFIG_MATCHES = 5000;

function runConfigFind(query) {
  const text = elements.configText.value;
  if (!query || !text) {
    configView.matches = [];
    configView.matchIndex = -1;
    setConfigFindStatus("");
    return;
  }
  // A bare number is a line number. That is the common case here: the reader
  // has a proof line from a finding and wants to see it.
  if (/^\d+$/.test(query)) {
    const total = configLineCount();
    const line = Number(query);
    if (line < 1 || line > total) {
      configView.matches = [];
      setConfigFindStatus(`no line ${line} (${total} lines)`);
      return;
    }
    configView.matches = [];
    configView.matchIndex = -1;
    goToConfigLine(line, { block: null });
    setConfigFindStatus(`line ${line}`);
    return;
  }
  if (query === configView.lastQuery && configView.matches.length) {
    return;
  }
  const needle = query.toLowerCase();
  const haystack = text.toLowerCase();
  const found = [];
  let at = haystack.indexOf(needle);
  while (at !== -1 && found.length < MAX_CONFIG_MATCHES) {
    found.push(at);
    at = haystack.indexOf(needle, at + needle.length);
  }
  configView.matches = found;
  configView.lastQuery = query;
  configView.matchIndex = found.length ? 0 : -1;
  if (!found.length) {
    setConfigFindStatus("no match");
    return;
  }
  showConfigMatch(0, query.length);
}

function showConfigMatch(index, length) {
  const found = configView.matches;
  if (!found.length) {
    return;
  }
  const bounded = ((index % found.length) + found.length) % found.length;
  configView.matchIndex = bounded;
  const offset = found[bounded];
  const line = lineOfOffset(offset);
  goToConfigLine(line, { select: false });
  elements.configText.setSelectionRange(offset, offset + length);
  const capped = found.length === MAX_CONFIG_MATCHES ? "+" : "";
  setConfigFindStatus(`${bounded + 1} of ${found.length}${capped} · line ${line}`);
}

function stepConfigMatch(delta) {
  const query = elements.configFind.value.trim();
  if (/^\d+$/.test(query)) {
    goToConfigLine(Number(query) + delta);
    setConfigFindStatus(`line ${Number(query) + delta}`);
    elements.configFind.value = String(Number(query) + delta);
    return;
  }
  if (!configView.matches.length) {
    runConfigFind(query);
    return;
  }
  showConfigMatch(configView.matchIndex + delta, query.length);
}

/** Called whenever the text changes, from any source. */
function configTextChanged(name) {
  configView.offsets = null;
  configView.matches = [];
  configView.matchIndex = -1;
  configView.lastQuery = "";
  if (name !== undefined && elements.configEditorName) {
    elements.configEditorName.textContent = name || (configLineCount() ? "Pasted configuration" : "No file selected");
  }
  if (elements.configHighlight) {
    elements.configHighlight.classList.add("hidden");
  }
  if (elements.configBlockPair) {
    elements.configBlockPair.classList.add("hidden");
    delete elements.configBlockPair.dataset.start;
  }
  setConfigFindStatus("");
  paintConfigGutter();
}

function renderObservation(finding) {
  // What the tool examined on the rule, so a reader can judge the finding
  // rather than take it: "exposes RDP service" reads identically for a
  // five-host bastion rule and an any-to-any one.
  const location = (finding.evidence || [])[0]?.location;
  if (!location) return "";
  // Evidence is often more specific than the subject --
  // `interfaces.port10.management_services` against `interfaces.port10` -- so
  // the longest matching prefix wins.
  let observation = null;
  for (const item of state.result?.observations || []) {
    if (location !== item.subject_id && !location.startsWith(`${item.subject_id}.`)) continue;
    if (!observation || item.subject_id.length > observation.subject_id.length) observation = item;
  }
  if (!observation) return "";
  const rows = observation.rows
    .map(
      (row) =>
        `<tr><th>${escapeHtml(row.label)}</th><td${row.concern ? ' class="observation-concern"' : ""}>${escapeHtml(row.value)}</td></tr>`
    )
    .join("");
  return `
    <details class="observation-block">
      <summary>What was analysed &mdash; ${escapeHtml(observation.subject_kind)}: ${escapeHtml(observation.subject_name)}</summary>
      <div class="table-scroll"><table class="observation-table"><tbody>${rows}</tbody></table></div>
    </details>`;
}

function renderAnalysisCoverage(coverage, manualTasks = [], findingStatusCounts = {}) {
  if (!coverage) {
    elements.coverageSummary.classList.add("hidden");
    elements.coverageList.innerHTML = '<p class="muted-text">No coverage assessment is available.</p>';
    return;
  }
  elements.coverageSummary.classList.remove("hidden");
  const counts = coverage.evidence_counts || {};
  const metrics = [
    ["Coverage score", `${coverage.score || 0}%`],
    ["Confidence", coverage.confidence || "Limited"],
    ["Export format", coverage.detected_format || "Unknown"],
    ["Evidence", `${counts.policies || 0} policies / ${counts.vlans || 0} VLANs`],
  ];
  elements.coverageSummary.innerHTML = metrics.map(([label, value]) => `
    <div class="inventory-metric"><span>${escapeHtml(label)}</span><strong>${escapeHtml(String(value))}</strong></div>
  `).join("");
  const rows = (coverage.areas || []).map((item) => [
    item.area,
    item.status,
    `${item.score}/${item.max_score}`,
    item.evidence,
    item.gap || "No material evidence gap detected.",
  ]);
  if (!manualTasks.length && Number(findingStatusCounts.manual_validation || 0) > 0) {
    manualTasks = [{ id: "MV-GENERAL", title: "Manual validation for unverified controls", device_name: "See each finding target", context_name: "", instructions: ["Review the cited evidence on the target device or VDOM.", "Run the vendor-equivalent show or diagnostic command and capture the complete output.", "Compare the observed setting with the recommendation and record pass or fail."], evidence_required: ["Command output or screenshot", "Assessor notes with device and VDOM/context"], pass_criteria: "The control is verified and meets the recommendation.", fail_criteria: "The control is absent, ineffective, or cannot be verified." }];
  }
  const list = (title, items, className = "") => `
    <section class="coverage-card ${className}"><h3>${escapeHtml(title)}</h3>
      ${items.length ? `<ul>${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : '<p class="muted-text">None identified for this assessment.</p>'}
    </section>`;
  elements.coverageList.innerHTML = `
    <div class="coverage-banner coverage-${escapeAttribute(coverage.confidence || "limited")}">
      <strong>${escapeHtml(coverage.summary)}</strong>
      <p>Coverage measures available configuration evidence. It is not a security pass score.</p>
    </div>
    <section class="inventory-section"><h3>Evidence coverage by area</h3>${renderInventoryTable(["Area", "Status", "Score", "Evidence", "Impact of gap"], rows)}</section>
    <section class="coverage-card manual-register"><h3>Manual validation instructions (${manualTasks.length})</h3>
      ${manualTasks.length ? manualTasks.map((task) => `<article class="manual-task-box"><h4>${escapeHtml(task.id)} — ${escapeHtml(task.title)}</h4><p><strong>Target:</strong> ${task.device_name && task.id !== "MV-GENERAL" ? entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), task.device_name) : escapeHtml(task.device_name || "Unknown")}${task.context_name ? ` · ${entityTag("context", task.context_name)}` : ""}</p><ol>${task.instructions.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol><p><strong>Evidence required:</strong> ${task.evidence_required.map((item) => escapeHtml(item)).join("; ")}</p><p><strong>Pass:</strong> ${escapeHtml(task.pass_criteria)}</p><p><strong>Fail:</strong> ${escapeHtml(task.fail_criteria)}</p></article>`).join("") : (Number(findingStatusCounts.manual_validation || 0) > 0 ? '<p class="warning-text">Manual findings exist, but this stored result predates the assessor task register. Run the scan again to load instructions.</p>' : '<p class="muted-text">No manual validation tasks were generated.</p>')}
    </section>
    <div class="coverage-card-grid">
      ${list("Recommended next evidence", coverage.recommendations || [], "coverage-recommendations")}
      ${list("Manual validation required", coverage.gaps || [], "coverage-gaps")}
      ${list("Known adapter limitations", coverage.unsupported_capabilities || [], "coverage-limitations")}
    </div>`;
}

function renderInventory(inventory, contexts = []) {
  if (!inventory) {
    elements.inventorySummary.classList.add("hidden");
    elements.inventoryControls.classList.add("hidden");
    state.inventorySections = [];
    setInventoryStatus("");
    elements.inventoryList.innerHTML = '<p class="muted-text">No normalized inventory available.</p>';
    return;
  }
  const visibleContexts = contexts.length ? contexts : [inventory];
  const scopeRows = visibleContexts.map((item) => [
    item.device_type || formatVendor(item.vendor),
    item.device_name || item.system_settings?.hostname || "Unknown",
    item.context_name || "Default",
    `${item.os_name || ""} ${item.os_version || ""}`.trim() || "Unknown",
    item.is_virtual ? "Virtual" : "Physical",
  ]);
  const benchmarkRows = (state.result?.applied_benchmarks || []).map((item) => [
    item.name,
    item.version || "Unversioned",
    item.category,
    `${item.executable_control_count || 0}/${item.control_count || 0}`,
    item.source_status || "Not specified",
    item.coverage_status || "Not specified",
    (item.applies_to || []).join(", ") || "All detected targets",
    item.coverage_note || "",
  ]);
  // Which catalogs the review ran against; absent on reviews stored before
  // catalogs were stamped.
  const kv = state.result?.knowledge_versions;
  const catalogRows = kv ? [
    ["Rule catalog", kv.rule_catalog_version || "Unversioned", kv.rule_catalog_fingerprint || "", ""],
    ["Vulnerability catalog", kv.vulnerability_catalog_version || "Unversioned", kv.vulnerability_catalog_fingerprint || "", String(kv.vulnerability_record_count ?? 0)],
  ] : [];
  const coverageRows = (state.result?.coverage_matrix?.items || []).map((item) => [
    item.area,
    formatCoverageStatus(item.status),
    item.automation_level,
    item.evidence_basis,
    item.manual_review,
  ]);
  const combined = combineInventory(visibleContexts);
  const policyIdWord = RULE_NUMBER_WORD[state.result?.vendor] || null;
  const anySchedule = combined.security_policies.some((item) => !ALWAYS_SCHEDULES.has(String(item.schedule || "").trim().toLowerCase()));
  // Hit counts appear only where a rule-usage export was supplied.
  const usageContexts = visibleContexts.filter((context) => context.rule_usage);
  const anyUsage = usageContexts.length > 0;
  // One fact per row: the notes are paragraphs, and as columns of one row
  // they made a row 600px tall on a phone.
  const usageRows = usageContexts.flatMap((context) => {
    const summary = context.rule_usage;
    const name = context.context_name || context.device_name || "Default";
    return [
      [name, "Export", summary.source_format + (summary.source_filename ? ` (${summary.source_filename})` : "")],
      [name, "Counter period", summary.window_days != null ? `${summary.window_days} days, from ${summary.window_basis}` : "Per rule where the export states it, otherwise not stated"],
      [name, "Taken", `${(summary.captured_at || "").slice(0, 10)} (${summary.captured_basis || "unknown"})`],
      [name, "Rules with hit counts", `${summary.matched_rules} of ${summary.matched_rules + summary.rules_without_data}`],
      [name, "Rules with no hits", String(summary.zero_hit_rules)],
      ...(summary.unmatched_count ? [[name, "Rows matching no rule", `${summary.unmatched_count}, e.g. ${summary.unmatched_rows.slice(0, 3).join(" | ")}`]] : []),
      ...(summary.notes || []).filter((note) => !note.startsWith("Read from")).map((note) => [name, "Note", note]),
    ];
  });

  const sections = [
    {
      title: "Audit scope",
      count: scopeRows.length,
      rows: scopeRows,
      headers: ["Device", "Name", "Context", "OS", "Type"],
      tags: [null, (value) => entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), value), "context"],
    },
    {
      title: "Benchmark basis",
      count: benchmarkRows.length,
      rows: benchmarkRows,
      headers: ["Benchmark", "Version", "Category", "Executable controls", "Source status", "Coverage status", "Applies to", "Note"],
    },
    {
      title: "Catalogs used",
      count: catalogRows.length,
      rows: catalogRows,
      headers: ["Catalog", "Version", "Fingerprint", "Records"],
    },
    {
      title: "Coverage matrix",
      count: coverageRows.length,
      rows: coverageRows,
      headers: ["Area", "Status", "Automation", "Evidence basis", "Manual review"],
    },
    {
      title: "Interfaces",
      count: combined.interfaces.length,
      rows: combined.interfaces.map((item) => [
        item.context,
        item.name,
        item.vlan_id ?? "N/A",
        item.parent_interface || "N/A",
        item.zone || "Unassigned",
        item.ip_address || "No IP",
        (item.network_prefixes || []).join(", ") || "Not derived",
        item.enabled ? "Enabled" : "Disabled",
      ]),
      headers: ["Context", "Name", "VLAN", "Parent", "Zone", "IP address", "Network", "Status"],
      tags: ["context", "iface", null, "iface", "zone", "host", "endpoint:list"],
    },
    {
      title: "Zones",
      count: combined.zones.length,
      rows: combined.zones.map((zone) => [zone.context, zone.name]),
      headers: ["Context", "Name"],
      tags: ["context", "zone"],
    },
    {
      title: "Address objects",
      count: combined.address_objects.length,
      rows: combined.address_objects.map((item) => [item.context, item.name, item.value]),
      headers: ["Context", "Name", "Value"],
      tags: ["context", "endpoint"],
    },
    {
      title: "Service objects",
      count: combined.service_objects.length,
      rows: combined.service_objects.map((item) => [
        item.context,
        item.name,
        item.protocol,
        item.port || "Any",
      ]),
      headers: ["Context", "Name", "Protocol", "Port"],
      tags: ["context", "svc"],
    },
    {
      title: "Object groups",
      count: combined.object_groups.length,
      rows: combined.object_groups.map((item) => [
        item.context,
        item.name,
        item.members.join(", ") || "No members",
      ]),
      headers: ["Context", "Name", "Members"],
      tags: ["context", "endpoint", "endpoint:list"],
    },
    {
      title: "Security policies",
      count: combined.security_policies.length,
      // "#" is the place in the list the firewall checks top to bottom; the
      // vendor's own number (FortiGate ID, IOS seq) gets its own column.
      rows: combined.security_policies.map((item) => [
        item.context,
        item.position ?? "N/A",
        ...(policyIdWord ? [item.sequence ?? "N/A"] : []),
        item.name,
        item.rulebase_name || "Not mapped",
        item.attached_interface || "Not mapped",
        item.direction || "N/A",
        item.action,
        item.sources.join(", ") || "Any",
        item.destinations.join(", ") || "Any",
        item.services.join(", ") || "Any",
        ...(anySchedule ? [ruleSchedule(item, visibleContexts.find((c) => (c.context_name || c.device_name || "Default") === item.context))?.text || "Always"] : []),
        item.logging_enabled ? "Enabled" : "Disabled",
        ...(anyUsage ? [
          item.usage ? item.usage.hits.toLocaleString() : "No data",
          item.usage?.last_hit ? item.usage.last_hit.slice(0, 10) : (item.usage ? (item.usage.hits ? "Not stated" : "Never") : ""),
          item.usage?.window_days != null ? `${item.usage.window_days} days` : (item.usage ? "Unknown" : ""),
        ] : []),
      ]),
      headers: ["Context", "#", ...(policyIdWord ? [policyIdWord === "ID" ? "Policy ID" : policyIdWord === "seq" ? "Seq" : "Line"] : []), "Name", "Rulebase", "Interface", "Direction", "Action", "Sources", "Destinations", "Services", ...(anySchedule ? ["Schedule"] : []), "Logging", ...(anyUsage ? ["Hits", "Last hit", "Counter period"] : [])],
      tags: ["context", null, ...(policyIdWord ? [null] : []), "rule", null, "iface", null, null, "endpoint:list", "endpoint:list", "svc:list"],
    },
    ...(anyUsage ? [{
      title: "Rule usage",
      count: usageRows.length,
      rows: usageRows,
      headers: ["Context", "Item", "Value"],
      tags: ["context"],
    }] : []),
    {
      title: "NAT policies",
      count: combined.nat_policies.length,
      rows: combined.nat_policies.map((item) => [
        item.context,
        item.name,
        item.source || "Any",
        item.destination || "Any",
        item.translated_source || "None",
        item.translated_destination || "None",
      ]),
      headers: ["Context", "Name", "Source", "Destination", "Translated source", "Translated destination"],
      tags: ["context", "nat", "endpoint:list", "endpoint:list", "endpoint:list", "endpoint:list"],
    },
    {
      title: "VPN",
      count: combined.vpn_configuration.length,
      rows: combined.vpn_configuration.map((item) => [
        item.context,
        item.name,
        item.peer || "No peer",
        item.enabled ? "Enabled" : "Disabled",
      ]),
      headers: ["Context", "Name", "Peer", "Status"],
      tags: ["context", "vpn", "endpoint"],
    },
    {
      title: "Routes",
      count: combined.routes.length,
      rows: combined.routes.map((item) => [
        item.context,
        item.destination,
        item.gateway,
        item.interface || "Unassigned",
      ]),
      headers: ["Context", "Destination", "Gateway", "Interface"],
      // The gateway is the next-hop router, as the network map draws it.
      tags: ["context", "endpoint", (value) => (addressKind(value) === "host" && !/^0\.0\.0\.0$/.test(value) ? entityTag("router", value) : escapeHtml(value)), "iface"],
    },
    {
      title: "Certificates",
      count: combined.certificates.length,
      rows: combined.certificates.map((item) => [
        item.context,
        item.name,
        item.issuer || "Unknown",
        item.expires_on || "Unknown",
      ]),
      headers: ["Context", "Name", "Issuer", "Expires"],
    },
  ];

  const summaryItems = [
    ["Review targets", visibleContexts.length, "audit-scope"],
    ["Primary device", inventory.device_name || inventory.system_settings.hostname || "Unknown", "audit-scope"],
    ["Interfaces", combined.interfaces.length, "interfaces"],
    ["VLAN interfaces", combined.interfaces.filter((item) => item.vlan_id != null).length, "interfaces"],
    ["Zones", combined.zones.length, "zones"],
    ["Policies", combined.security_policies.length, "security-policies"],
    ...(anyUsage ? [["Rules with no hits", usageContexts.reduce((total, context) => total + (context.rule_usage.zero_hit_rules || 0), 0), "rule-usage"]] : []),
    ["Routes", combined.routes.length, "routes"],
    ["Coverage automated", state.result?.coverage_matrix?.status_counts?.automated || 0, "coverage-matrix"],
    ["Coverage partial", state.result?.coverage_matrix?.status_counts?.partial || 0, "coverage-matrix"],
    ["Virtual contexts", visibleContexts.filter((item) => item.is_virtual).length, "audit-scope"],
    ["Logging", visibleContexts.some((item) => item.logging?.enabled) ? "Enabled" : "Not detected", ""],
  ];

  elements.inventorySummary.classList.remove("hidden");
  elements.inventorySummary.innerHTML = summaryItems
    .map(([label, value, target]) => {
      const jump = target ? ` data-inventory-jump="${escapeAttribute(target)}" title="Open the ${escapeAttribute(label)} section"` : "";
      return `
        <div class="inventory-metric${target ? " inventory-metric-link" : ""}"${jump}>
          <span>${escapeHtml(label)}</span>
          <strong>${escapeHtml(value)}</strong>
        </div>
      `;
    })
    .join("");

  // A section is filterable by context when one of its columns names the context.
  // Audit scope carries it in the third column; the combined tables carry it first.
  // Benchmark basis, catalogs and the coverage matrix are device-wide, so they always show.
  const contextColumns = { "Audit scope": 2, "Benchmark basis": -1, "Catalogs used": -1, "Coverage matrix": -1 };
  sections.forEach((section) => {
    section.key = inventorySectionKey(section.title);
    section.contextIndex = section.title in contextColumns ? contextColumns[section.title] : 0;
  });

  state.inventorySections = sections;
  state.inventoryContexts = inventoryContextOptions(sections);
  if (!state.inventoryContexts.includes(state.inventoryContext)) {
    state.inventoryContext = "all";
  }
  state.inventoryExpandedSections = new Set();
  if (!state.inventoryOpenSections.size) {
    const first = sections.find((section) => section.rows.length);
    if (first) {
      state.inventoryOpenSections.add(first.key);
    }
  }

  elements.inventoryControls.classList.remove("hidden");
  elements.inventorySearch.value = state.inventorySearch;
  elements.inventoryContextFilter.innerHTML = ['<option value="all">All contexts</option>']
    .concat(state.inventoryContexts.map((name) => `<option value="${escapeAttribute(name)}">${escapeHtml(name)}</option>`))
    .join("");
  elements.inventoryContextFilter.value = state.inventoryContext;
  elements.inventoryContextFilter.disabled = state.inventoryContexts.length < 2;

  paintInventory();
}

// ---- Entity tags -----------------------------------------------------------------
// A name alone does not say what it is: on Sophos one name such as "WEB_To_PARTNER" is
// both a firewall rule and a NAT rule. Wherever the tool prints the name of a
// device, virtual context, rule, NAT rule, VPN, zone, interface or object, it
// carries a short labelled tag -- text as well as colour, so it survives
// colour blindness and a black-and-white printout. The colours stay clear of
// red, amber and yellow, which mean priority and severity.

const ENTITY_KINDS = {
  firewall: { tag: "FIREWALL", family: "device", meaning: "A firewall appliance" },
  router: { tag: "ROUTER", family: "device", meaning: "A router (or a next-hop router the routes name)" },
  switch: { tag: "SWITCH", family: "device", meaning: "A switch" },
  device: { tag: "DEVICE", family: "device", meaning: "A network device" },
  context: { tag: "CONTEXT", family: "context", meaning: "A virtual firewall inside one device (VDOM, VSYS, context)" },
  rule: { tag: "RULE", family: "rule", meaning: "A firewall rule / access-list entry" },
  nat: { tag: "NAT", family: "nat", meaning: "A NAT (address translation) rule" },
  vpn: { tag: "VPN", family: "vpn", meaning: "A VPN tunnel or peer" },
  zone: { tag: "ZONE", family: "zone", meaning: "A security zone" },
  iface: { tag: "IF", family: "zone", meaning: "An interface" },
  host: { tag: "HOST", family: "endpoint", meaning: "An endpoint: one host or server address" },
  net: { tag: "NET", family: "endpoint", meaning: "An endpoint network: a subnet or an address range" },
  fqdn: { tag: "FQDN", family: "endpoint", meaning: "An endpoint named by a domain name" },
  group: { tag: "GROUP", family: "obj", meaning: "An address group: several endpoints under one name" },
  obj: { tag: "OBJ", family: "obj", meaning: "A named object the export does not resolve to an address" },
  svc: { tag: "SVC", family: "obj", meaning: "A service (port) object" },
};

function entityTagLabel(kind) {
  if (kind === "context") return (state.result?.context_word || "Context").toUpperCase();
  return ENTITY_KINDS[kind]?.tag || kind.toUpperCase();
}

/** A name with its type tag. `inner` is trusted HTML (used when the name is a link or button). */
function entityTag(kind, name, { inner = null, title = "" } = {}) {
  if (!kind || !ENTITY_KINDS[kind]) return inner ?? escapeHtml(name);
  const family = ENTITY_KINDS[kind].family;
  return `<span class="ent ent-${family}" title="${escapeAttribute(title || `${ENTITY_KINDS[kind].meaning}: ${name}`)}"><b>${escapeHtml(entityTagLabel(kind))}</b><span class="ent-name">${inner ?? escapeHtml(name)}</span></span>`;
}

/** What an address literal is: one host, a network/range, or a domain name. "any" is none of them. */
const ANY_ADDRESS = /^(any|any4|any6|all|\*|none|0\.0\.0\.0\/0|0\.0\.0\.0 0\.0\.0\.0|::\/0)$/i;

function addressKind(value) {
  const text = String(value || "").trim();
  if (!text || ANY_ADDRESS.test(text)) return null;
  if (/^\d{1,3}(\.\d{1,3}){3}(\/32| 255\.255\.255\.255)?$/.test(text)) return "host";
  if (/^\d{1,3}(\.\d{1,3}){3}\s*(\/\d{1,2}|\s\d{1,3}(\.\d{1,3}){3}|-\s*\d{1,3}(\.\d{1,3}){3})$/.test(text)) return "net";
  if (text.includes(":") && /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(text)) return /\/(?!128$)\d+$/.test(text) ? "net" : "host";
  if (/^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(text)) return "fqdn";
  return null;
}

/** Address objects and groups of the loaded review, by name, across every context. */
function endpointIndex() {
  if (state.endpointIndex?.result === state.result) return state.endpointIndex;
  const objects = new Map();
  const groups = new Set();
  const services = new Set();
  const allGroups = [];
  for (const context of state.result?.inventory_contexts?.length ? state.result.inventory_contexts : [state.result?.inventory].filter(Boolean)) {
    (context.address_objects || []).forEach((item) => objects.set(item.name, item.value));
    (context.service_objects || []).forEach((item) => services.add(item.name));
    allGroups.push(...(context.object_groups || []));
  }
  // A group is a service group when the export says so, or when every member
  // is a service; nested service groups need a second pass or two.
  for (let pass = 0; pass < 3; pass += 1) {
    allGroups.forEach((group) => {
      const isService = group.kind === "service" || (group.kind !== "address" && group.members.length > 0 && group.members.every((member) => services.has(member) || /^(tcp|udp|icmp|sctp)[/-]?\d*/i.test(member)));
      if (isService) services.add(group.name);
    });
  }
  allGroups.forEach((group) => { if (!services.has(group.name) || group.kind === "address") groups.add(group.name); });
  state.endpointIndex = { result: state.result, objects, groups, services };
  return state.endpointIndex;
}

/** The tag for a source/destination: a name is looked up, a literal is read. Null for "any". */
function endpointKind(name) {
  const text = String(name || "").trim();
  if (ANY_ADDRESS.test(text)) return null;
  const index = endpointIndex();
  if (index.services.has(text) && !index.objects.has(text) && !index.groups.has(text)) return "svc";
  if (index.groups.has(text)) return "group";
  if (index.objects.has(text)) {
    const value = String(index.objects.get(text) || "").trim();
    // An object defined as the whole address space is a network: every address.
    return ANY_ADDRESS.test(value) && value ? "net" : addressKind(value) || "obj";
  }
  return addressKind(text) || "obj";
}

/** A name or address tagged as an endpoint; "any" stays plain. */
function endpointTag(name) {
  const kind = endpointKind(name);
  if (!kind) return `<span class="rel-chip is-any">${escapeHtml(name)}</span>`;
  const value = endpointIndex().objects.get(String(name).trim());
  return entityTag(kind, name, { title: `${ENTITY_KINDS[kind].meaning}: ${name}${value && value !== name ? ` = ${value}` : ""}` });
}

/** Platforms that build switches and routers; the server says which one each export is. */
const NETWORK_DEVICE_VENDORS = new Set(["cisco_ios", "arista_eos", "huawei_vrp", "aruba_switch", "juniper_junos"]);

function deviceKindOf(vendor, explicit) {
  if (explicit && ENTITY_KINDS[explicit]) return explicit;
  if (!vendor) return "device";
  if (vendor === "aruba_switch") return "switch";
  return NETWORK_DEVICE_VENDORS.has(vendor) ? "device" : "firewall";
}

/** Whether a finding's target names the device or one of its virtual contexts. */
function targetKind(name) {
  const result = state.result;
  if (!result) return "firewall";
  const contexts = result.inventory_contexts || [];
  const deviceName = result.inventory?.device_name;
  if (contexts.length > 1 && name && name !== deviceName && contexts.some((c) => c.context_name === name)) return "context";
  return deviceKindOf(result.vendor, result.device_kind);
}

/** What the name at the end of a finding's title is: a rule, a NAT rule, an interface… */
function findingSubjectKind(finding) {
  if (finding.rule_relation) return "rule";
  const control = (finding.id.match(/\bFRR-[A-Z]+-\d+/) || [""])[0];
  if (/^FRR-NAT-/.test(control)) return "nat";
  if (/^FRR-VPN-/.test(control)) return "vpn";
  if (/^FRR-(OBJECT)-/.test(control)) return "obj";
  if (/^FRR-(SERVICE)-/.test(control)) return "svc";
  if (finding.policy_sequence != null || finding.rulebase_name) return "rule";
  const policies = policyNameIndex();
  if ((finding.evidence || []).some((e) => policies[e.location]) || finding.id.split(":").some((part) => policies[part])) return "rule";
  if (finding.interface_name && findingInstanceLabel(finding).includes(finding.interface_name)) return "iface";
  if (finding.zone && findingInstanceLabel(finding).includes(finding.zone)) return "zone";
  return null;
}

function renderEntityLegend() {
  const rows = ["firewall", "router", "switch", "context", "rule", "nat", "vpn", "zone", "iface", "host", "net", "fqdn", "group", "obj", "svc"]
    .map((kind) => `<li>${entityTag(kind, kind === "context" ? "MANAGEMENT" : { firewall: "EDGE-FW", router: "CORE-RTR", switch: "ACCESS-SW", rule: "DMZ-WAN-ANY", nat: "WEB_PUBLISH", vpn: "Tunnel2", zone: "DMZ", iface: "port1", host: "WEB_SERVER1", net: "LAN_10.0.0.0", fqdn: "updates.example.com", group: "WEB_SERVERS", obj: "UNRESOLVED", svc: "HTTPS" }[kind])}<span>${escapeHtml(ENTITY_KINDS[kind].meaning)}${kind === "context" ? " — shown as VDOM, VSYS or CONTEXT by platform" : ""}</span></li>`)
    .join("");
  return `<ul class="ent-legend">${rows}</ul><p class="muted-text ent-legend-note">Priority (P1–P4) and severity keep their own red, amber and yellow; these tags never use them.</p>`;
}
