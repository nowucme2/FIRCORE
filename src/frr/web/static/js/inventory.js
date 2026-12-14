// Inventory tables, CSV, rule relation, config snippets, status lines, formatting.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

const INVENTORY_ROW_CAP = 100;

function inventorySectionKey(title) {
  return String(title)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

// The filter list is read back off the rendered rows so that a context name
// always matches exactly what a row holds, whatever the parser produced.
function inventoryContextOptions(sections) {
  const names = new Set();
  sections.forEach((section) => {
    if (section.contextIndex < 0) {
      return;
    }
    section.rows.forEach((row) => {
      const name = String(row[section.contextIndex] ?? "").trim();
      if (name) {
        names.add(name);
      }
    });
  });
  return [...names].sort((left, right) => left.localeCompare(right));
}

function inventoryVisibleRows(section) {
  const query = state.inventorySearch.trim().toLowerCase();
  let rows = section.rows;
  if (state.inventoryContext !== "all" && section.contextIndex >= 0) {
    rows = rows.filter((row) => String(row[section.contextIndex] ?? "").trim() === state.inventoryContext);
  }
  if (query) {
    rows = rows.filter((row) => row.some((cell) => String(cell ?? "").toLowerCase().includes(query)));
  }
  return rows;
}

function inventoryCount(count, noun) {
  return `${count.toLocaleString()} ${noun}${count === 1 ? "" : "s"}`;
}

function describeInventoryFilters() {
  const parts = [];
  if (state.inventoryContext !== "all") {
    parts.push(`context ${state.inventoryContext}`);
  }
  if (state.inventorySearch.trim()) {
    parts.push(`search "${state.inventorySearch.trim()}"`);
  }
  return parts.length ? ` (filtered by ${parts.join(" and ")})` : "";
}

function setInventoryStatus(message, isError = false) {
  elements.inventoryStatus.classList.toggle("hidden", !message);
  elements.inventoryStatus.classList.toggle("error-text", Boolean(message) && isError);
  elements.inventoryStatus.textContent = message || "";
}

function paintInventory() {
  const views = state.inventorySections.map((section) => ({ section, rows: inventoryVisibleRows(section) }));
  const populated = views.filter((view) => view.rows.length);

  const options = populated.map(
    (view) => `<option value="${escapeAttribute(view.section.key)}">${escapeHtml(view.section.title)} (${view.rows.length.toLocaleString()})</option>`
  );
  elements.inventorySectionJump.innerHTML = ['<option value="">Select section</option>'].concat(options).join("");

  const previousChoice = elements.inventoryDownloadSelect.value;
  elements.inventoryDownloadSelect.innerHTML = ['<option value="__all__">Full inventory</option>'].concat(options).join("");
  if ([...elements.inventoryDownloadSelect.options].some((option) => option.value === previousChoice)) {
    elements.inventoryDownloadSelect.value = previousChoice;
  }

  elements.inventoryList.innerHTML = views.map(renderInventorySection).join("");

  const total = views.reduce((sum, view) => sum + view.rows.length, 0);
  const filters = describeInventoryFilters();
  setInventoryStatus(
    filters ? `Showing ${inventoryCount(total, "row")} in ${populated.length} of ${views.length} sections${filters}.` : ""
  );
}

function openInventorySection(key) {
  if (!key) {
    return;
  }
  state.inventoryOpenSections.add(key);
  paintInventory();
  const node = document.getElementById(`inventory-section-${key}`);
  if (node) {
    node.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function inventoryCsvCell(value) {
  const text = String(value ?? "");
  return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
}

function inventoryCsvBlock(headers, rows) {
  return [headers, ...rows].map((row) => row.map(inventoryCsvCell).join(",")).join("\r\n");
}

function downloadInventoryCsv() {
  if (!state.inventorySections.length) {
    return;
  }
  const choice = elements.inventoryDownloadSelect.value || "__all__";
  const views = state.inventorySections
    .map((section) => ({ section, rows: inventoryVisibleRows(section) }))
    .filter((view) => (choice === "__all__" ? view.rows.length : view.section.key === choice));
  if (!views.length) {
    setInventoryStatus("No rows match the current filters, so there is nothing to download.", true);
    return;
  }

  // Sections carry different columns, so a full export is written as one titled
  // block per section rather than forced into a single header row.
  const csv = `\ufeff${views
    .map(({ section, rows }) => [`Section,${inventoryCsvCell(section.title)}`, inventoryCsvBlock(section.headers, rows)].join("\r\n"))
    .join("\r\n\r\n")}\r\n`;
  const device = String(state.result?.inventory?.device_name || "inventory").replace(/[^A-Za-z0-9._-]+/g, "-");
  triggerDownload(
    new Blob([csv], { type: "text/csv;charset=utf-8" }),
    `frr-inventory-${device}-${choice === "__all__" ? "full" : choice}.csv`
  );
  const total = views.reduce((sum, view) => sum + view.rows.length, 0);
  setInventoryStatus(
    `Downloaded ${inventoryCount(total, "row")} from ${inventoryCount(views.length, "section")}${describeInventoryFilters()}.`
  );
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function formatCoverageStatus(status) {
  const labels = {
    automated: "Automated",
    partial: "Partially automated",
    manual: "Manual review",
    not_supported: "Not supported",
  };
  return labels[status] || status || "Unknown";
}

function combineInventory(contexts) {
  const withContext = (items, context, mapper = (item) => item) =>
    (items || []).map((item) => ({ context: context.context_name || context.device_name || "Default", ...mapper(item) }));
  return contexts.reduce(
    (combined, context) => {
      combined.interfaces.push(...withContext(context.interfaces, context));
      combined.zones.push(...(context.zones || []).map((name) => ({ context: context.context_name || "Default", name })));
      combined.address_objects.push(...withContext(context.address_objects, context));
      combined.service_objects.push(...withContext(context.service_objects, context));
      combined.object_groups.push(...withContext(context.object_groups, context));
      combined.security_policies.push(...withContext(context.security_policies, context));
      combined.nat_policies.push(...withContext(context.nat_policies, context));
      combined.vpn_configuration.push(...withContext(context.vpn_configuration, context));
      combined.routes.push(...withContext(context.routes, context));
      combined.certificates.push(...withContext(context.certificates, context));
      return combined;
    },
    {
      interfaces: [],
      zones: [],
      address_objects: [],
      service_objects: [],
      object_groups: [],
      security_policies: [],
      nat_policies: [],
      vpn_configuration: [],
      routes: [],
      certificates: [],
    }
  );
}

function renderInventorySection({ section, rows }) {
  const expanded = state.inventoryExpandedSections.has(section.key);
  const capped = !expanded && rows.length > INVENTORY_ROW_CAP;
  const shown = capped ? rows.slice(0, INVENTORY_ROW_CAP) : rows;
  // A search opens whatever it matched; otherwise the reader decides what is open.
  const open = state.inventorySearch.trim() ? rows.length > 0 : state.inventoryOpenSections.has(section.key);
  const badge =
    rows.length === section.rows.length
      ? rows.length.toLocaleString()
      : `${rows.length.toLocaleString()} of ${section.rows.length.toLocaleString()}`;
  return `
    <article class="inventory-section" id="inventory-section-${escapeAttribute(section.key)}">
      <details data-inventory-section="${escapeAttribute(section.key)}"${open ? " open" : ""}>
        <summary class="inventory-section-head">
          <h3>${escapeHtml(section.title)}</h3>
          <span class="status-badge">${escapeHtml(badge)}</span>
        </summary>
        ${renderInventoryTable(section.headers, shown, section.tags)}
        ${
          capped
            ? `<button class="secondary-action inventory-show-all" type="button" data-inventory-expand="${escapeAttribute(section.key)}">Show all ${inventoryCount(rows.length, "row")}</button>`
            : ""
        }
      </details>
    </article>
  `;
}

// Cell text that is a placeholder, not a name, stays untagged.
const INVENTORY_PLACEHOLDERS = new Set(["N/A", "Unassigned", "Not mapped", "Any", "None", "No IP", "Not derived", "No members", "No peer", "Unknown", "Default", "Disabled", "Enabled"]);

function inventoryCell(cell, tag) {
  const text = String(cell ?? "");
  if (!tag || !text.trim() || INVENTORY_PLACEHOLDERS.has(text)) return escapeHtml(text);
  if (tag === "context" && relContexts().length < 2) return escapeHtml(text);
  if (typeof tag === "function") return tag(text);
  const [kind, list] = tag.split(":");
  const one = (value) => (INVENTORY_PLACEHOLDERS.has(value) ? escapeHtml(value) : kind === "endpoint" ? endpointTag(value) : entityTag(kind, value));
  if (!list) return one(text);
  const names = text.split(/,\s*/).filter(Boolean);
  const cap = 6;
  return `<div class="inv-tags">${names.slice(0, cap).map(one).join("")}${names.length > cap ? `<span class="rel-chip is-more" title="${escapeAttribute(names.slice(cap).join(", "))}">+${names.length - cap} more</span>` : ""}</div>`;
}

function renderInventoryTable(headers, rows, tags = []) {
  if (!rows.length) {
    return '<p class="muted-text">No records extracted.</p>';
  }

  return `
    <div class="table-scroll">
      <table>
        <thead>
          <tr>${headers.map((header) => `<th>${escapeHtml(header)}</th>`).join("")}</tr>
        </thead>
        <tbody>
          ${rows
            .map(
              (row) => `
                <tr>${row.map((cell, index) => `<td>${inventoryCell(cell, tags[index])}</td>`).join("")}</tr>
              `
            )
            .join("")}
        </tbody>
      </table>
    </div>
  `;
}

/** The rule an evidence location names, where the finding compares rules. */
function ruleNameForLocation(finding, location) {
  const relation = finding.rule_relation;
  if (!relation) {
    return "";
  }
  for (const side of [relation.earlier, relation.later]) {
    if (side && side.policy_id === location) {
      return `rule ${side.name}`;
    }
  }
  return "";
}

/**
 * "Rule A shadows rule B", side by side.
 *
 * The finding used to name only the rule that never matches; the one taking
 * its traffic was a sentence in the evidence with no line to open. Both are
 * shown here in fixed colours -- blue for the rule that is matched first,
 * amber for the one it hides -- and the same colours band them in the
 * configuration window.
 */
function renderRuleRelation(relation) {
  const conflict = relation.kind === "action-conflict";
  const sideCard = (side, other, role) => {
    const winner = role === "shadowing";
    const label = winner
      ? (conflict ? "Overrides \u2014 matched first" : "Shadowing \u2014 matched first")
      : (conflict ? "Overridden \u2014 never applied" : "Shadowed \u2014 never matched");
    const word = RULE_NUMBER_WORD[state.result?.vendor];
    const position = side.position
      ? `#${escapeHtml(side.position)} of ${escapeHtml(side.total)} in the list${word && side.sequence != null && side.sequence !== side.position ? ` \u00b7 ${word} ${escapeHtml(side.sequence)}` : ""}`
      : escapeHtml(ruleNumber(null, side.sequence));
    const jump = side.start_line
      ? ` \u00b7 <button type="button" class="proof-jump relation-proof" title="Show both rules here">line ${escapeHtml(side.start_line)}</button>`
      : "";
    return `<div class="rule-side rule-side-${role}">
      <span class="rule-side-label">${winner ? "A" : "B"} \u00b7 ${label}</span>
      <strong class="rule-side-name">${escapeHtml(side.name)}</strong>
      <small>${position} \u00b7 ${escapeHtml(side.action)}${jump}</small>
    </div>`;
  };
  const relationLabel = { same: "= same", inside: "\u2282 inside A", opposite: "\u2260 opposite" };
  const rows = (relation.fields || [])
    .map(
      (row) => `<tr class="rel-${escapeAttribute(row.relation)}">
        <th>${escapeHtml(row.field)}</th>
        <td class="rule-a">${escapeHtml(row.earlier)}</td>
        <td class="rule-b">${escapeHtml(row.later)}</td>
        <td><span class="rel-chip rel-chip-${escapeAttribute(row.relation)}">${escapeHtml(relationLabel[row.relation] || row.relation)}</span></td>
      </tr>`
    )
    .join("");
  const also = (relation.also_covered_by || []).length
    ? `<p class="rule-also">Also covered by: ${relation.also_covered_by.map(escapeHtml).join(", ")}</p>`
    : "";
  const serious = relation.verdict_kind === "conflict_permits";
  return `<div class="rule-relation verdict-${escapeAttribute(relation.verdict_kind)}">
    <div class="rule-pair">
      ${sideCard(relation.earlier, relation.later, "shadowing")}
      <span class="rule-pair-arrow" aria-hidden="true">\u2192</span>
      ${sideCard(relation.later, relation.earlier, "shadowed")}
    </div>
    <div class="rule-compare-wrap"><table class="rule-compare">
      <thead><tr><th>Field</th><th class="rule-a">A \u2014 ${escapeHtml(relation.earlier.name)}</th><th class="rule-b">B \u2014 ${escapeHtml(relation.later.name)}</th><th>Why</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>
    <div class="relation-snippets" data-a-start="${escapeAttribute(relation.earlier.start_line || "")}" data-a-end="${escapeAttribute(relation.earlier.end_line || "")}" data-b-start="${escapeAttribute(relation.later.start_line || "")}" data-b-end="${escapeAttribute(relation.later.end_line || "")}"></div>
    ${also}
    <div class="rule-verdict${serious ? " rule-verdict-serious" : ""}">
      <strong>${serious ? "Verdict \u2014 security control not working:" : "Verdict:"}</strong> ${escapeHtml(relation.verdict)}
    </div>
  </div>`;
}

// ----- configuration shown in place ---------------------------------------

/**
 * The review's own configuration lines, or null.
 *
 * Line numbers are the backend's, counted on the file as uploaded -- the
 * editor's text, not the trimmed copy kept for reports. After a review is
 * loaded from history the editor may hold a different file, and quoting its
 * lines would show the wrong rule, so nothing is shown then.
 */
function reviewConfigLines() {
  const text = elements.configText?.value || "";
  const normalized = (value) => value.replace(/\r\n?/g, "\n").trim();
  if (!state.configText || normalized(text) !== normalized(state.configText)) return null;
  if (configView.snippetSource !== text) {
    configView.snippetSource = text;
    configView.snippetLines = text.split("\n");
  }
  return configView.snippetLines;
}

const SNIPPET_CONTEXT = 2;

const SNIPPET_MAX = 60;

function configSnippet({ line = null, start = null, end = null, role = "", label = "", saved = null }) {
  if (!line && !start && (saved?.lines?.length || saved?.snippet)) return savedConfigSnippet(saved, role, label);
  const lines = reviewConfigLines();
  if (!lines) {
    if (saved?.lines?.length || saved?.snippet) return savedConfigSnippet(saved, role, label);
    return `<div class="config-snippet snippet-missing">This review was loaded from history, so its configuration is not open. Load the file from Stored files to see these lines.</div>`;
  }
  const focus = line || start;
  let from = Math.max(1, (start || focus) - SNIPPET_CONTEXT);
  let to = Math.min(lines.length, (end || focus) + SNIPPET_CONTEXT);
  if (to - from + 1 > SNIPPET_MAX) {
    // A long block is cut around the line that proves the finding.
    from = Math.max(1, focus - Math.floor(SNIPPET_MAX / 2));
    to = Math.min(lines.length, from + SNIPPET_MAX - 1);
  }
  const rows = [];
  for (let n = from; n <= to; n += 1) {
    const inBlock = start && end && n >= start && n <= end;
    const cls = [n === line ? "hl" : "", inBlock ? "in-block" : ""].filter(Boolean).join(" ");
    rows.push(`<span class="sl ${cls}"><span class="ln">${n}</span><span class="lt">${escapeHtml(lines[n - 1] ?? "")}</span></span>`);
  }
  const full = `data-proof-line="${escapeAttribute(focus)}"${start && end ? ` data-proof-start="${escapeAttribute(start)}" data-proof-end="${escapeAttribute(end)}"` : ""}`;
  return `<div class="config-snippet${role ? ` snippet-${escapeAttribute(role)}` : ""}">
    <div class="snippet-head">
      <span>${label ? `${escapeHtml(label)} \u00b7 ` : ""}lines ${from}\u2013${to}</span>
      <span class="snippet-actions">
        <button type="button" class="link-button snippet-copy" data-copy-from="${start && end ? start : from}" data-copy-to="${start && end ? end : to}" title="${start && end ? "Copy the rule (context lines excluded)" : "Copy these lines"}">Copy</button>
        <button type="button" class="link-button open-full-config" ${full}>Open in full configuration</button>
      </span>
    </div>
    <pre>${rows.join("")}</pre>
  </div>`;
}

/** Stored proof remains viewable without opening or trusting another file. */
function savedConfigSnippet(saved, role = "", label = "") {
  const lines = saved.lines?.length ? saved.lines : [
    { number: saved.line, text: saved.snippet, role: "proof" },
  ];
  const rows = lines.map((row) => {
    const proof = row.role === "proof";
    const number = row.role === "gap" ? "⋯" : (row.number || "—");
    const note = proof ? (saved.insertion ? "  ◀ add it here" : "  ◀ evidence") : "";
    return `<span class="sl${proof ? " hl" : ""}"><span class="ln">${escapeHtml(number)}</span><span class="lt">${escapeHtml(row.text || "")}${escapeHtml(note)}</span></span>`;
  });
  return `<div class="config-snippet${role ? ` snippet-${escapeAttribute(role)}` : ""}"><div class="snippet-head"><span>${label ? `${escapeHtml(label)} · ` : ""}Saved configuration evidence</span></div><pre tabindex="0" aria-label="Scrollable configuration evidence">${rows.join("")}</pre></div>`;
}

function toggleInlineProof(button) {
  const slot = button.closest("li")?.querySelector(".snippet-slot");
  if (!slot) return;
  if (slot.innerHTML) {
    slot.innerHTML = "";
    button.classList.remove("active");
    return;
  }
  const number = (value) => Number(value) || null;
  const role = button.dataset.inlineRole || "";
  const saved = slot.dataset.savedProof ? JSON.parse(slot.dataset.savedProof) : null;
  slot.innerHTML = configSnippet({
    line: number(button.dataset.inlineLine),
    start: number(button.dataset.inlineStart),
    end: number(button.dataset.inlineEnd),
    role,
    saved,
    label: role === "shadowing" ? "A \u2014 matched first" : role === "shadowed" ? "B \u2014 never matched" : "",
  });
  button.classList.add("active");
}

function toggleRelationSnippets(button) {
  const holder = button.closest(".rule-relation")?.querySelector(".relation-snippets");
  if (!holder) return;
  if (holder.innerHTML) {
    holder.innerHTML = "";
    return;
  }
  const n = (key) => Number(holder.dataset[key]) || null;
  holder.innerHTML =
    configSnippet({ start: n("aStart"), end: n("aEnd"), line: n("aStart"), role: "shadowing", label: "A \u2014 matched first" }) +
    configSnippet({ start: n("bStart"), end: n("bEnd"), line: n("bStart"), role: "shadowed", label: "B \u2014 never matched" });
}

async function copySnippet(button) {
  const lines = reviewConfigLines();
  if (!lines) return;
  const text = lines.slice(Number(button.dataset.copyFrom) - 1, Number(button.dataset.copyTo)).join("\n");
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
  window.setTimeout(() => { button.textContent = "Copy"; }, 1500);
}

async function copyFindingLink(button) {
  try {
    await navigator.clipboard.writeText(location.href);
    button.textContent = "Link copied";
  } catch {
    button.textContent = "Copy failed";
  }
  window.setTimeout(() => { button.textContent = "Copy link"; }, 1500);
}

function renderList(items) {
  if (!items.length) {
    return "<p>None provided.</p>";
  }
  return `<ul>${items.map((item) => `<li>${item}</li>`).join("")}</ul>`;
}

function highestSeverity(findings) {
  const order = ["critical", "high", "medium", "low", "info"];
  const found = order.find((severity) => findings.some((finding) => finding.severity === severity));
  return found ? found[0].toUpperCase() + found.slice(1) : "None";
}

/** Vendor names as their owners write them; anything unlisted is title-cased. */
const VENDOR_LABELS = {
  fortinet_fortigate: "Fortinet FortiGate", palo_alto_networks: "Palo Alto PAN-OS", cisco_asa: "Cisco ASA",
  cisco_firepower: "Cisco Firepower", cisco_ios: "Cisco IOS / NX-OS", juniper_srx: "Juniper SRX",
  sonicwall: "SonicWall SonicOS", sophos_firewall: "Sophos Firewall", check_point: "Check Point Gaia",
  pfsense: "pfSense", opnsense: "OPNsense", arista_eos: "Arista EOS", huawei_vrp: "Huawei VRP",
  aruba_switch: "Aruba / HPE switch", juniper_junos: "Juniper Junos (EX/MX)",
};

function formatVendor(vendor) {
  if (!vendor) return "";
  if (VENDOR_LABELS[vendor]) return VENDOR_LABELS[vendor];
  return vendor
    .split("_")
    .map((part) => part[0].toUpperCase() + part.slice(1))
    .join(" ");
}

function setStatus(message, isError) {
  elements.reviewStatus.textContent = message;
  elements.reviewStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setKnowledgeStatus(message, isError) {
  elements.knowledgeStatus.textContent = message;
  elements.knowledgeStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setFilesStatus(message, isError) {
  elements.filesStatus.textContent = message;
  elements.filesStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setRescanStatus(message, isError) {
  elements.rescanStatus.textContent = message;
  elements.rescanStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setRescanReportAvailability(available, item = null) {
  for (const button of [elements.rescanHtmlReportButton, elements.rescanDocxReportButton, elements.rescanPdfReportButton, elements.rescanXlsxReportButton]) {
    button.disabled = !available;
  }
  elements.rescanReportDescription.textContent = available
    ? `Latest rescan: ${item?.filename || state.reviewName || state.reviewId}. Download the original-scan versus latest-rescan report.`
    : "No completed rescan report is available yet.";
}

function setHistoryStatus(message, isError) {
  elements.historyStatus.textContent = message;
  elements.historyStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function setAssistantStatus(message, isError) {
  elements.assistantStatus.textContent = message;
  elements.assistantStatus.style.color = isError ? "var(--red)" : "var(--muted)";
  elements.floatingAssistantStatus.textContent = message;
  elements.floatingAssistantStatus.style.color = isError ? "var(--red)" : "var(--muted)";
}

function toggleFloatingAssistant(forceOpen) {
  const shouldOpen = forceOpen ?? elements.floatingAssistantWindow.classList.contains("hidden");
  elements.floatingAssistantWindow.classList.toggle("hidden", !shouldOpen);
  elements.floatingAssistantLauncher.setAttribute("aria-expanded", String(shouldOpen));
  document.body.classList.toggle("assistant-docked", shouldOpen && assistantLayout().mode === "docked");
  if (shouldOpen) {
    applyAssistantLayout();
    renderAssistantConversation();
    elements.floatingAssistantQuestion.focus();
  }
}

function clearAssistantConversation() {
  elements.assistantMessages.innerHTML = "";
  saveAssistantConversation([]);
  renderAssistantConversation();
  setAssistantStatus("", false);
}

function expireSession() {
  localStorage.removeItem("frrToken");
  localStorage.removeItem("frrUser");
  localStorage.removeItem("frrRole");
  localStorage.removeItem("frrName");
  state.token = "";
  state.user = "";
  state.name = "";
  showLogin();
  elements.loginError.textContent = "Session expired. Sign in again.";
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function escapeAttribute(value) {
  return escapeHtml(value).replaceAll("`", "&#096;");
}

function formatBytes(bytes) {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return date.toLocaleString();
}
