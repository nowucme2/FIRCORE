// Stored files, review history, knowledge sources, headline metrics, shared helpers.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

function renderAssistantMessage(question, payload) {
  // The Assistant result tab keeps its own newest-first log; the floating
  // window draws from the conversation state instead.
  const block = document.createElement("article");
  block.className = "assistant-message";
  block.innerHTML = `
    <div class="assistant-question">${escapeHtml(question)}</div>
    <div class="assistant-markdown">${renderAssistantMarkdown(payload.answer || "No answer returned.")}</div>
    <small>${escapeHtml(assistantSourceLabel(payload.source, payload.model))}</small>
  `;
  elements.assistantMessages.prepend(block);
}

function renderKnowledgeDashboard() {
  const dashboard = state.knowledge;
  if (!dashboard) {
    return;
  }

  elements.knowledgeSourcesMetric.textContent = String(dashboard.sources.length);
  elements.pendingKnowledgeMetric.textContent = `${dashboard.pending_updates.length} pending`;
  elements.knowledgeEngineSummary.textContent = dashboard.engine_summary || "";
  const latestVersions = latestKnowledgeVersionsBySource(dashboard.versions || []);
  elements.knowledgeSourcesList.innerHTML = dashboard.sources
    .map((source) => renderKnowledgeSource(source, latestVersions.get(source.id)))
    .join("");

  const allUpdates = [...dashboard.pending_updates, ...dashboard.published_updates];
  elements.knowledgeUpdatesList.innerHTML = allUpdates.length
    ? allUpdates.map(renderKnowledgeUpdate).join("")
    : '<p class="muted-text">No knowledge changes detected.</p>';
  elements.benchmarkMarketplaceList.innerHTML = state.benchmarkMarketplace.length
    ? state.benchmarkMarketplace.map(renderBenchmarkMarketplaceItem).join("")
    : '<p class="muted-text">No benchmark snapshots downloaded yet.</p>';
  elements.vulnerabilityMarketplaceList.innerHTML = state.vulnerabilityMarketplace.length
    ? state.vulnerabilityMarketplace.map(renderVulnerabilityMarketplaceItem).join("")
    : '<p class="muted-text">No vulnerability snapshots downloaded yet.</p>';

}

//: Every upload is kept, so this list only grows. Rendering all of it produced
//: a 53,000 pixel page with no way to find one file.
const STORED_FILE_CAP = 50;

function renderStoredFiles(files) {
  state.storedFiles = files;
  paintStoredFiles();
}

function paintStoredFiles() {
  const all = state.storedFiles || [];
  if (!all.length) {
    elements.storedFilesStatus.classList.add("hidden");
    elements.storedFilesList.innerHTML = '<p class="muted-text">No files stored yet.</p>';
    return;
  }
  const query = (state.storedFilesSearch || "").trim().toLowerCase();
  const matched = query
    ? all.filter((file) =>
        `${file.filename} ${file.folder} ${file.path}`.toLowerCase().includes(query)
      )
    : all;
  const capped = !state.storedFilesShowAll && matched.length > STORED_FILE_CAP;
  const files = capped ? matched.slice(0, STORED_FILE_CAP) : matched;

  const parts = [];
  if (query || capped || matched.length !== all.length) {
    parts.push(
      `Showing ${files.length.toLocaleString()} of ${matched.length.toLocaleString()} matching ${matched.length === 1 ? "file" : "files"}` +
        (matched.length === all.length ? "." : ` from ${all.length.toLocaleString()} stored.`)
    );
  }
  elements.storedFilesStatus.classList.toggle("hidden", !parts.length);
  elements.storedFilesStatus.textContent = parts.join(" ");

  if (!files.length) {
    elements.storedFilesList.innerHTML = '<p class="muted-text">No stored file matches that search.</p>';
    return;
  }

  elements.storedFilesList.innerHTML = files
    .map(
      (file) => `
        <article class="stored-file-item">
          <label class="file-select-row">
            <input type="checkbox" data-file-select="${escapeAttribute(file.id)}" />
            <span>
              <strong>${escapeHtml(file.filename)}</strong>
              <p>${escapeHtml(file.folder)} &middot; ${formatBytes(file.size)}</p>
              <small>${escapeHtml(file.path)}</small>
            </span>
          </label>
          <div class="file-actions">
            ${isReadableConfigFile(file.filename) ? `<button type="button" data-load-file="${escapeAttribute(file.id)}">Load</button>` : ""}
            <button type="button" data-download-file="${escapeAttribute(file.id)}">Download</button>
            <button type="button" data-delete-file="${escapeAttribute(file.id)}">Delete</button>
          </div>
        </article>
      `
    )
    .join("") +
    (capped
      ? `<button class="secondary-action inventory-show-all" type="button" id="storedFilesShowAll">Show all ${matched.length.toLocaleString()} files</button>`
      : "");
}

function isReadableConfigFile(filename) {
  return /\.(txt|conf|cfg|xml|json|log)$/i.test(filename || "");
}

function renderStorageFolders(selectedFolder) {
  const folders = state.storageFolders.length ? state.storageFolders : [{ name: "default" }];
  elements.storageFolder.innerHTML = folders
    .map((folder) => {
      const selected = folder.name === selectedFolder ? " selected" : "";
      return `<option value="${escapeAttribute(folder.name)}"${selected}>${escapeHtml(folder.name)}</option>`;
    })
    .join("");
  if (!folders.some((folder) => folder.name === selectedFolder)) {
    elements.storageFolder.value = folders[0]?.name || "default";
  }
}

function selectedStoredFileIds() {
  return Array.from(document.querySelectorAll("[data-file-select]:checked")).map(
    (checkbox) => checkbox.dataset.fileSelect
  );
}

function setStoredFileSelection(checked) {
  document.querySelectorAll("[data-file-select]").forEach((checkbox) => {
    checkbox.checked = checked;
  });
}

function renderReviewHistory(items) {
  if (!items.length) {
    elements.reviewHistoryList.innerHTML = '<p class="muted-text">No review history yet.</p>';
    return;
  }

  elements.reviewHistoryList.innerHTML = items
    .map(
      (item) => `
        <article class="stored-file-item">
          <div>
            <strong>${escapeHtml(item.filename)}</strong>
            <p>${item.review_type === "rescan" ? `Rescan of ${escapeHtml(item.baseline_review_id || "unknown scan")} &middot; ${item.resolved_count || 0} resolved &middot; ${item.still_present_count || 0} still present` : "Original scan"}</p>
            <p><b class="ent-mini ent-device" title="${escapeAttribute(ENTITY_KINDS[deviceKindOf(item.vendor, item.device_kind)].meaning)}">${escapeHtml(entityTagLabel(deviceKindOf(item.vendor, item.device_kind)))}</b> ${escapeHtml(formatVendor(item.vendor))} &middot; ${escapeHtml(
              item.finding_count
            )} total &middot; ${escapeHtml(item.confirmed_count || 0)} confirmed &middot; ${escapeHtml(item.manual_validation_count || 0)} manual &middot; highest ${escapeHtml(item.highest_severity)}</p>
            <small>${escapeHtml(item.folder)} &middot; ${escapeHtml(formatDate(item.created_at))}</small>
          </div>
          <div class="file-actions">
            <button type="button" data-load-review="${escapeAttribute(item.id)}">Load</button>
            <button type="button" data-delete-review="${escapeAttribute(item.id)}">Delete</button>
          </div>
        </article>
      `
    )
    .join("");
}

function renderRescanBaselines(items, loadLatestReport = false) {
  const selected = elements.rescanBaseline.value;
  const scans = items.filter((item) => (item.review_type || "scan") === "scan");
  elements.rescanBaseline.innerHTML = [
    '<option value="">Choose an original scan</option>',
    ...scans.map((item) => `<option value="${escapeAttribute(item.id)}">${escapeHtml(item.filename)} — ${plural(item.finding_count, "finding")} — ${escapeHtml(formatDate(item.created_at))}</option>`),
  ].join("");
  if (scans.some((item) => item.id === selected)) elements.rescanBaseline.value = selected;
  setRescanStatus(scans.length ? "Choose the original scan, then upload the updated configuration." : "Run an original scan before starting a rescan.", false);
  const latestRescan = items.find((item) => item.review_type === "rescan");
  if (latestRescan && loadLatestReport) {
    loadLatestRescanForReport(latestRescan);
  } else if (!latestRescan) {
    setRescanReportAvailability(false);
  }
}

async function loadLatestRescanForReport(item) {
  if (state.reviewId === item.id && state.result?.review_type === "rescan") {
    setRescanReportAvailability(true, item);
    return;
  }
  try {
    const response = await fetch(`/api/v1/history/${encodeURIComponent(item.id)}`, { headers: authHeaders() });
    if (!response.ok) throw new Error(await response.text());
    const record = await response.json();
    state.result = record.result;
    state.reviewId = record.item.id;
    state.reviewName = reviewNameFromFile(record.item.filename);
    state.reviewTimestamp = timestampFromStoredFile(record.item.filename) || currentTimestamp();
    setRescanReportAvailability(true, record.item);
  } catch (error) {
    setRescanReportAvailability(false);
    setRescanStatus(`Could not load the latest rescan report: ${error.message}`, true);
  }
}

function latestKnowledgeVersionsBySource(versions) {
  const latestVersions = new Map();
  for (const version of versions) {
    if (!latestVersions.has(version.source_id)) {
      latestVersions.set(version.source_id, version);
    }
  }
  return latestVersions;
}

function renderKnowledgeSource(source, version) {
  return `
    <article class="compact-item">
      <div>
        <strong>${escapeHtml(source.name)}</strong>
        <p>${escapeHtml(source.source_type)} &middot; ${escapeHtml(source.trust_level)} &middot; ${escapeHtml(
          source.approval_mode
        )}</p>
        <p>${escapeHtml(source.import_mode || "manual/local")} &middot; ${escapeHtml(
          source.update_status || "not connected"
        )}</p>
        <small>${escapeHtml(source.access_notes || "")}</small>
      </div>
      <span class="status-badge" title="${escapeAttribute(
        version ? "Loaded version" : "Listed as a reference. No document has been imported for this source yet."
      )}">${escapeHtml(version?.version || "reference only")}</span>
    </article>
  `;
}

function renderKnowledgeUpdate(update) {
  const actions =
    update.status === "discovered"
      ? `
        <div class="inline-actions">
          <button type="button" data-knowledge-action="approve" data-update-id="${escapeAttribute(
            update.id
          )}">Approve</button>
          <button type="button" data-knowledge-action="reject" data-update-id="${escapeAttribute(
            update.id
          )}">Reject</button>
        </div>
      `
      : "";

  return `
    <article class="compact-item stacked">
      <div class="compact-title-row">
        <strong>${escapeHtml(update.document_title)}</strong>
        <span class="status-badge">${escapeHtml(update.status)}</span>
      </div>
      <p>${escapeHtml(update.change_summary)}</p>
      <small>${escapeHtml(update.previous_version || "new")} &rarr; ${escapeHtml(update.new_version)}</small>
      ${actions}
    </article>
  `;
}

function renderBenchmarkMarketplaceItem(item) {
  const approveReject =
    item.status === "pending_review"
      ? `
        <div class="inline-actions">
          <button type="button" data-marketplace-action="approve" data-marketplace-id="${escapeAttribute(
            item.id
          )}">Approve</button>
          <button type="button" data-marketplace-action="reject" data-marketplace-id="${escapeAttribute(
            item.id
          )}">Reject</button>
        </div>
      `
      : "";
  const apply =
    item.status === "approved"
      ? `
        <div class="inline-actions">
          <button type="button" data-marketplace-action="apply" data-marketplace-id="${escapeAttribute(
            item.id
          )}">Apply</button>
        </div>
      `
      : "";
  return `
    <article class="compact-item stacked">
      <div class="compact-title-row">
        <strong>${escapeHtml(item.name)}</strong>
        <span class="status-badge">${escapeHtml(item.status)}</span>
      </div>
      <p>${escapeHtml(item.url)}</p>
      <small>${escapeHtml(item.checksum ? item.checksum.slice(0, 16) : item.error || "no checksum")} &middot; ${
        item.size_bytes ? escapeHtml(formatBytes(item.size_bytes)) : "0 B"
      }</small>
      ${approveReject}
      ${apply}
    </article>
  `;
}

function renderVulnerabilityMarketplaceItem(item) {
  const approveReject =
    item.status === "pending_review"
      ? `
        <div class="inline-actions">
          <button type="button" data-vulnerability-action="approve" data-vulnerability-id="${escapeAttribute(
            item.id
          )}">Approve</button>
          <button type="button" data-vulnerability-action="reject" data-vulnerability-id="${escapeAttribute(
            item.id
          )}">Reject</button>
        </div>
      `
      : "";
  const apply =
    item.status === "approved"
      ? `
        <div class="inline-actions">
          <button type="button" data-vulnerability-action="apply" data-vulnerability-id="${escapeAttribute(
            item.id
          )}">Apply</button>
        </div>
      `
      : "";
  return `
    <article class="compact-item stacked">
      <div class="compact-title-row">
        <strong>${escapeHtml(item.name)}</strong>
        <span class="status-badge">${escapeHtml(item.status)}</span>
      </div>
      <p>${escapeHtml(item.url)}</p>
      <small>${escapeHtml(plural(item.record_count, "record"))} parsed &middot; ${escapeHtml(
        item.applied_records
      )} applied &middot; ${escapeHtml(item.checksum ? item.checksum.slice(0, 16) : item.error || "no checksum")}</small>
      ${approveReject}
      ${apply}
    </article>
  `;
}

// A control id is not always digit-suffixed: FRR-VULN-NO-ADVISORY-DATA,
// FRR-VULN-VERSION-MISSING and FRR-CANDIDATE are not. Requiring \d+ made
// those three fall back to the per-instance title, so every instance became
// its own group -- six identical "Firmware was not checked" cards on one
// FortiGate. ':' is excluded from the class, so a finding id still yields
// its control and stops before the context suffix.
// Must stay identical to ReportGenerator.RULE_ID, or the workspace and the
// report group findings differently.
const RULE_ID_PATTERN = /FRR-[A-Z0-9]+(?:-[A-Z0-9]+)*/;

/**
 * One row per control, with how many instances it raised and where.
 *
 * The table listed every instance, so a control that fired on six rules filled
 * six consecutive rows with the same name. It is the first thing shown on the
 * Results tab, and it hid how many distinct checks actually failed.
 */


/**
 * The four headline figures, every one of them a count of distinct findings.
 *
 * The row previously mixed denominators in adjacent tiles: "Findings" counted
 * controls, "Affected instances" counted rows, and "Assessment status" counted
 * rows again -- on one FortiGate that rendered "Findings 37" beside "Manual 37"
 * where the distinct manual count was 9. Nothing on screen said the two 37s
 * measured different things. Instance counts are now the sub-line under the
 * figure they belong to, and the figure is always distinct findings.
 *
 * Severity is split the way the deliverable is: critical/high/medium is the
 * work, low/info is kept for completeness.
 */
function paintHeadlineMetrics(result, findings) {
  const ACTIONABLE = new Set(["critical", "high", "medium"]);
  const worst = new Map();
  const manual = new Set();
  const order = ["critical", "high", "medium", "low", "info"];
  const rank = (severity) => {
    const index = order.indexOf(String(severity || "info").toLowerCase());
    return index === -1 ? order.length : index;
  };

  for (const finding of findings) {
    const key = controlIdOf(finding) || finding.title;
    const severity = String(finding.severity || "info").toLowerCase();
    if (!worst.has(key) || rank(severity) < rank(worst.get(key))) {
      worst.set(key, severity);
    }
    if (finding.assessment_status === "manual_validation") {
      manual.add(key);
    }
  }

  const bySeverity = {};
  for (const severity of worst.values()) {
    bySeverity[severity] = (bySeverity[severity] || 0) + 1;
  }
  const actionable = [...worst.values()].filter((s) => ACTIONABLE.has(s)).length;
  const completeness = worst.size - actionable;
  const actionableInstances = findings.filter((f) =>
    ACTIONABLE.has(String(f.severity || "info").toLowerCase())
  ).length;
  const manualInstances = findings.filter(
    (f) => f.assessment_status === "manual_validation"
  ).length;

  const deviceName =
    (result.inventory_contexts || [])[0]?.device_name || findings[0]?.device_name || "";
  elements.vendorMetric.textContent = formatVendor(result.vendor);
  elements.deviceSubMetric.innerHTML = deviceName ? entityTag(deviceKindOf(result.vendor, result.device_kind), deviceName) : "\u2014";

  elements.actionMetric.textContent = String(actionable);
  const actionParts = order
    .filter((severity) => ACTIONABLE.has(severity) && bySeverity[severity])
    .map((severity) => `${titleCase(severity)} ${bySeverity[severity]}`);
  elements.actionSubMetric.textContent = actionable
    ? `${actionParts.join(" \u00b7 ")} \u2014 ${plural(actionableInstances, "rule or setting", "rules or settings")}`
    : "Nothing rated critical, high or medium";

  elements.completenessMetric.textContent = String(completeness);
  const lowParts = ["low", "info"]
    .filter((severity) => bySeverity[severity])
    .map((severity) => `${titleCase(severity === "info" ? "informational" : severity)} ${bySeverity[severity]}`);
  elements.completenessSubMetric.textContent = lowParts.length
    ? `${lowParts.join(" \u00b7 ")} \u2014 kept for completeness`
    : "None";

  elements.manualMetric.textContent = String(manual.size);
  elements.manualSubMetric.textContent = manual.size
    ? `${plural(manualInstances, "rule or setting", "rules or settings")} the export could not settle`
    : "Every control was settled from the export";
}

function titleCase(value) {
  const text = String(value || "");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function controlIdOf(finding) {
  const match = RULE_ID_PATTERN.exec(finding.id || "");
  return match ? match[0] : finding.title;
}

// "12 stored file(s)" is the shape of a log line, not of an application.
function plural(count, noun, pluralForm) {
  return count === 1 ? `1 ${noun}` : `${count} ${pluralForm || noun + "s"}`;
}

// The one severity order the workspace ranks by. It was re-declared inline in
// three places here and in a dozen across the Python side; the values agreed,
// but nothing held them to it. Mirrors frr/domain/severity.py.
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const UNRANKED_SEVERITY = 9;

function severityRank(value) {
  return SEVERITY_RANK[String(value || "").toLowerCase()] ?? UNRANKED_SEVERITY;
}

/**
 * Assessment status as a badge, since it is no longer a heading.
 *
 * A control can hold instances of more than one status -- some settled from the
 * export, some needing the assessor. That used to split the control into two or
 * three cards carrying the same DOM id, so a Testcase Results row jumped to
 * whichever the browser found first. One card now, and the badge says "mixed".
 */
function renderAssessmentBadge(findings) {
  const statuses = new Set(findings.map((f) => f.assessment_status || "confirmed"));
  const label =
    statuses.size > 1
      ? "mixed"
      : { confirmed: "confirmed", manual_validation: "manual", informational: "info" }[
          [...statuses][0]
        ] || [...statuses][0];
  return `<span class="assessment-chip assessment-${escapeAttribute(
    statuses.size > 1 ? "mixed" : [...statuses][0]
  )}">${escapeHtml(label)}</span>`;
}
