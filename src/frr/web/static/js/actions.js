// Server calls: reviews, files, history, knowledge marketplaces, reports, assistant.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

async function runReview() {
  const text = elements.configText.value.trim();
  if (!text) {
    setStatus("Paste or choose a firewall configuration first.", true);
    return;
  }

  state.configText = text;
  state.reviewName = elements.reviewName.value.trim() || reviewNameFromFile(elements.fileName.textContent);
  state.reviewTimestamp = currentTimestamp();
  setStatus("Running deterministic review...", false);
  elements.reviewButton.disabled = true;
  const scan = window.ScanConsole?.open({ kind: "review", fileName: state.reviewName, lineCount: text.split("\n").length });

  const data = new FormData();
  // The upload keeps its own name: reports are named `<upload>_report`.
  const chosenName = elements.fileName.textContent.trim();
  const uploadName = !chosenName || /^(No file selected|Sample )/i.test(chosenName)
    ? `${state.reviewName}.txt`
    : chosenName;
  // A chosen Word/PDF document is sent as the original file, unless the
  // editor was changed since (then the editor's text is what is reviewed).
  const sendDocument = state.documentFile && elements.configText.value === state.documentPlaceholder;
  if (sendDocument) {
    data.append("file", state.documentFile, state.documentFile.name);
  } else {
    state.documentFile = null;
    data.append("file", new Blob([text], { type: "text/plain" }), uploadName);
  }
  data.append("custom_checklist", elements.customChecklist.value.trim());
  data.append("storage_folder", elements.storageFolder.value.trim() || "default");
  data.append("review_name", state.reviewName);
  data.append("client", elements.reviewClient?.value.trim() || "");
  if (elements.checklistFile.files[0]) {
    data.append("checklist_file", elements.checklistFile.files[0]);
  }
  if (elements.usageFile?.files[0]) {
    data.append("usage_file", elements.usageFile.files[0]);
  }
  data.append("usage_window_days", elements.usageWindowDays?.value.trim() || "");

  try {
    const response = await fetch("/api/v1/reviews/upload", {
      method: "POST",
      headers: authHeaders(),
      body: data,
    });

    if (response.status === 401) {
      scan?.close();
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const payload = await response.json();
    if (payload.extracted_config) {
      // Show what was reviewed: the configuration taken out of the document.
      elements.configText.value = payload.extracted_config;
      state.configText = payload.extracted_config.trim();
      state.documentFile = null;
      configTextChanged(`${elements.fileName.textContent.trim()} (extracted configuration)`);
    }
    scan?.done(payload.result, payload);
    state.result = payload.result;
    state.reviewId = payload.history_item?.id || "";
    state.reportChecklistText = checklistResultToText(state.result.custom_checks || []);
    state.reviewTimestamp = timestampFromStoredFile(payload.stored_files?.[0]?.filename) || state.reviewTimestamp;
    state.lastReport = null;
    elements.checklistFile.value = "";
    elements.checklistFileName.textContent = "No checklist file selected";
    if (elements.usageFile) {
      elements.usageFile.value = "";
      elements.usageFileName.textContent = "No hit-count export selected";
    }
    renderResult();
    switchWorkspaceTab("results");
    if ((state.result.custom_checks || []).length) {
      switchResultTab("checklist");
    } else {
      switchResultTab("findings");
    }
    await loadStoredFiles();
    await loadReviewHistory();
    const reviewWarnings = payload.warnings || [];
    setStatus(
      reviewWarnings.length ? `Review complete. ${reviewWarnings.join(" ")}` : "Review complete.",
      false
    );
  } catch (error) {
    scan?.fail(error.message);
    setStatus(`Review failed: ${error.message}`, true);
  } finally {
    elements.reviewButton.disabled = false;
  }
}

async function loadKnowledgeDashboard() {
  try {
    const response = await fetch("/api/v1/knowledge", {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    state.knowledge = await response.json();
    await loadBenchmarkMarketplace();
    await loadVulnerabilityMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus("Knowledge repository loaded.", false);
  } catch (error) {
    setKnowledgeStatus(`Knowledge dashboard failed: ${error.message}`, true);
  }
}

async function loadVulnerabilityMarketplace() {
  const response = await fetch("/api/v1/knowledge/vulnerability-marketplace", {
    headers: authHeaders(),
  });

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    throw new Error(await response.text());
  }

  state.vulnerabilityMarketplace = await response.json();
}

async function loadBenchmarkMarketplace() {
  const response = await fetch("/api/v1/knowledge/benchmark-marketplace", {
    headers: authHeaders(),
  });

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    throw new Error(await response.text());
  }

  state.benchmarkMarketplace = await response.json();
}

async function loadStoredFiles() {
  try {
    await loadStorageFolders();
    const response = await fetch("/api/v1/files", {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const files = await response.json();
    renderStoredFiles(files);
    setFilesStatus(files.length ? `${plural(files.length, "stored file")}.` : "No stored files yet.", false);
  } catch (error) {
    setFilesStatus(`Stored files failed: ${error.message}`, true);
  }
}

async function loadStorageFolders(selectedFolder = "") {
  const response = await fetch("/api/v1/files/folders", {
    headers: authHeaders(),
  });

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    throw new Error(await response.text());
  }

  state.storageFolders = await response.json();
  renderStorageFolders(selectedFolder || elements.storageFolder.value || "default");
}

async function createStorageFolder() {
  const name = elements.newStorageFolder.value.trim();
  if (!name) {
    setStatus("Enter a folder name first.", true);
    return;
  }

  try {
    const response = await fetch("/api/v1/files/folders", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name }),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const folder = await response.json();
    elements.newStorageFolder.value = "";
    await loadStorageFolders(folder.name);
    setStatus(`Folder ready: ${folder.name}`, false);
  } catch (error) {
    setStatus(`Create folder failed: ${error.message}`, true);
  }
}

async function loadReviewHistory(loadLatestRescanReport = false) {
  try {
    const response = await fetch("/api/v1/history", {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const items = await response.json();
    state.reviewHistory = items;
    renderReviewHistory(items);
    renderCustomerReports(items);
    renderRescanBaselines(items, loadLatestRescanReport);
    setHistoryStatus(
      items.length ? `${plural(items.length, "latest review record")} available. Older scans are pruned automatically.` : "No review history yet.",
      false
    );
  } catch (error) {
    setHistoryStatus(`Review history failed: ${error.message}`, true);
  }
}

/**
 * The customer's own reviews, on the one screen a customer has.
 *
 * History and stored files are already partitioned by the signed-in address,
 * so this list is scoped by the API rather than by the filter below.
 */
function renderCustomerReports(items) {
  if (!elements.customerReportsList) {
    return;
  }
  if (!items.length) {
    elements.customerReportsList.innerHTML =
      '<p class="muted">No reviews yet. Upload a configuration to produce your first report.</p>';
    return;
  }
  elements.customerReportsList.innerHTML = items
    .map((item) => {
      const name = String(item.filename || "").replace(/^\d{14}-[0-9a-f]{8}-/, "");
      return `<button type="button" class="customer-report-row" data-customer-review="${escapeAttribute(
        item.id
      )}">
        <span class="customer-report-name">${escapeHtml(name)}</span>
        <span class="customer-report-meta">${escapeHtml(formatDate(item.created_at))} \u00b7 ${escapeHtml(
          formatVendor(item.vendor)
        )} \u00b7 highest severity ${escapeHtml(item.highest_severity || "none")} \u00b7 ${plural(
          item.finding_count || 0,
          "affected rule or setting",
          "affected rules or settings"
        )}</span>
      </button>`;
    })
    .join("");
}

async function clearReviewHistory() {
  const confirmed = window.confirm("Clear all stored review history records?");
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch("/api/v1/history", {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadReviewHistory();
    setHistoryStatus(`Cleared ${plural(result.deleted, "review record")}.`, false);
  } catch (error) {
    setHistoryStatus(`Clear log failed: ${error.message}`, true);
  }
}

async function loadReviewRecord(reviewId, via = "history") {
  try {
    // A review someone else ran for this person's company is opened through
    // the dashboard route, which checks the client; history is private.
    const base = via === "dashboard" ? "/api/v1/dashboard/reviews" : "/api/v1/history";
    const response = await fetch(`${base}/${encodeURIComponent(reviewId)}`, {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const record = await response.json();
    state.result = record.result;
    state.reviewId = record.item.id;
    state.configText = "";
    state.reviewName = reviewNameFromFile(record.item.filename);
    state.reviewTimestamp = timestampFromStoredFile(record.item.filename) || currentTimestamp();
    state.lastReport = null;
    renderResult();
    if (state.role === "customer") {
      // A customer has no Results tab; their report buttons are on Upload.
      switchWorkspaceTab("upload");
      const loaded = document.querySelector("#customerLoadedReview");
      if (loaded) {
        const device = record.result?.inventory?.device_name;
        loaded.innerHTML = `Open now: <strong>${escapeHtml(state.reviewName)}</strong>${
          device ? ` ${entityTag(deviceKindOf(record.result?.vendor, record.result?.device_kind), device)}` : ""
        }, reviewed ${escapeHtml(formatDate(record.item.created_at))}. Choose a format below to download its report.`;
        loaded.classList.remove("hidden");
      }
    } else {
      switchWorkspaceTab("results");
      switchResultTab("findings");
    }
    setHistoryStatus(`Loaded review ${record.item.filename}.`, false);
  } catch (error) {
    setHistoryStatus(`Load review failed: ${error.message}`, true);
  }
}

async function deleteReviewRecord(reviewId) {
  const confirmed = window.confirm("Delete this stored review result?");
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch(`/api/v1/history/${encodeURIComponent(reviewId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadReviewHistory();
    setHistoryStatus("Review record deleted.", false);
  } catch (error) {
    setHistoryStatus(`Delete review failed: ${error.message}`, true);
  }
}

async function deleteStoredFile(fileId) {
  const confirmed = window.confirm("Delete this stored review file?");
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch(`/api/v1/files/${encodeURIComponent(fileId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadStoredFiles();
    setFilesStatus("Stored file deleted.", false);
  } catch (error) {
    setFilesStatus(`Delete failed: ${error.message}`, true);
  }
}

async function loadStoredFileIntoEditor(fileId) {
  try {
    const response = await fetch(`/api/v1/files/content/${encodeURIComponent(fileId)}`, {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const text = await response.text();
    elements.configText.value = text;
    state.configText = text;
    const name = fileId.split("/").pop() || "Stored file";
    elements.fileName.textContent = name;
    configTextChanged(name);
    setFilesStatus("Stored file loaded into configuration editor.", false);
  } catch (error) {
    setFilesStatus(`Load file failed: ${error.message}`, true);
  }
}

async function runRescan() {
  const baselineId = elements.rescanBaseline.value;
  const file = elements.rescanConfigFile.files[0];
  if (!baselineId || !file) {
    setRescanStatus("Choose an original scan and the new configuration file.", true);
    return;
  }
  elements.runRescanButton.disabled = true;
  setRescanStatus("Verifying the original vulnerabilities against the new configuration...", false);
  const scan = window.ScanConsole?.open({ kind: "rescan", fileName: file.name, lineCount: (await file.text()).split("\n").length });
  try {
    const data = new FormData();
    data.append("file", file);
    data.append("baseline_review_id", baselineId);
    data.append("storage_folder", elements.storageFolder.value || "default");
    data.append("review_name", elements.rescanName.value.trim());
    if (elements.rescanUsageFile?.files[0]) {
      data.append("usage_file", elements.rescanUsageFile.files[0]);
    }
    const response = await fetch("/api/v1/reviews/rescan", { method: "POST", headers: authHeaders(), body: data });
    if (response.status === 401) {
      scan?.close();
      expireSession();
      return;
    }
    if (!response.ok) throw new Error(await response.text());
    const payload = await response.json();
    scan?.done(payload.result, payload);
    state.result = payload.result;
    state.reviewId = payload.history_item?.id || "";
    state.reviewName = elements.rescanName.value.trim() || "Vulnerability rescan";
    state.reviewTimestamp = timestampFromStoredFile(payload.stored_files?.[0]?.filename) || currentTimestamp();
    renderResult();
    elements.rescanReportPanel.classList.remove("hidden");
    setRescanReportAvailability(true, payload.history_item);
    setRescanStatus(
      `Verification complete: ${payload.history_item?.resolved_count || 0} resolved and ${payload.history_item?.still_present_count || 0} still present. Final report is ready below.${(payload.warnings || []).length ? ` ${payload.warnings.join(" ")}` : ""}`,
      false
    );
    await loadReviewHistory();
  } catch (error) {
    scan?.fail(error.message);
    setRescanStatus(`Rescan failed: ${error.message}`, true);
  } finally {
    elements.runRescanButton.disabled = false;
  }
}

async function downloadStoredFile(fileId) {
  try {
    const response = await fetch(`/api/v1/files/download/${encodeURIComponent(fileId)}`, {
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    const storedName = fileId.split("/").pop() || "stored-file";
    // A report downloads under its report name, without the storage prefix.
    link.download = fileId.startsWith("_reports/") ? storedName.replace(/^\d{14}-[a-f0-9]{8}-/i, "") : storedName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setFilesStatus("Download started.", false);
  } catch (error) {
    setFilesStatus(`Download failed: ${error.message}`, true);
  }
}

async function deleteSelectedStoredFiles() {
  const selected = selectedStoredFileIds();
  if (!selected.length) {
    setFilesStatus("Select one or more files first.", true);
    return;
  }

  const confirmed = window.confirm(`Delete ${plural(selected.length, "selected file")}?`);
  if (!confirmed) {
    return;
  }

  try {
    const response = await fetch("/api/v1/files/delete", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ file_ids: selected }),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadStoredFiles();
    setFilesStatus(
      `Deleted ${plural(result.deleted.length, "file")}.${result.missing.length ? ` ${result.missing.length} missing.` : ""}`,
      false
    );
  } catch (error) {
    setFilesStatus(`Bulk delete failed: ${error.message}`, true);
  }
}

async function scanKnowledgeSources() {
  elements.scanKnowledgeButton.disabled = true;
  setKnowledgeStatus("Scanning trusted knowledge sources...", false);

  try {
    const response = await fetch("/api/v1/knowledge/scan", {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    setKnowledgeStatus(
      `Scan complete: ${plural(result.updates_detected, "update")}, ${result.auto_published} auto-published, ${result.pending_approval} pending.`,
      false
    );
    await loadKnowledgeDashboard();
  } catch (error) {
    setKnowledgeStatus(`Knowledge scan failed: ${error.message}`, true);
  } finally {
    elements.scanKnowledgeButton.disabled = false;
  }
}

async function scanBenchmarkMarketplace() {
  elements.scanMarketplaceButton.disabled = true;
  setKnowledgeStatus("Downloading benchmark sources from the internet...", false);

  try {
    const response = await fetch("/api/v1/knowledge/benchmark-marketplace/scan", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadBenchmarkMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(
      `Benchmark download complete: ${result.downloaded} downloaded, ${result.failed} failed, ${result.pending_review} pending review.`,
      result.failed > 0
    );
  } catch (error) {
    setKnowledgeStatus(`Benchmark download failed: ${error.message}`, true);
  } finally {
    elements.scanMarketplaceButton.disabled = false;
  }
}

async function scanVulnerabilityMarketplace() {
  elements.scanVulnerabilityMarketplaceButton.disabled = true;
  setKnowledgeStatus("Downloading vulnerability sources from the internet...", false);

  try {
    const response = await fetch("/api/v1/knowledge/vulnerability-marketplace/scan", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({}),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    const result = await response.json();
    await loadVulnerabilityMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(
      `CVE download complete: ${result.downloaded} downloaded, ${result.failed} failed, ${result.pending_review} pending review.`,
      result.failed > 0
    );
  } catch (error) {
    setKnowledgeStatus(`CVE download failed: ${error.message}`, true);
  } finally {
    elements.scanVulnerabilityMarketplaceButton.disabled = false;
  }
}

async function decideBenchmarkMarketplaceItem(itemId, action) {
  setKnowledgeStatus(`${action[0].toUpperCase()}${action.slice(1)} benchmark marketplace item...`, false);

  try {
    const response = await fetch(`/api/v1/knowledge/benchmark-marketplace/items/${itemId}/${action}`, {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadBenchmarkMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(`Benchmark marketplace item ${action}d.`, false);
  } catch (error) {
    setKnowledgeStatus(`Benchmark marketplace action failed: ${error.message}`, true);
  }
}

async function decideVulnerabilityMarketplaceItem(itemId, action) {
  setKnowledgeStatus(`${action[0].toUpperCase()}${action.slice(1)} vulnerability marketplace item...`, false);

  try {
    const response = await fetch(`/api/v1/knowledge/vulnerability-marketplace/items/${itemId}/${action}`, {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadVulnerabilityMarketplace();
    renderKnowledgeDashboard();
    setKnowledgeStatus(`Vulnerability marketplace item ${action}d.`, false);
  } catch (error) {
    setKnowledgeStatus(`Vulnerability marketplace action failed: ${error.message}`, true);
  }
}

async function decideKnowledgeUpdate(updateId, action) {
  const actionLabel = action === "approve" ? "Approving" : "Rejecting";
  setKnowledgeStatus(`${actionLabel} knowledge update...`, false);

  try {
    const response = await fetch(`/api/v1/knowledge/updates/${updateId}/${action}`, {
      method: "POST",
      headers: authHeaders(),
    });

    if (response.status === 401) {
      expireSession();
      return;
    }

    if (!response.ok) {
      throw new Error(await response.text());
    }

    await loadKnowledgeDashboard();
    setKnowledgeStatus(`Knowledge update ${action}d.`, false);
  } catch (error) {
    setKnowledgeStatus(`Knowledge update failed: ${error.message}`, true);
  }
}

async function generateReport(format, fromRescanTab = false) {
  const reportStatus = (message, isError) => {
    setStatus(message, isError);
    // The card moved to the Results tab, so a message written only to the
    // upload panel's status line would be on a screen the reader is not on.
    if (elements.reportStatus) {
      elements.reportStatus.textContent = message;
      elements.reportStatus.classList.toggle("error-text", Boolean(isError));
    }
    if (fromRescanTab) setRescanStatus(message, isError);
  };
  if (!state.result) {
    reportStatus("Run a review before generating reports.", true);
    return;
  }

  // PDF rendering runs to about half a minute on a large rulebase. Without a
  // note saying so, and with the buttons still live, a reader assumes nothing
  // happened and clicks again, queueing another render.
  const isRescan = state.result.review_type === "rescan";
  const kind = isRescan ? "final rescan report" : "report";
  reportStatus(
    `Generating ${format.toUpperCase()} ${kind}...` +
      (format === "pdf" ? " PDF rendering of a large rulebase can take up to a minute." : ""),
    false
  );
  const reportButtons = [
    elements.htmlReportButton,
    elements.docxReportButton,
    elements.pdfReportButton,
    elements.xlsxReportButton,
  ];
  const wasEnabled = reportButtons.map((button) => !button.disabled);
  reportButtons.forEach((button) => {
    button.disabled = true;
  });
  let response;
  try {
    response = await fetch(`/api/v1/reports/${format}`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        config_text: state.configText,
        review_id: state.reviewId || null,
        custom_checklist: state.reportChecklistText || elements.customChecklist.value.trim(),
        report_name: state.reviewName || "frr-review",
        report_timestamp: state.reviewTimestamp || currentTimestamp(),
      }),
    });
  } finally {
    reportButtons.forEach((button, index) => {
      button.disabled = !wasEnabled[index];
    });
  }

  if (response.status === 401) {
    expireSession();
    return;
  }

  if (!response.ok) {
    reportStatus(`${format.toUpperCase()} report failed. PDF requires native WeasyPrint libraries.`, true);
    return;
  }

  const blob = await response.blob();
  const storedFile = response.headers.get("X-FRR-Stored-File") || "";
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  const extension = format === "html" ? "html" : format;
  link.href = url;
  link.download = downloadName(response) || `${state.reviewName || "ficore"}_report.${extension}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  state.lastReport = storedFile
    ? {
        id: storedFile,
        format: format.toUpperCase(),
      }
    : null;
  renderReportLocation();
  await loadStoredFiles();
  reportStatus(
    storedFile
      ? `${format.toUpperCase()} report downloaded and saved in Stored files > ${formatReportPath(storedFile)}.`
      : `${format.toUpperCase()} report downloaded by the browser.`,
    false
  );
}

async function loadAssistantStatus() {
  elements.floatingAssistantHealth.className = "assistant-health-dot checking";
  elements.floatingAssistantHealthText.textContent = "Checking AI...";
  try {
    const response = await fetch("/api/v1/assistant/status", { headers: authHeaders() });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      throw new Error("Status unavailable");
    }
    const status = await response.json();
    state.assistantProvider = status;
    // With AI switched off the FRR engine still answers, so it is not an
    // error state: the dot is neutral, not red.
    const mode = status.available ? "ready" : status.configured ? "offline" : "engine";
    elements.floatingAssistantHealth.className = `assistant-health-dot ${mode}`;
    elements.floatingAssistantHealthText.textContent = status.available
      ? `${status.provider === "bedrock" ? "Claude on Bedrock" : "Local AI"} ready`
      : status.configured
        ? status.detail || "AI unavailable — FICORE engine answers"
        : "FICORE engine · AI off";
    elements.floatingAssistantLauncher.classList.toggle("assistant-offline", Boolean(status.configured && !status.available));
  } catch {
    elements.floatingAssistantHealth.className = "assistant-health-dot engine";
    elements.floatingAssistantHealthText.textContent = "FICORE engine";
  }
}

async function askAssistant(questionOverride = "", inputSource = "main", focusFindingId) {
  const input = inputSource === "floating" ? elements.floatingAssistantQuestion : elements.assistantQuestion;
  const question = (questionOverride || input.value).trim();
  if (!question) {
    setAssistantStatus("Type a question first.", true);
    return;
  }
  if (state.assistantBusy) return;
  state.assistantBusy = true;
  const focus = focusFindingId !== undefined ? focusFindingId : state.panelFindingId || null;
  const history = assistantConversation()
    .filter((turn) => !turn.pending && turn.content)
    .slice(-8)
    .map((turn) => ({ role: turn.role, content: turn.content }));
  pushAssistantTurn({ role: "user", content: question, focus: focus ? findingById(focus)?.title || "" : "" });
  input.value = "";
  autoGrowComposer();
  showAssistantTyping(true);
  setAssistantStatus("", false);
  elements.askAssistantButton.disabled = true;
  elements.askFloatingAssistantButton.disabled = true;

  // The server loads the stored review by id; the whole result is sent only
  // for a review that has none.
  const base = { question, focus_finding_id: focus, history };
  if (state.reviewId) base.review_id = state.reviewId;
  else base.result = state.result;
  const post = async (mode) => {
    const response = await fetch("/api/v1/assistant/ask", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ ...base, mode }),
    });
    if (response.status === 401) {
      expireSession();
      throw new Error("Session expired");
    }
    if (!response.ok) throw new Error(await response.text());
    return response.json();
  };

  // Phase 1: FRR's own answer, which is immediate and exact.
  let facts = null;
  try {
    facts = await post("facts");
    pushAssistantTurn({ role: "assistant", content: facts.answer || "No answer returned.", source: facts.source, model: facts.model || "" });
    renderAssistantMessage(question, facts);
  } catch (error) {
    pushAssistantTurn({ role: "assistant", content: `The assistant could not answer: ${error.message}`, source: "error" });
  } finally {
    state.assistantBusy = false;
    showAssistantTyping(false);
    elements.askAssistantButton.disabled = false;
    elements.askFloatingAssistantButton.disabled = false;
  }

  // Phase 2: when a model is configured, its explanation follows. It does not
  // hold up the next question -- a local model on a CPU can take a minute.
  if (!facts || facts.source === "application-guide" || !state.assistantProvider?.available) return;
  const pendingId = `ai-${Date.now()}`;
  pushAssistantTurn({ role: "assistant", pending: true, id: pendingId, kind: "ai", content: "" });
  try {
    const explained = await post("ai");
    replaceAssistantTurn(pendingId, explained.answer
      ? { pending: false, content: explained.answer, source: explained.source, model: explained.model || "" }
      : { pending: false, content: "", source: "ai-unavailable" });
    if (explained.answer) renderAssistantMessage(`${question} (AI explanation)`, explained);
  } catch {
    replaceAssistantTurn(pendingId, { pending: false, content: "", source: "ai-unavailable" });
  }
}

/**
 * Clear the finding filters when a different review is opened.
 *
 * They survived the switch: filtering to "high", then opening another review,
 * showed five groups of a device the reader had not filtered -- the new review
 * seen through the previous one's filter.
 */
function resetFindingFilters() {
  state.findingSeverity = "all";
  state.findingStatus = "all";
  state.findingSearch = "";
  state.findingFirewall = "all";
  state.findingLimit = FINDING_PAGE;
  state.expandedControls = new Set();
  state.expandedLimits = {};
  if (elements.findingFirewallFilter) elements.findingFirewallFilter.value = "all";
  if (elements.findingPanel && !elements.findingPanel.classList.contains("hidden")) closeFindingPanel();
  if (elements.findingSeverityFilter) elements.findingSeverityFilter.value = "all";
  if (elements.findingStatusFilter) elements.findingStatusFilter.value = "all";
  if (elements.findingSearch) elements.findingSearch.value = "";
  if (elements.findingJumpSelect) elements.findingJumpSelect.value = "";
  state.inventorySearch = "";
  if (elements.inventorySearch) elements.inventorySearch.value = "";
  if (state.rr) state.rr.key = "shadowed";
}
