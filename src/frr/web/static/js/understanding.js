// "Not understood": configuration statements no part of the tool reads.
// Classic script sharing one global scope with the others (see index.html).
//
// Each statement family was measured on the server: it was blanked out and the
// configuration parsed again; if nothing the tool knows about the device
// changed, the tool does not read it. The assessor decides per family whether
// that matters; the decision is kept for the vendor and applies to later scans,
// and "needs a check" entries become the backlog of statements to teach the tool.

const understandingView = { filter: "open", decisions: {}, vendor: "", result: null };

const UNDERSTANDING_DECISION_LABEL = {
  not_relevant: "Not security relevant",
  needs_check: "Needs a check",
};

function renderUnderstanding(result) {
  understandingView.result = result;
  understandingView.vendor = result?.vendor || "";
  understandingView.decisions = {};
  understandingView.filter = "open";
  paintUnderstanding();
  // Decisions taken since this review was stored apply to it as well.
  if (understandingView.vendor && state.role !== "customer") {
    fetch(`/api/v1/understanding/decisions?vendor=${encodeURIComponent(understandingView.vendor)}`, {
      headers: authHeaders(),
    })
      .then((response) => (response.ok ? response.json() : null))
      .then((payload) => {
        if (!payload || understandingView.result !== result) return;
        understandingView.decisions = payload.decisions || {};
        paintUnderstanding();
      })
      .catch(() => {});
  }
}

function understandingFamilies() {
  const families = understandingView.result?.config_understanding?.families || [];
  return families.map((family) => {
    const latest = understandingView.decisions[family.key];
    if (!latest) return family;
    return {
      ...family,
      decision: latest.decision || "",
      decision_note: latest.note || "",
      decided_by: latest.by || "",
      decided_at: latest.at || "",
    };
  });
}

function paintUnderstanding() {
  const understanding = understandingView.result?.config_understanding;
  const count = elements.understandingTabCount;
  if (!understanding?.measured) {
    elements.understandingSummary.classList.add("hidden");
    elements.understandingFilters.classList.add("hidden");
    count?.classList.add("hidden");
    elements.understandingIntro.innerHTML = "";
    elements.understandingList.innerHTML = `<p class="muted-text">${escapeHtml(
      understanding?.note ||
        "This review was run before the tool measured which configuration it reads. Re-run the scan to see the statements it does not understand."
    )}</p>`;
    return;
  }
  const families = understandingFamilies();
  const notRead = families.filter((family) => family.status === "not_understood");
  const open = notRead.filter((family) => !family.decision);
  const needsCheck = notRead.filter((family) => family.decision === "needs_check");
  const notRelevant = notRead.filter((family) => family.decision === "not_relevant");
  const understood = families.filter((family) => family.status === "understood");
  const unmeasured = families.filter((family) => family.status === "not_measured");
  if (count) {
    count.textContent = String(open.length);
    count.classList.toggle("hidden", !open.length);
  }

  const total = understanding.statement_lines || 0;
  const read = understanding.understood_lines || 0;
  const share = total ? Math.round((100 * read) / total) : 0;
  const metrics = [
    ["Configuration lines", total.toLocaleString()],
    ["Read by the tool", `${read.toLocaleString()} (${share}%)`],
    ["Not read", (understanding.not_understood_lines || 0).toLocaleString()],
    ["Kinds of statement not read", String(notRead.length)],
  ];
  elements.understandingSummary.classList.remove("hidden");
  elements.understandingSummary.innerHTML = metrics
    .map(
      ([label, value]) =>
        `<div class="inventory-metric"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></div>`
    )
    .join("");

  elements.understandingIntro.innerHTML = `
    <p>These statements are in the configuration, but no part of the tool reads them, so <strong>no finding can come from them</strong>.
    Each kind of statement was tested: it was removed and the configuration read again, and what the tool knows about the device did not change.</p>
    <p>Decide for each one: <strong>Not security relevant</strong> (it is hidden from this list on later scans of this vendor) or
    <strong>Needs a check</strong> (it goes on the list of statements to teach the tool). Your decision is saved for every
    ${escapeHtml(vendorLabel(understandingView.vendor))} scan.</p>
    ${understanding.note ? `<p class="muted-text">${escapeHtml(understanding.note)}</p>` : ""}`;

  elements.understandingFilters.classList.remove("hidden");
  const counts = { open: open.length, needs_check: needsCheck.length, not_relevant: notRelevant.length, understood: understood.length };
  elements.understandingFilters.querySelectorAll("[data-understanding-filter]").forEach((button) => {
    const key = button.dataset.understandingFilter;
    button.classList.toggle("active", key === understandingView.filter);
    button.setAttribute("aria-pressed", String(key === understandingView.filter));
    const label = button.dataset.label || button.textContent.trim();
    button.dataset.label = label;
    button.innerHTML = `${escapeHtml(label)} <span class="rr-count">${counts[key] ?? 0}</span>`;
  });

  const shown = {
    open,
    needs_check: needsCheck,
    not_relevant: notRelevant,
    understood,
  }[understandingView.filter] || open;
  const empty = {
    open: notRead.length
      ? "Every statement the tool does not read has a decision. Use the other filters to review them."
      : "The tool reads every kind of statement in this configuration.",
    needs_check: "No statement here is marked as needing a check.",
    not_relevant: "No statement here is marked as not security relevant.",
    understood: "No statement families were read.",
  }[understandingView.filter];
  const unmeasuredNote = unmeasured.length && understandingView.filter === "open"
    ? `<p class="muted-text">${unmeasured.length} kind${unmeasured.length === 1 ? "" : "s"} of statement were not tested on this scan; they are tested on the next scan of this vendor.</p>`
    : "";
  elements.understandingList.innerHTML =
    (shown.length ? groupedUnderstanding(shown, understandingView.filter === "understood") : `<p class="muted-text">${escapeHtml(empty)}</p>`) +
    unmeasuredNote;
}

function vendorLabel(vendor) {
  return (vendor || "this vendor").replaceAll("_", " ");
}

/** Families grouped by the block they sit in, biggest group first. */
function groupedUnderstanding(families, compact) {
  const groups = new Map();
  for (const family of families) {
    const block = family.block || "Top-level statements";
    if (!groups.has(block)) groups.set(block, []);
    groups.get(block).push(family);
  }
  const ordered = [...groups.entries()].sort(
    (a, b) => b[1].reduce((sum, item) => sum + item.line_count, 0) - a[1].reduce((sum, item) => sum + item.line_count, 0)
  );
  return ordered
    .map(([block, items]) => {
      const lines = items.reduce((sum, item) => sum + item.line_count, 0);
      return `<section class="understanding-group">
        <h3>${escapeHtml(block)} <span class="muted-text">${items.length} kind${items.length === 1 ? "" : "s"}, ${lines} line${lines === 1 ? "" : "s"}</span></h3>
        ${items.map((family) => (compact ? understoodRow(family) : understandingCard(family))).join("")}
      </section>`;
    })
    .join("");
}

function understoodRow(family) {
  return `<div class="understanding-row"><code>${escapeHtml(family.signature)}</code>
    <span class="muted-text">${family.line_count} line${family.line_count === 1 ? "" : "s"}</span></div>`;
}

function understandingCard(family) {
  const more = family.line_count - (family.lines || []).length;
  const lineLinks = (family.lines || [])
    .slice(0, 12)
    .map((line) => `<button type="button" class="link-button" data-proof-line="${escapeAttribute(line)}" title="Show this line in the configuration">${escapeHtml(line)}</button>`)
    .join(" ");
  const extra = (family.lines || []).length > 12 || more > 0 ? ` <span class="muted-text">and ${family.line_count - Math.min(12, (family.lines || []).length)} more</span>` : "";
  const decided = family.decision
    ? `<p class="understanding-decision decision-${escapeAttribute(family.decision)}">
        <strong>${escapeHtml(UNDERSTANDING_DECISION_LABEL[family.decision] || family.decision)}</strong>
        ${family.decided_by ? ` &middot; ${escapeHtml(family.decided_by)}` : ""}${family.decided_at ? ` &middot; ${escapeHtml(family.decided_at.slice(0, 10))}` : ""}
        ${family.decision_note ? `<br />${escapeHtml(family.decision_note)}` : ""}
      </p>`
    : "";
  const canDecide = state.role === "admin" || state.role === "consultant";
  const actions = canDecide
    ? `<div class="understanding-actions">
        <input type="text" class="understanding-note" maxlength="1000" placeholder="Why (optional): e.g. cosmetic, or which risk it carries" aria-label="Reason for the decision on ${escapeAttribute(family.signature)}" value="${escapeAttribute(family.decision_note || "")}" />
        <button type="button" class="secondary-action" data-understanding-decide="not_relevant" data-key="${escapeAttribute(family.key)}">Not security relevant</button>
        <button type="button" class="secondary-action" data-understanding-decide="needs_check" data-key="${escapeAttribute(family.key)}">Needs a check</button>
        ${family.decision ? `<button type="button" class="link-button" data-understanding-decide="clear" data-key="${escapeAttribute(family.key)}">Undo decision</button>` : ""}
      </div>`
    : "";
  return `<article class="understanding-card" data-key="${escapeAttribute(family.key)}">
    <header>
      <code>${escapeHtml(family.signature)}</code>
      <span class="rr-count tone-warn">${family.line_count} line${family.line_count === 1 ? "" : "s"}</span>
    </header>
    <pre class="understanding-sample">${(family.samples || []).map((sample) => escapeHtml(sample)).join("\n")}</pre>
    <p class="understanding-lines">Lines: ${lineLinks}${extra}</p>
    ${decided}
    ${actions}
  </article>`;
}

async function decideUnderstanding(button) {
  const key = button.dataset.key;
  const decision = button.dataset.understandingDecide;
  const card = button.closest(".understanding-card");
  const note = card?.querySelector(".understanding-note")?.value || "";
  const family = understandingFamilies().find((item) => item.key === key);
  button.disabled = true;
  try {
    const response = await fetch("/api/v1/understanding/decisions", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        vendor: understandingView.vendor,
        key,
        decision,
        note,
        sample: family?.samples?.[0] || "",
      }),
    });
    if (!response.ok) throw new Error(await response.text());
    const payload = await response.json();
    if (decision === "clear") {
      understandingView.decisions[key] = { decision: "" };
    } else {
      understandingView.decisions[key] = payload.record;
    }
    paintUnderstanding();
    setStatus(
      decision === "clear"
        ? "Decision removed."
        : `Saved: "${family?.signature || key}" is ${decision === "needs_check" ? "on the list of statements to teach the tool" : "marked not security relevant"} for ${vendorLabel(understandingView.vendor)}.`,
      false
    );
  } catch (error) {
    button.disabled = false;
    setStatus(`The decision was not saved: ${error.message}`, true);
  }
}

document.addEventListener("click", (event) => {
  const filter = event.target.closest("[data-understanding-filter]");
  if (filter) {
    understandingView.filter = filter.dataset.understandingFilter;
    paintUnderstanding();
    return;
  }
  const decide = event.target.closest("[data-understanding-decide]");
  if (decide) decideUnderstanding(decide);
});
