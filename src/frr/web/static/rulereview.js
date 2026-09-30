// ---- Results → Rule review --------------------------------------------------------------
// The rule checks a consultant writes up, in one tab: one row of buttons with
// counts, and the answer for the chosen one below it. Shadowed rules and
// conflicts are explained pair by pair (the sentence, both rules, the traffic
// the earlier one takes, and what to do); NAT issues, objects and credentials
// are plain lists. The server works the answers out
// (/api/v1/reviews/{id}/queries); NAT is drawn from data the page already has.
//
// Loaded after app.js and shares its globals (state, elements, escapeHtml, …).

const RR_ITEMS = [
  { key: "shadowed", label: "Shadowed rules" },
  { key: "conflicts", label: "Allow vs block" },
  { key: "nat", label: "NAT issues" },
  { key: "unused-objects", label: "Unused and missing objects" },
  { key: "credentials", label: "Credentials at risk" },
];
/** Answered pair by pair, in words. */
const RR_EXPLAINED = new Set(["shadowed", "conflicts"]);
const RR_ROW_CAP = 50;

function rrState() {
  const reviewId = state.reviewId || null;
  if (!state.rr || state.rr.result !== state.result) {
    state.rr = {
      result: state.result,
      reviewId,
      key: state.rr?.key || "shadowed",
      catalog: null,
      objects: [],
      loading: false,
      error: "",
      answers: {},
      pending: {},
      rowQuery: "",
      rowLimit: RR_ROW_CAP,
      parameter: "",
    };
  }
  // A review saved after it was drawn gets its id later.
  if (!state.rr.reviewId && reviewId) state.rr.reviewId = reviewId;
  return state.rr;
}

async function rrFetch(path, options = {}) {
  const response = await fetch(path, { ...options, headers: authHeaders({ "Content-Type": "application/json", ...(options.headers || {}) }) });
  if (response.status === 401) {
    expireSession();
    throw new Error("Your session has ended.");
  }
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.detail || `The server answered ${response.status}.`);
  return payload;
}

async function rrLoadCatalog() {
  const rr = rrState();
  if (rr.catalog || rr.loading || !rr.reviewId) return;
  rr.loading = true;
  try {
    const payload = await rrFetch(`/api/v1/reviews/${encodeURIComponent(rr.reviewId)}/queries`);
    if (state.rr !== rr) return;
    rr.catalog = payload.queries || [];
    rr.objects = payload.objects || [];
  } catch (error) {
    if (state.rr === rr) rr.error = error.message;
  } finally {
    rr.loading = false;
  }
  if (state.rr === rr) paintRuleReview();
}

async function rrLoadAnswer(key, parameter = "") {
  const rr = rrState();
  const id = `${key}|${parameter}`;
  if (rr.answers[id] || rr.pending[id] || !rr.reviewId) return;
  rr.pending[id] = true;
  try {
    const answer = await rrFetch(`/api/v1/reviews/${encodeURIComponent(rr.reviewId)}/queries/${encodeURIComponent(key)}`, {
      method: "POST",
      body: JSON.stringify({ parameter: parameter || null }),
    });
    if (state.rr !== rr) return;
    rr.answers[id] = answer;
  } catch (error) {
    if (state.rr === rr) rr.answers[id] = { error: error.message };
  } finally {
    delete rr.pending[id];
  }
  if (state.rr === rr) paintRuleReview();
}

/** The count and tone on a button: NAT from the page's data, the rest from the server. */
function rrBadge(key) {
  if (key === "nat") {
    const a = relAttention();
    return { count: a.natIssues, tone: a.natIssues ? (a.natRisk ? "risk" : "warn") : "ok" };
  }
  const entry = rrState().catalog?.find((item) => item.key === key);
  if (!entry) return null;
  return { count: entry.count, tone: entry.count ? entry.tone : "ok" };
}

function rrInfo(key) {
  const entry = rrState().catalog?.find((item) => item.key === key);
  if (key === "nat") return { question: "NAT rules that match no firewall rule, are tied to a disabled or block rule, or publish a server to anyone.", method: "" };
  return { question: entry?.question || "", method: "" };
}

// ----- the tab ------------------------------------------------------------------------------

function paintRuleReview() {
  const chips = document.querySelector("#ruleReviewChips");
  const head = document.querySelector("#ruleReviewHead");
  const body = elements.relationshipList;
  if (!chips || !head || !body) return;
  if (!state.result) {
    chips.innerHTML = "";
    head.innerHTML = "";
    body.innerHTML = "";
    return;
  }
  const rr = rrState();
  if (!rr.catalog && !rr.loading && !rr.error && rr.reviewId) rrLoadCatalog();
  chips.innerHTML = RR_ITEMS.map((item) => {
    const badge = rrBadge(item.key);
    const count = badge
      ? `<span class="rr-count tone-${escapeAttribute(badge.tone)}">${badge.count ? escapeHtml(badge.count) : "✓"}</span>`
      : '<span class="rr-count is-loading" aria-hidden="true">…</span>';
    return `<button type="button" role="tab" class="rr-chip${item.key === rr.key ? " active" : ""}" aria-selected="${item.key === rr.key}" data-rr-key="${item.key}">${escapeHtml(item.label)}${count}</button>`;
  }).join("");

  if (rr.key === "nat") {
    const a = relAttention();
    head.innerHTML = rrAnswerLine(
      a.nat ? (a.natIssues ? "warn" : "ok") : "info",
      !a.nat ? "No NAT rules in this export: addresses pass through the firewall unchanged."
        : a.natIssues ? `${a.natIssues} of ${a.nat} NAT rules need a look${a.natRisk ? `; ${a.natRisk} open a server widely` : ""}.`
        : `All ${a.nat} NAT rules look fine.`,
      rrInfo("nat").question,
    );
    // Opened as "NAT issues": start on the rows that need a look.
    if (state.relUi && !state.relUi.natTouched) state.relUi.natIssues = true;
    body.innerHTML = renderNatView();
    return;
  }
  if (!rr.reviewId) {
    head.innerHTML = "";
    body.innerHTML = '<div class="relationship-empty"><strong>This review is not saved</strong><p>The rule checks are worked out from a saved review. Run or load a review first.</p></div>';
    return;
  }
  const answer = rr.answers[`${rr.key}|`];
  if (!answer) rrLoadAnswer(rr.key);
  if (!answer) {
    head.innerHTML = "";
    body.innerHTML = '<p class="muted-text rel-empty-line">Working it out from the configuration…</p>';
    return;
  }
  if (answer.error) {
    head.innerHTML = "";
    body.innerHTML = `<p class="error-text">${escapeHtml(answer.error)}</p>`;
    return;
  }
  head.innerHTML = rrAnswerLine(answer.tone, answer.answer, answer.question, answer.method);
  if (RR_EXPLAINED.has(rr.key)) {
    body.innerHTML = rrExplainedPairs(answer);
  } else if (rr.key === "unused-objects") {
    body.innerHTML = rrObjectFinder() + rrTable(answer);
  } else {
    body.innerHTML = rrTable(answer);
  }
}

function rrAnswerLine(tone, text, question, method = "") {
  const icon = tone === "ok" ? "✓" : tone === "info" ? "i" : "!";
  return `<p class="qx-answer tone-${escapeAttribute(tone || "info")}"><span class="qx-answer-icon" aria-hidden="true">${icon}</span><span>${escapeHtml(text || "")}</span></p>
    ${question || method ? `<details class="rr-how"><summary>What this checks</summary>${question ? `<p>${escapeHtml(question)}</p>` : ""}${method ? `<p class="muted-text">${escapeHtml(method)}</p>` : ""}<p class="muted-text">Read from the exported configuration: live sessions, dynamic routes and anything the export does not contain are outside it.</p></details>` : ""}`;
}

function rrNotes(answer) {
  const notes = answer.notes || [];
  return notes.length ? `<ul class="qx-notes">${notes.map((note) => `<li>${escapeHtml(note)}</li>`).join("")}</ul>` : "";
}

/** One explained card per rule that never decides, ranked the way the answer ranks them. */
function rrExplainedPairs(answer) {
  const rr = rrState();
  const rows = answer.rows || [];
  if (!rows.length) return "";
  const query = rr.rowQuery.trim().toLowerCase();
  const shown = rows.filter((row) => !query || `${row.earlier} ${row.later} ${row.kind} ${row.context || ""}`.toLowerCase().includes(query));
  const cards = shown.slice(0, rr.rowLimit).map((row) => {
    const conflict = rrConflictFor(row);
    return conflict ? renderLane(conflict) : "";
  }).join("");
  return `
    ${rows.length > 5 ? `<div class="rel-toolbar">
      <input type="search" class="dash-search" placeholder="Search rule or zone…" value="${escapeAttribute(rr.rowQuery)}" data-rr-search aria-label="Search the rule pairs">
      <span class="dash-count">${shown.length} of ${rows.length}</span>
    </div>` : ""}
    <div class="qx-pairs">${cards || '<p class="muted-text rel-empty-line">Nothing matches.</p>'}</div>
    ${shown.length > rr.rowLimit ? `<button type="button" class="secondary-action dash-more" data-rr-more>Show ${Math.min(RR_ROW_CAP, shown.length - rr.rowLimit)} more</button>` : ""}
    ${rrNotes(answer)}`;
}

/** The rule-order pair behind a row. */
function rrConflictFor(row) {
  const conflicts = state.result?.policy_conflict_summary?.conflicts || [];
  return conflicts.find((item) =>
    item.earlier_policy_id === row._earlier_id && item.later_policy_id === row._policy_id && (item.context_name || "") === (row._context || "")
  ) || conflicts.find((item) => item.earlier_policy_id === row._earlier_id && item.later_policy_id === row._policy_id);
}

/** "Where is this object used?" sits with the unused objects: the same clean-up question. */
function rrObjectFinder() {
  const rr = rrState();
  const options = (rr.objects || []).slice(0, 5000).map((item) => `<option value="${escapeAttribute(item.name)}">${escapeHtml(`${item.kind}: ${item.value || ""}`)}</option>`).join("");
  const reach = rr.parameter ? rr.answers[`object-reach|${rr.parameter}`] : null;
  if (rr.parameter && !reach) rrLoadAnswer("object-reach", rr.parameter);
  return `<section class="rr-object">
    <form class="qx-object-form" data-rr-object-form>
      <label>Where is an object used?<input name="object" list="rrObjectList" placeholder="Type an object or group name" value="${escapeAttribute(rr.parameter)}" autocomplete="off"></label>
      <datalist id="rrObjectList">${options}</datalist>
      <button type="submit" class="secondary-action">Show</button>
      ${rr.parameter ? '<button type="button" class="link-button" data-rr-object-clear>Clear</button>' : ""}
    </form>
    ${rr.parameter ? (reach ? (reach.error ? `<p class="error-text">${escapeHtml(reach.error)}</p>` : `<p class="rr-object-answer">${escapeHtml(reach.answer)}</p>${reach.rows?.length ? rrTable(reach, { search: false }) : ""}`) : '<p class="muted-text">Looking it up…</p>') : ""}
  </section>`;
}

function rrCell(row, column) {
  const text = row[column.key] ?? "";
  const policyId = column.key === "earlier" ? row._earlier_id : ["rule", "later"].includes(column.key) ? row._policy_id : null;
  if (policyId) return relRuleButton(policyId, row._context || null, text);
  return escapeHtml(text);
}

function rrTable(answer, { search = true } = {}) {
  const rr = rrState();
  const all = answer.rows || [];
  if (!all.length) return "";
  const query = search ? rr.rowQuery.trim().toLowerCase() : "";
  const rows = all.filter((row) => !query || Object.entries(row).some(([key, value]) => !key.startsWith("_") && String(value).toLowerCase().includes(query)));
  const shown = search ? rows.slice(0, rr.rowLimit) : rows.slice(0, 100);
  const toneLabel = { risk: "Act", warn: "Look", info: "Note", ok: "Fine" };
  // A rule opens with its findings; only rows that are findings list them.
  const findingsColumn = all.some((row) => row._finding_ids?.length && !row._policy_id);
  return `
    ${search ? `<div class="rel-toolbar">
      <input type="search" class="dash-search" placeholder="Search this list…" value="${escapeAttribute(rr.rowQuery)}" data-rr-search aria-label="Search the list">
      <span class="dash-count">${rows.length} of ${all.length}</span>
    </div>` : ""}
    <div class="qx-table-wrap">
      <table class="qx-table">
        <thead><tr><th scope="col"><span class="visually-hidden">Priority</span></th>${answer.columns.map((column) => `<th scope="col" class="col-${escapeAttribute(column.key)}">${escapeHtml(column.label)}</th>`).join("")}${findingsColumn ? '<th scope="col">Findings</th>' : ""}</tr></thead>
        <tbody>${shown.map((row) => `<tr class="tone-${escapeAttribute(row._tone || "")}">
          <td><span class="qx-tone tone-${escapeAttribute(row._tone || "info")}">${escapeHtml(toneLabel[row._tone] || "")}</span></td>
          ${answer.columns.map((column) => `<td data-label="${escapeAttribute(column.label)}" class="col-${escapeAttribute(column.key)}"><span class="qx-cell">${rrCell(row, column)}</span></td>`).join("")}
          ${findingsColumn ? `<td data-label="Findings"><span class="qx-cell">${rrFindingLinks(row._finding_ids)}</span></td>` : ""}
        </tr>`).join("")}</tbody>
      </table>
    </div>
    ${search && rows.length > shown.length ? `<button type="button" class="secondary-action dash-more" data-rr-more>Show ${Math.min(RR_ROW_CAP, rows.length - shown.length)} more</button>` : ""}
    ${rrNotes(answer)}`;
}

function rrFindingLinks(ids) {
  const findings = (ids || []).map((id) => findingById(id)).filter(Boolean);
  if (!findings.length) return '<span class="muted-text">—</span>';
  return findings.slice(0, 3).map((finding) => `<a class="qx-finding band-${escapeAttribute(finding.risk?.band || "none")}" href="#finding=${encodeURIComponent(finding.id)}" title="${escapeAttribute(finding.title)}">${escapeHtml(finding.risk?.band || "")} ${escapeHtml(String(finding.title).split(":")[0].slice(0, 42))}</a>`).join("")
    + (findings.length > 3 ? `<span class="muted-text"> +${findings.length - 3}</span>` : "");
}

// ----- events ---------------------------------------------------------------------------------

(function bindRuleReview() {
  const panel = elements.relationshipTabPanel;
  if (!panel) return;
  let typing = null;
  panel.addEventListener("click", (event) => {
    const chip = event.target.closest("[data-rr-key]");
    if (chip) {
      const rr = rrState();
      rr.key = chip.dataset.rrKey;
      rr.rowQuery = "";
      rr.rowLimit = RR_ROW_CAP;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rr-more]")) {
      rrState().rowLimit += RR_ROW_CAP;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rr-object-clear]")) {
      rrState().parameter = "";
      paintRuleReview();
    }
  });
  panel.addEventListener("submit", (event) => {
    const form = event.target.closest("[data-rr-object-form]");
    if (!form) return;
    event.preventDefault();
    rrState().parameter = String(new FormData(form).get("object") || "").trim();
    paintRuleReview();
  });
  panel.addEventListener("input", (event) => {
    const search = event.target.closest("[data-rr-search]");
    if (!search) return;
    rrState().rowQuery = search.value;
    rrState().rowLimit = RR_ROW_CAP;
    window.clearTimeout(typing);
    typing = window.setTimeout(() => {
      const caret = search.selectionStart;
      paintRuleReview();
      const field = elements.relationshipList.querySelector("[data-rr-search]");
      if (field) {
        field.focus();
        field.setSelectionRange(caret, caret);
      }
    }, 150);
  });
})();
