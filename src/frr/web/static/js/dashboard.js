// Role dashboards.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

// ---- Dashboard ---------------------------------------------------------------
// One endpoint, three views: the API decides what each role may see; this only
// draws it. Every list is a bounded panel -- search, filters, sortable columns,
// its own scroll and "show more" -- so a platform with hundreds of scans,
// clients or users stays one screen, not an endless page. The view refreshes
// every few seconds without losing the reader's place: it redraws only when
// the data changed, and keeps each panel's scroll, filters and the field
// being typed in.

const DASHBOARD_REFRESH_MS = 5000;

const DASH_PAGE = 50;

let dashboardTimer = null;

let dashboardTicker = null;

let dashboardSignature = "";

async function loadDashboard() {
  if (!elements.dashboardRoot) return;
  try {
    const response = await fetch("/api/v1/dashboard", { headers: authHeaders() });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) throw new Error(await response.text());
    const data = await response.json();
    const { generated_at: _ignored, ...content } = data;
    const signature = JSON.stringify(content);
    state.dashboard = data;
    fillClientOptions(data.client_names || []);
    // Redraw only when something changed; the clock and the elapsed timers
    // tick on their own.
    if (signature !== dashboardSignature || !elements.dashboardRoot.querySelector(".dash-heading")) {
      dashboardSignature = signature;
      renderDashboard();
    } else {
      const stamp = elements.dashboardRoot.querySelector("[data-dash-updated]");
      if (stamp) stamp.textContent = new Date(data.generated_at).toLocaleTimeString();
    }
  } catch (error) {
    elements.dashboardRoot.innerHTML = `<p class="error-text">Dashboard could not be loaded: ${escapeHtml(error.message)}</p>`;
  }
}

function startDashboardRefresh() {
  stopDashboardRefresh();
  dashboardSignature = "";
  loadDashboard();
  dashboardTimer = window.setInterval(() => {
    if (!document.hidden) loadDashboard();
  }, DASHBOARD_REFRESH_MS);
  dashboardTicker = window.setInterval(tickElapsed, 1000);
}

function stopDashboardRefresh() {
  if (dashboardTimer) window.clearInterval(dashboardTimer);
  if (dashboardTicker) window.clearInterval(dashboardTicker);
  dashboardTimer = null;
  dashboardTicker = null;
}

function fillClientOptions(names) {
  if (!elements.clientOptions) return;
  elements.clientOptions.innerHTML = names.map((name) => `<option value="${escapeAttribute(name)}"></option>`).join("");
}

function dashDuration(seconds) {
  if (seconds == null) return "—";
  const total = Math.max(0, Math.round(seconds));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes}m ${total % 60}s`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function dashAgo(value) {
  if (!value) return "never";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  const seconds = (Date.now() - date.getTime()) / 1000;
  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.max(1, Math.floor(seconds / 60))} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  if (seconds < 7 * 86400) return `${Math.floor(seconds / 86400)} d ago`;
  return date.toLocaleDateString();
}

function dashCount(count, singular, pluralForm) {
  return `${count} ${count === 1 ? singular : pluralForm || `${singular}s`}`;
}

function tickElapsed() {
  document.querySelectorAll("[data-elapsed-since]").forEach((node) => {
    const started = new Date(node.dataset.elapsedSince).getTime();
    if (!Number.isNaN(started)) node.textContent = dashDuration((Date.now() - started) / 1000);
  });
  document.querySelectorAll("[data-ago]").forEach((node) => {
    node.textContent = dashAgo(node.dataset.ago);
  });
}

// ----- building blocks -----------------------------------------------------------

function dashTiles(tiles) {
  return `<div class="dash-tiles">${tiles
    .map(
      (tile) => `<div class="dash-tile${tile.tone ? ` tone-${tile.tone}` : ""}"${tile.title ? ` title="${escapeAttribute(tile.title)}"` : ""}>
        <span>${escapeHtml(tile.label)}</span>
        <strong>${escapeHtml(tile.value)}</strong>
        ${tile.sub ? `<small>${escapeHtml(tile.sub)}</small>` : ""}
      </div>`
    )
    .join("")}</div>`;
}

function dashWhen(value) {
  if (!value) return "—";
  return `<span data-ago="${escapeAttribute(value)}" title="${escapeAttribute(formatDate(value))}">${escapeHtml(dashAgo(value))}</span>`;
}

function dashStatus(row) {
  if (row.status === "running") {
    return `<span class="dash-status status-running"><i class="dash-spinner"></i>Running <b data-elapsed-since="${escapeAttribute(row.started_at)}">${dashDuration(row.elapsed_seconds)}</b></span>`;
  }
  const label = { completed: "Completed", failed: "Failed", interrupted: "Interrupted" }[row.status] || row.status;
  return `<span class="dash-status status-${escapeAttribute(row.status)}"${row.error ? ` title="${escapeAttribute(row.error)}"` : ""}>${escapeHtml(label)}</span>`;
}

/** Priority counts as one unbreakable group per band: they wrap between chips, never inside one. */
function dashBands(bands, { all = false } = {}) {
  const entries = (all ? ["P1", "P2", "P3", "P4"] : ["P1", "P2", "P3"]).filter((band) => bands?.[band]);
  if (!entries.length) return '<span class="muted-text">—</span>';
  return `<span class="band-group">${entries
    .map((band) => `<span class="band-chip band-${band}" title="${bands[band]} ${band} finding${bands[band] === 1 ? "" : "s"}"><b>${band}</b>${bands[band]}</span>`)
    .join("")}</span>`;
}

function dashOpenButton(row, label = "Open") {
  if (row.status !== "completed" || !row.review_id) return "";
  return `<button type="button" class="secondary-action dash-open" data-dash-open="${escapeAttribute(row.review_id)}" data-dash-via="${escapeAttribute(row.open_via)}">${escapeHtml(label)}</button>`;
}

function dashUi(key, defaults = {}) {
  state.dashUi = state.dashUi || {};
  state.dashUi[key] = { q: "", limit: DASH_PAGE, filters: {}, ...defaults, ...(state.dashUi[key] || {}) };
  return state.dashUi[key];
}

/**
 * A bounded, searchable, sortable list.
 *   columns: [{ id, label, render(row), sort?(row), className? }]
 *   search(row) -> text the search box matches
 *   filters: [{ id, label, options: [[value, label]], match(row, value) }]
 */
function dashPanel({ key, title, rows, columns, search, filters = [], sort, empty, total, rowAttrs, height = 420, note = "" }) {
  const ui = dashUi(key, { sort: sort || null });
  const query = ui.q.trim().toLowerCase();
  let shown = rows.filter((row) => !query || (search ? search(row) : "").toLowerCase().includes(query));
  for (const filter of filters) {
    const value = ui.filters[filter.id];
    if (value) shown = shown.filter((row) => filter.match(row, value));
  }
  if (ui.sort) {
    const column = columns.find((item) => item.id === ui.sort.col);
    if (column?.sort) {
      const direction = ui.sort.dir === "asc" ? 1 : -1;
      shown = [...shown].sort((a, b) => {
        const x = column.sort(a);
        const y = column.sort(b);
        if (x === y) return 0;
        if (x == null) return 1;
        if (y == null) return -1;
        return (x > y ? 1 : -1) * direction;
      });
    }
  }
  const visible = shown.slice(0, ui.limit);
  const narrowed = query || filters.some((filter) => ui.filters[filter.id]);
  const countText = narrowed ? `${shown.length} of ${rows.length}` : `${rows.length}${total && total > rows.length ? ` of ${total}` : ""}`;
  const toolbar = rows.length > 5 || narrowed
    ? `<div class="dash-toolbar">
        ${search ? `<input type="search" class="dash-search" placeholder="Search…" value="${escapeAttribute(ui.q)}" data-dash-search="${escapeAttribute(key)}" aria-label="Search ${escapeAttribute(title)}">` : ""}
        ${filters
          .map(
            (filter) => `<select data-dash-filter="${escapeAttribute(key)}" data-filter-id="${escapeAttribute(filter.id)}" aria-label="${escapeAttribute(filter.label)}">
              <option value="">${escapeHtml(filter.label)}</option>
              ${filter.options.map(([value, label]) => `<option value="${escapeAttribute(value)}"${ui.filters[filter.id] === value ? " selected" : ""}>${escapeHtml(label)}</option>`).join("")}
            </select>`
          )
          .join("")}
        ${narrowed ? `<button type="button" class="link-button" data-dash-clear="${escapeAttribute(key)}">Clear</button>` : ""}
      </div>`
    : "";
  const head = columns
    .map((column) => {
      if (!column.sort) return `<th class="${column.className || ""}">${escapeHtml(column.label)}</th>`;
      const active = ui.sort?.col === column.id;
      const arrow = active ? (ui.sort.dir === "asc" ? " ↑" : " ↓") : "";
      return `<th class="${column.className || ""} sortable${active ? " is-sorted" : ""}"><button type="button" data-dash-sort="${escapeAttribute(key)}" data-col="${escapeAttribute(column.id)}">${escapeHtml(column.label)}${arrow}</button></th>`;
    })
    .join("");
  const body = visible.length
    ? visible
        .map((row) => `<tr${rowAttrs ? rowAttrs(row) : ""}>${columns.map((column) => `<td class="${column.className || ""}">${column.render(row)}</td>`).join("")}</tr>`)
        .join("")
    : `<tr class="dash-empty-row"><td colspan="${columns.length}">${escapeHtml(narrowed ? "Nothing matches the search or filters." : empty || "Nothing yet.")}</td></tr>`;
  const more = shown.length > visible.length
    ? `<button type="button" class="secondary-action dash-more" data-dash-more="${escapeAttribute(key)}">Show ${Math.min(DASH_PAGE, shown.length - visible.length)} more</button>`
    : "";
  const footer = more || note ? `<footer class="dash-panel-foot"><span>${escapeHtml(note)}</span>${more}</footer>` : "";
  return `<section class="dash-card dash-panel" id="dash-panel-${escapeAttribute(key)}">
    <header><h3>${escapeHtml(title)} <span class="dash-count">${escapeHtml(countText)}</span></h3>${toolbar}</header>
    <div class="dash-scroll" data-dash-scroll="${escapeAttribute(key)}" style="max-height:${height}px">
      <table class="data-table dash-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>
    </div>
    ${footer}
  </section>`;
}

function dashChart(daily) {
  if (!daily?.length) return "";
  const max = Math.max(1, ...daily.map((day) => day.completed + day.failed));
  const width = 560;
  const height = 150;
  const gap = 6;
  const bar = (width - gap * (daily.length - 1)) / daily.length;
  const bars = daily
    .map((day, index) => {
      const x = index * (bar + gap);
      const done = (day.completed / max) * (height - 24);
      const failed = (day.failed / max) * (height - 24);
      const label = new Date(`${day.date}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" });
      return `<g><title>${escapeHtml(`${label}: ${day.completed} completed, ${day.failed} failed`)}</title>
        <rect class="dash-bar-track" x="${x.toFixed(1)}" y="0" width="${bar.toFixed(1)}" height="${height - 18}" rx="2"/>
        <rect class="dash-bar" x="${x.toFixed(1)}" y="${(height - 18 - done).toFixed(1)}" width="${bar.toFixed(1)}" height="${done.toFixed(1)}" rx="2"/>
        <rect class="dash-bar-failed" x="${x.toFixed(1)}" y="${(height - 18 - done - failed).toFixed(1)}" width="${bar.toFixed(1)}" height="${failed.toFixed(1)}" rx="2"/>
        ${index % 2 === daily.length % 2 ? "" : `<text x="${(x + bar / 2).toFixed(1)}" y="${height - 4}" class="dash-axis">${escapeHtml(label)}</text>`}
      </g>`;
    })
    .join("");
  const total = daily.reduce((sum, day) => sum + day.completed + day.failed, 0);
  return `<section class="dash-card"><header><h3>Scans per day <span class="dash-count">${escapeHtml(dashCount(total, "scan"))} in ${daily.length} days</span></h3></header>
    <div class="dash-chart"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Scans per day, last ${daily.length} days: ${total} in total">${bars}</svg>
    <p class="dash-legend"><span><i class="lg-done"></i>Completed</span><span><i class="lg-failed"></i>Failed or interrupted</span></p></div></section>`;
}

function dashHeader(eyebrow, title, action = "") {
  const updated = state.dashboard?.generated_at ? new Date(state.dashboard.generated_at).toLocaleTimeString() : "";
  return `<div class="panel-heading dash-heading"><div><p class="eyebrow">${escapeHtml(eyebrow)}</p><h2>${escapeHtml(title)}</h2>
    <p class="muted-text">Updated <span data-dash-updated>${escapeHtml(updated)}</span> · refreshes every ${DASHBOARD_REFRESH_MS / 1000} seconds</p></div>${action}</div>`;
}

// ----- the shared scans list ------------------------------------------------------

function scanColumns({ client = true, owner = true, open = "Open" } = {}) {
  const severity = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return [
    { id: "started", label: "Started", render: (row) => dashWhen(row.started_at), sort: (row) => row.started_at, className: "col-when" },
    {
      id: "firewall",
      label: "Device",
      render: (row) =>
        `${entityTag(deviceKindOf(row.vendor, row.device_kind), row.device_name || row.name, { inner: `<strong class="dash-name">${escapeHtml(row.device_name || row.name)}</strong>` })}<small>${escapeHtml(row.vendor ? formatVendor(row.vendor) : row.name)}${
          row.review_type === "rescan" ? ' · <span class="dash-tag">rescan</span>' : ""
        }</small>`,
      sort: (row) => (row.device_name || row.name || "").toLowerCase(),
      className: "col-name",
    },
    client && {
      id: "client",
      label: "Client",
      render: (row) => (row.client
        ? `<span class="dash-clip" title="${escapeAttribute(row.client)}">${escapeHtml(row.client)}</span>`
        : '<span class="muted-text">Unassigned</span>'),
      className: "col-client",
      sort: (row) => (row.client || "~").toLowerCase(),
    },
    owner && {
      id: "owner",
      label: "Run by",
      render: (row) => `<span class="dash-clip" title="${escapeAttribute(row.owner_name)}">${escapeHtml(row.owner_name)}</span><small>${escapeHtml(ROLE_LABELS[row.owner_role] || row.owner_role)}</small>`,
      className: "col-person",
      sort: (row) => (row.owner_name || "").toLowerCase(),
    },
    { id: "status", label: "Status", render: dashStatus, sort: (row) => row.status },
    {
      id: "findings",
      label: "Findings",
      render: (row) => (row.status === "completed" ? `<span class="num">${row.finding_count}</span>` : "—"),
      sort: (row) => (row.status === "completed" ? row.finding_count : null),
      className: "col-num",
    },
    {
      id: "priority",
      label: "Priority",
      render: (row) => (row.status === "completed" ? dashBands(row.band_counts) : "—"),
      sort: (row) => (row.band_counts?.P1 || 0) * 1e6 + (row.band_counts?.P2 || 0) * 1e3 + (row.band_counts?.P3 || 0),
      className: "col-bands",
    },
    {
      id: "duration",
      label: "Took",
      render: (row) => (row.status === "running" ? "…" : dashDuration(row.duration_seconds)),
      sort: (row) => row.duration_seconds,
      className: "col-num col-optional",
    },
    { id: "open", label: "", render: (row) => dashOpenButton(row, open), className: "col-action" },
  ].filter(Boolean);
}

/** Firewalls, routers and switches share every list; filter by what the device is. */
const DEVICE_KIND_LABELS = { firewall: "Firewalls", router: "Routers", switch: "Switches", device: "Other devices" };

function deviceKindFilter(rows) {
  const kinds = [...new Set(rows.map((row) => deviceKindOf(row.vendor, row.device_kind)))];
  if (kinds.length < 2) return null;
  return {
    id: "kind",
    label: "Any device type",
    options: Object.keys(DEVICE_KIND_LABELS).filter((kind) => kinds.includes(kind)).map((kind) => [kind, DEVICE_KIND_LABELS[kind]]),
    match: (row, value) => deviceKindOf(row.vendor, row.device_kind) === value,
  };
}

function scanFilters(rows, { client = true, owner = false } = {}) {
  const filters = [
    {
      id: "status",
      label: "Any status",
      options: [["running", "Running"], ["completed", "Completed"], ["failed", "Failed / interrupted"]],
      match: (row, value) => (value === "failed" ? ["failed", "interrupted"].includes(row.status) : row.status === value),
    },
    {
      id: "band",
      label: "Any priority",
      options: [["P1", "Has P1"], ["P2", "Has P2 or worse"], ["none", "No P1/P2"]],
      match: (row, value) =>
        value === "P1" ? (row.band_counts?.P1 || 0) > 0
          : value === "P2" ? (row.band_counts?.P1 || 0) + (row.band_counts?.P2 || 0) > 0
            : !(row.band_counts?.P1 || row.band_counts?.P2),
    },
  ];
  if (client) {
    const names = [...new Set(rows.map((row) => row.client || ""))].sort((a, b) => a.localeCompare(b));
    if (names.length > 1) {
      filters.push({
        id: "client",
        label: "Any client",
        options: names.map((name) => [name || "__none__", name || "Unassigned"]),
        match: (row, value) => (row.client || "__none__") === value,
      });
    }
  }
  const kind = deviceKindFilter(rows);
  if (kind) filters.push(kind);
  if (owner) {
    const people = [...new Set(rows.map((row) => row.owner_name))].sort((a, b) => a.localeCompare(b));
    if (people.length > 1) {
      filters.push({ id: "owner", label: "Anyone", options: people.map((name) => [name, name]), match: (row, value) => row.owner_name === value });
    }
  }
  return filters;
}

function scanSearch(row) {
  return `${row.device_name || ""} ${row.name || ""} ${row.client || "unassigned"} ${row.owner_name || ""} ${row.vendor || ""} ${row.device_kind || ""} ${row.status}`;
}

function clientColumns({ customers = true, consultants = true } = {}) {
  return [
    {
      id: "name",
      label: "Client",
      render: (row) =>
        `<strong class="dash-name" title="${escapeAttribute(row.name)}">${escapeHtml(row.name)}</strong>${
          row.unassigned ? ' <span class="dash-tag">no client set</span>' : row.no_company ? ' <span class="dash-tag">company not set</span>' : ""
        }${row.running ? ` <span class="dash-tag tag-running">${row.running} running</span>` : ""}`,
      sort: (row) => (row.unassigned ? "~" : row.name.toLowerCase()),
      className: "col-name",
    },
    { id: "devices", label: "Devices", render: (row) => `<span class="num">${row.devices}</span>`, sort: (row) => row.devices, className: "col-num" },
    { id: "scans", label: "Scans", render: (row) => `<span class="num">${row.scans}</span>`, sort: (row) => row.scans, className: "col-num" },
    { id: "last", label: "Last scan", render: (row) => dashWhen(row.last_scan), sort: (row) => row.last_scan || "" },
    {
      id: "open",
      label: "Open P1 / P2",
      render: (row) => dashBands({ P1: row.open_p1, P2: row.open_p2 }),
      sort: (row) => row.open_p1 * 1e6 + row.open_p2,
      className: "col-bands",
    },
    customers && { id: "users", label: "Users", render: (row) => `<span class="num">${row.customer_users}</span>`, sort: (row) => row.customer_users, className: "col-num col-optional" },
    consultants && {
      id: "consultants",
      label: "Consultants",
      // Two names and a count: a client served by ten consultants listed
      // them all and made its row ten lines tall.
      render: (row) => {
        if (!row.consultants.length) return "—";
        const shown = row.consultants.slice(0, 2).map(escapeHtml).join(", ");
        const more = row.consultants.length > 2 ? ` <span class="dash-tag">+${row.consultants.length - 2}</span>` : "";
        return `<span class="dash-clip" title="${escapeAttribute(row.consultants.join(", "))}">${shown}</span>${more}`;
      },
      sort: (row) => row.consultants.length,
      className: "col-consultants",
    },
  ].filter(Boolean);
}

function clientRowAttrs(row) {
  const value = row.unassigned ? "__none__" : row.name;
  return ` class="dash-row-link" data-dash-client="${escapeAttribute(value)}" tabindex="0" title="Show this client's scans"`;
}

// ----- views ----------------------------------------------------------------------

function renderDashboard() {
  const data = state.dashboard;
  if (!data) return;
  const root = elements.dashboardRoot;
  // Keep the reader's place across a redraw: each panel's scroll, and the
  // field being typed in with its caret.
  const scrolls = {};
  root.querySelectorAll("[data-dash-scroll]").forEach((node) => (scrolls[node.dataset.dashScroll] = node.scrollTop));
  const active = document.activeElement;
  const typing = active && root.contains(active) && active.dataset?.dashSearch
    ? { key: active.dataset.dashSearch, start: active.selectionStart, end: active.selectionEnd }
    : null;
  const view = { admin: renderAdminDashboard, consultant: renderConsultantDashboard, customer: renderCustomerDashboard }[data.role];
  root.innerHTML = view ? view(data) : "";
  root.querySelectorAll("[data-dash-scroll]").forEach((node) => {
    if (scrolls[node.dataset.dashScroll]) node.scrollTop = scrolls[node.dataset.dashScroll];
  });
  if (typing) {
    const field = root.querySelector(`[data-dash-search="${CSS.escape(typing.key)}"]`);
    if (field) {
      field.focus();
      field.setSelectionRange(typing.start, typing.end);
    }
  }
  tickElapsed();
}

function renderAdminDashboard(data) {
  const roles = data.users.by_role;
  const online = data.online_users.length
    ? `<ul class="dash-people">${data.online_users
        .map(
          (person) => `<li><i class="dash-dot"></i><div><strong>${escapeHtml(person.name)}</strong><small>${escapeHtml(ROLE_LABELS[person.role] || person.role)} · ${escapeHtml(person.email)}</small></div><span class="muted-text">${dashWhen(person.last_seen)}</span></li>`
        )
        .join("")}</ul>`
    : '<p class="muted-text dash-empty">Nobody else is active right now.</p>';
  const consultantColumns = [
    {
      id: "name",
      label: "Consultant",
      render: (row) => `<i class="dash-dot${row.online ? "" : " is-off"}" title="${row.online ? "Online" : "Offline"}"></i><strong>${escapeHtml(row.name)}</strong>${row.active ? "" : ' <span class="dash-tag">disabled</span>'}`,
      sort: (row) => row.name.toLowerCase(),
      className: "col-name",
    },
    { id: "scans", label: "Scans", render: (row) => `<span class="num">${row.scans}</span>`, sort: (row) => row.scans, className: "col-num" },
    { id: "week", label: "7 days", render: (row) => `<span class="num">${row.scans_week}</span>`, sort: (row) => row.scans_week, className: "col-num" },
    { id: "clients", label: "Clients", render: (row) => `<span class="num">${row.clients}</span>`, sort: (row) => row.clients, className: "col-num" },
    {
      id: "running",
      label: "Running",
      render: (row) => (row.running ? `<span class="dash-tag tag-running">${row.running}</span>` : '<span class="num">0</span>'),
      sort: (row) => row.running,
      className: "col-num",
    },
    { id: "seen", label: "Last seen", render: (row) => dashWhen(row.last_seen), sort: (row) => row.last_seen || "" },
  ];
  return `${dashHeader("Administrator", "Platform overview")}
    ${dashTiles([
      { label: "Registered users", value: data.users.total, sub: `${dashCount(roles.admin, "admin")} · ${dashCount(roles.consultant, "consultant")} · ${dashCount(roles.customer, "customer")}` },
      { label: "Online now", value: data.users.online, sub: "active in the last 15 min", tone: data.users.online ? "green" : "" },
      { label: "Clients", value: data.client_count, sub: "customer companies" },
      { label: "Scans run", value: data.scans.total, sub: `${data.scans.today} today · ${data.scans.week} this week` },
      { label: "Running now", value: data.scans.running, sub: "in progress", tone: data.scans.running ? "blue" : "" },
      { label: "Failed", value: data.scans.failed_week, sub: "last 7 days", tone: data.scans.failed_week ? "red" : "" },
      { label: "Open P1", value: data.open_bands.P1, sub: `${data.open_bands.P2} P2 · latest scan per device`, tone: data.open_bands.P1 ? "red" : "" },
    ])}
    ${data.running.length ? dashPanel({ key: "running", title: "Running now", rows: data.running, columns: scanColumns(), height: 260 }) : ""}
    <div class="dash-grid">
      ${dashChart(data.daily)}
      <section class="dash-card"><header><h3>Online now <span class="dash-count">${data.online_users.length}</span></h3></header><div class="dash-scroll" data-dash-scroll="online" style="max-height:236px">${online}</div></section>
    </div>
    ${dashPanel({
        key: "clients",
        title: "Clients",
        rows: data.clients,
        columns: clientColumns(),
        search: (row) => `${row.name} ${row.consultants.join(" ")}`,
        sort: { col: "open", dir: "desc" },
        rowAttrs: clientRowAttrs,
        empty: "No clients yet — name the client when uploading, or set a customer's company.",
        note: "Click a client to see its scans.",
        height: 340,
      })}
    ${dashPanel({
        key: "consultants",
        title: "Consultants",
        rows: data.consultants,
        columns: consultantColumns,
        search: (row) => `${row.name} ${row.email}`,
        sort: { col: "week", dir: "desc" },
        empty: "No consultant accounts yet.",
        height: 300,
      })}
    ${dashPanel({
      key: "scans",
      title: "All scans",
      rows: data.recent,
      total: data.recent_total,
      columns: scanColumns(),
      search: scanSearch,
      filters: scanFilters(data.recent, { owner: true }),
      sort: { col: "started", dir: "desc" },
      empty: "No scans yet.",
      height: 520,
    })}`;
}

function renderConsultantDashboard(data) {
  const action = '<button type="button" class="primary-action" data-dash-goto="upload">New scan</button>';
  return `${dashHeader("Consultant", "My work", action)}
    ${dashTiles([
      { label: "Running now", value: data.scans.running, sub: "your scans in progress", tone: data.scans.running ? "blue" : "" },
      { label: "Scans today", value: data.scans.today, sub: `${data.scans.week} this week · ${data.scans.total} in total` },
      { label: "My clients", value: data.client_count, sub: "scanned or onboarded by you" },
      { label: "Open P1", value: data.open_bands.P1, sub: `${data.open_bands.P2} P2 · latest scan per device`, tone: data.open_bands.P1 ? "red" : "" },
      { label: "Failed", value: data.scans.failed_week, sub: "last 7 days", tone: data.scans.failed_week ? "red" : "" },
    ])}
    ${data.running.length
      ? dashPanel({ key: "running", title: "My running scans", rows: data.running, columns: scanColumns({ owner: false }), height: 260 })
      : '<section class="dash-card dash-inline-empty"><strong>Nothing running.</strong> <span class="muted-text">Start a scan from Upload; it appears here while it runs.</span></section>'}
    <div class="dash-grid dash-grid-wide-first">
      ${dashPanel({
        key: "clients",
        title: "My clients",
        rows: data.clients,
        columns: clientColumns({ consultants: false }),
        search: (row) => row.name,
        sort: { col: "open", dir: "desc" },
        rowAttrs: clientRowAttrs,
        empty: "No clients yet — name the client when you upload, or onboard a customer under Clients.",
        note: "Click a client to see its scans.",
        height: 340,
      })}
      ${dashChart(data.daily)}
    </div>
    ${dashPanel({
      key: "scans",
      title: "My scans",
      rows: data.recent,
      total: data.recent_total,
      columns: scanColumns({ owner: false }),
      search: scanSearch,
      filters: scanFilters(data.recent),
      sort: { col: "started", dir: "desc" },
      empty: "You have not run a scan yet.",
      height: 520,
    })}`;
}

function renderCustomerDashboard(data) {
  if (!data.client) {
    return `${dashHeader("Customer", "Security overview")}<section class="dash-card dash-inline-empty"><strong>Your account is not linked to a company yet.</strong> <span class="muted-text">Ask your consultant to set your company on your account; your devices' reviews will then appear here.</span></section>`;
  }
  // Up to two consultants by name; more become a count, named on hover.
  const consultants = !data.consultants.length
    ? ""
    : data.consultants.length <= 2
      ? `Consultant${data.consultants.length === 1 ? "" : "s"}: ${data.consultants.join(", ")}`
      : `${data.consultants.length} consultants`;
  const deviceColumns = [
    {
      id: "firewall",
      label: "Device",
      render: (row) => `${entityTag(deviceKindOf(row.vendor, row.device_kind), row.device_name || row.name, { inner: `<strong class="dash-name">${escapeHtml(row.device_name || row.name)}</strong>` })}<small>${escapeHtml(formatVendor(row.vendor))}</small>`,
      sort: (row) => (row.device_name || row.name || "").toLowerCase(),
      className: "col-name",
    },
    { id: "reviewed", label: "Last reviewed", render: (row) => dashWhen(row.finished_at), sort: (row) => row.finished_at || "" },
    { id: "findings", label: "Findings", render: (row) => `<span class="num">${row.finding_count}</span>`, sort: (row) => row.finding_count, className: "col-num" },
    {
      id: "priority",
      label: "Priority",
      render: (row) => dashBands(row.band_counts),
      sort: (row) => (row.band_counts?.P1 || 0) * 1e6 + (row.band_counts?.P2 || 0) * 1e3 + (row.band_counts?.P3 || 0),
      className: "col-bands",
    },
    { id: "by", label: "Reviewed by", render: (row) => escapeHtml(row.owner_name), sort: (row) => (row.owner_name || "").toLowerCase() },
    { id: "open", label: "", render: (row) => dashOpenButton(row, "Open report"), className: "col-action" },
  ];
  return `${dashHeader("Customer", `${data.client} — security overview`)}
    ${dashTiles([
      { label: "Devices reviewed", value: data.devices.length, sub: consultants, title: data.consultants.join(", ") },
      { label: "Open P1", value: data.open_bands.P1, sub: "fix first", tone: data.open_bands.P1 ? "red" : "" },
      { label: "Open P2", value: data.open_bands.P2, sub: "plan now", tone: data.open_bands.P2 ? "amber" : "" },
      { label: "Last review", value: data.last_review ? dashAgo(data.last_review) : "—", sub: data.last_review ? formatDate(data.last_review) : "" },
      { label: "In progress", value: data.scans.running, sub: "scans running for you", tone: data.scans.running ? "blue" : "" },
    ])}
    ${data.running.length ? dashPanel({ key: "running", title: "Scans in progress", rows: data.running, columns: scanColumns({ client: false }), height: 220 }) : ""}
    ${dashPanel({
      key: "devices",
      title: "Your devices",
      rows: data.devices,
      columns: deviceColumns,
      search: (row) => `${row.device_name || ""} ${row.name || ""} ${row.vendor || ""} ${row.owner_name || ""}`,
      filters: [
        {
          id: "band",
          label: "Any priority",
          options: [["P1", "Has P1"], ["P2", "Has P2 or worse"], ["none", "No P1/P2"]],
          match: (row, value) =>
            value === "P1" ? (row.band_counts?.P1 || 0) > 0
              : value === "P2" ? (row.band_counts?.P1 || 0) + (row.band_counts?.P2 || 0) > 0
                : !(row.band_counts?.P1 || row.band_counts?.P2),
        },
        deviceKindFilter(data.devices),
      ].filter(Boolean),
      sort: { col: "priority", dir: "desc" },
      empty: "No device has been reviewed for your company yet.",
      note: "The latest review of each device (firewall, router or switch), most urgent first.",
      height: 420,
    })}
    ${dashPanel({
      key: "history",
      title: "Review history",
      rows: data.recent,
      total: data.recent_total,
      columns: scanColumns({ client: false, open: "Open report" }),
      search: scanSearch,
      filters: scanFilters(data.recent, { client: false }),
      sort: { col: "started", dir: "desc" },
      empty: "No reviews yet.",
      height: 420,
    })}`;
}
