// Start-up: wires every listener and opens the workspace. The functions it uses
// are defined in static/js/*.js, which index.html loads first.

document.querySelectorAll("[data-admin-tab]").forEach((button) => {
  button.addEventListener("click", () => switchAdminTab(button.dataset.adminTab));
});

if (elements.profileForm) {
  elements.profileForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setProfileStatus(elements.profileStatus, "", false);
    const response = await fetch("/api/v1/auth/profile", {
      method: "PATCH",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ name: elements.profileName.value.trim() }),
    });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      setProfileStatus(elements.profileStatus, detail.detail || "Could not save your name.", true);
      return;
    }
    const session = await response.json();
    state.name = session.name;
    localStorage.setItem("frrName", state.name);
    setProfileStatus(elements.profileStatus, "Name saved.", false);
  });
}

if (elements.passwordForm) {
  elements.passwordForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setProfileStatus(elements.passwordStatus, "", false);
    const next = elements.newPassword.value;
    // Checked here as well as by the API: the confirmation field exists to
    // catch a typo, and the API never sees it.
    if (next !== elements.confirmPassword.value) {
      setProfileStatus(elements.passwordStatus, "The two new passwords do not match.", true);
      return;
    }
    const response = await fetch("/api/v1/auth/password", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        current_password: elements.currentPassword.value,
        new_password: next,
      }),
    });
    if (response.status === 401) {
      expireSession();
      return;
    }
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      setProfileStatus(
        elements.passwordStatus,
        typeof detail.detail === "string" ? detail.detail : "Could not change your password.",
        true
      );
      return;
    }
    elements.passwordForm.reset();
    setProfileStatus(
      elements.passwordStatus,
      "Password changed. It applies the next time you sign in.",
      false
    );
  });
}

document.addEventListener("click", (event) => {
  const row = event.target.closest("[data-customer-review]");
  if (!row) {
    return;
  }
  loadReviewRecord(row.dataset.customerReview);
});

document.addEventListener("toggle", (event) => {
  const details = event.target;
  if (details.matches?.("[data-flow-tests]") && details.open && !details.querySelector("section")) {
    details.insertAdjacentHTML("beforeend", renderFlowAssessment(state.result?.flow_assessment));
  }
}, true);

/**
 * Render findings grouped by the control that raised them.
 *
 * One control firing on many policies is a single issue with several affected
 * targets. Rendering a card per instance produced 88 near-identical cards for
 * one FortiGate, which buries every other finding in the list.
 */
// A summary row points at a control group that may be collapsed and may sit
// far down the list, so the click opens it and brings it into view.
document.addEventListener("click", (event) => {
  const link = event.target.closest?.(".jump-to-group");
  if (!link) {
    return;
  }
  const group = document.getElementById(link.dataset.group);
  if (!group) {
    return;
  }
  event.preventDefault();
  if (group.dataset.control) {
    revealControl(group.dataset.control);
    return;
  }
  group.open = true;
  group.scrollIntoView({ behavior: "smooth", block: "start" });
});

if (elements.configText) {
  elements.configText.addEventListener("scroll", paintConfigGutter);
  elements.configText.addEventListener("input", () => configTextChanged());
  window.addEventListener("resize", paintConfigGutter);
}

if (elements.configFind) {
  elements.configFind.addEventListener("input", (event) => runConfigFind(event.target.value.trim()));
  elements.configFind.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      stepConfigMatch(event.shiftKey ? -1 : 1);
    }
  });
}

if (elements.configFindNext) {
  elements.configFindNext.addEventListener("click", () => stepConfigMatch(1));
}

if (elements.configFindPrev) {
  elements.configFindPrev.addEventListener("click", () => stepConfigMatch(-1));
}

// A proof line in a finding opens the configuration window on that line.
document.addEventListener("click", (event) => {
  const jump = event.target.closest("[data-proof-line]");
  if (!jump) {
    return;
  }
  const line = Number(jump.dataset.proofLine);
  if (!configLineCount()) {
    setStatus(
      "Open the configuration in the Upload tab first \u2014 this review was loaded from history, so its file is not in the editor.",
      true
    );
    switchWorkspaceTab("upload");
    return;
  }
  const start = Number(jump.dataset.proofStart) || null;
  const end = Number(jump.dataset.proofEnd) || null;
  const pairStart = Number(jump.dataset.pairStart) || null;
  const pairEnd = Number(jump.dataset.pairEnd) || null;
  const role = jump.dataset.proofRole || "";
  switchWorkspaceTab("upload");
  // The panel has to be visible before the textarea reports a usable height.
  window.requestAnimationFrame(() => {
    goToConfigLine(line, {
      block: start && end ? { start, end, role } : null,
      pair: pairStart && pairEnd ? { start: pairStart, end: pairEnd } : null,
    });
    if (elements.configFind) {
      elements.configFind.value = String(line);
      setConfigFindStatus(
        start && end ? `line ${line} \u00b7 rule ${start}\u2013${end}` : `line ${line}`
      );
    }
  });
});

(function bindEntityLegend() {
  const actions = document.querySelector(".topbar-actions");
  if (!actions) return;
  actions.insertAdjacentHTML("afterbegin", '<button type="button" class="ghost-action" data-entity-legend aria-expanded="false">Legend</button>');
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-entity-legend]");
    const open = document.querySelector(".ent-legend-pop");
    if (button) {
      if (open) {
        open.remove();
        button.setAttribute("aria-expanded", "false");
        return;
      }
      const rect = button.getBoundingClientRect();
      document.body.insertAdjacentHTML("beforeend", `<div class="ent-legend-pop" role="dialog" aria-label="What the name tags mean" style="top:${Math.round(rect.bottom + 8)}px; right:${Math.round(window.innerWidth - rect.right)}px"><h4>What the name tags mean</h4>${renderEntityLegend()}</div>`);
      button.setAttribute("aria-expanded", "true");
      return;
    }
    if (open && !event.target.closest(".ent-legend-pop")) {
      open.remove();
      document.querySelector("[data-entity-legend]")?.setAttribute("aria-expanded", "false");
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") document.querySelector(".ent-legend-pop")?.remove();
  });
})();

// ----- wiring --------------------------------------------------------------------

(function bindAssistantWindow() {
  const win = elements.floatingAssistantWindow;
  const launcher = elements.floatingAssistantLauncher;
  const header = win.querySelector(".floating-assistant-header");

  // The launcher: drag to move it, click to open.
  let launcherStart = null;
  makeDraggable(
    launcher,
    (dx, dy, start) => {
      if (!launcherStart) {
        const rect = launcher.getBoundingClientRect();
        launcherStart = { x: rect.left, y: rect.top, w: rect.width, h: rect.height };
      }
      const spot = clampToViewport(launcherStart.x + dx, launcherStart.y + dy, launcherStart.w, launcherStart.h);
      Object.assign(launcher.style, { left: `${spot.x}px`, top: `${spot.y}px`, right: "auto", bottom: "auto" });
    },
    (moved) => {
      if (moved) {
        const rect = launcher.getBoundingClientRect();
        saveAssistantLayout({ launcher: { x: rect.left, y: rect.top } });
      } else {
        toggleFloatingAssistant();
      }
      launcherStart = null;
    },
    { ignore: null }
  );

  // The window: drag by its header while floating.
  let winStart = null;
  makeDraggable(
    header,
    (dx, dy) => {
      if (win.classList.contains("is-docked") || win.classList.contains("expanded")) return;
      if (!winStart) {
        const rect = win.getBoundingClientRect();
        winStart = { x: rect.left, y: rect.top, w: rect.width, h: rect.height };
      }
      const spot = clampToViewport(winStart.x + dx, winStart.y + dy, winStart.w, winStart.h);
      win.style.left = `${spot.x}px`;
      win.style.top = `${spot.y}px`;
    },
    (moved) => {
      if (moved && winStart) {
        const rect = win.getBoundingClientRect();
        saveAssistantLayout({ x: rect.left, y: rect.top });
      }
      winStart = null;
    }
  );
  header.addEventListener("dblclick", (event) => {
    if (event.target.closest("button")) return;
    saveAssistantLayout({ x: null, y: null, width: null, height: null });
    applyAssistantLayout();
  });

  // Remember a size the reader dragged the corner to.
  if (window.ResizeObserver) {
    let timer = null;
    new ResizeObserver(() => {
      if (win.classList.contains("hidden") || win.classList.contains("is-docked") || win.classList.contains("expanded")) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        const rect = win.getBoundingClientRect();
        if (rect.width > 0) saveAssistantLayout({ width: Math.round(rect.width), height: Math.round(rect.height) });
      }, 250);
    }).observe(win);
  }

  elements.dockFloatingAssistant?.addEventListener("click", () => {
    const docked = assistantLayout().mode === "docked";
    win.classList.remove("expanded");
    saveAssistantLayout({ mode: docked ? "floating" : "docked" });
    applyAssistantLayout();
  });
  elements.expandFloatingAssistant.addEventListener("click", () => {
    const expanded = win.classList.toggle("expanded");
    elements.expandFloatingAssistant.setAttribute("aria-label", expanded ? "Restore Assistant size" : "Expand Assistant");
    applyAssistantLayout();
  });

  window.addEventListener("resize", () => {
    if (!win.classList.contains("hidden")) applyAssistantLayout();
  });

  // Suggested questions, finding links and copy buttons.
  win.addEventListener("click", async (event) => {
    const prompt = event.target.closest("[data-assistant-prompt]");
    if (prompt) {
      askAssistant(prompt.dataset.assistantPrompt, "floating");
      return;
    }
    const link = event.target.closest("[data-assistant-finding]");
    if (link) {
      event.preventDefault();
      const id = link.dataset.assistantFinding;
      if (findingById(id)) {
        switchWorkspaceTab("results");
        switchResultTab("findings");
        openFindingPanel(id);
        updateAssistantContext();
      }
      return;
    }
    const copy = event.target.closest("[data-assistant-copy]");
    if (copy) {
      const turn = assistantConversation()[Number(copy.dataset.assistantCopy)];
      try {
        await navigator.clipboard.writeText(turn?.content || "");
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Copy failed";
      }
      window.setTimeout(() => (copy.textContent = "Copy"), 1400);
    }
  });

  // Ctrl + / opens or closes the assistant from anywhere; Esc inside closes it.
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "/") {
      if (document.querySelector("#floatingAssistant")?.classList.contains("hidden")) return;
      event.preventDefault();
      toggleFloatingAssistant();
      return;
    }
    if (event.key === "Escape" && win.contains(document.activeElement) && !win.classList.contains("hidden")) {
      event.stopPropagation();
      toggleFloatingAssistant(false);
      launcher.focus();
    }
  }, true);

  applyAssistantLayout();
  renderAssistantConversation();
})();

// ----- interaction ----------------------------------------------------------------

(function bindDashboard() {
  const root = elements.dashboardRoot;
  if (!root) return;
  let searchTimer = null;
  root.addEventListener("input", (event) => {
    const field = event.target.closest("[data-dash-search]");
    if (!field) return;
    const ui = dashUi(field.dataset.dashSearch);
    ui.q = field.value;
    ui.limit = DASH_PAGE;
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(renderDashboard, 120);
  });
  root.addEventListener("change", (event) => {
    const select = event.target.closest("[data-dash-filter]");
    if (!select) return;
    const ui = dashUi(select.dataset.dashFilter);
    ui.filters = { ...ui.filters, [select.dataset.filterId]: select.value };
    ui.limit = DASH_PAGE;
    renderDashboard();
  });
  const showClient = (value) => {
    const ui = dashUi("scans");
    ui.filters = { ...ui.filters, client: value };
    ui.q = "";
    ui.limit = DASH_PAGE;
    renderDashboard();
    document.querySelector("#dash-panel-scans")?.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  root.addEventListener("click", (event) => {
    const sort = event.target.closest("[data-dash-sort]");
    if (sort) {
      const ui = dashUi(sort.dataset.dashSort);
      const col = sort.dataset.col;
      ui.sort = { col, dir: ui.sort?.col === col && ui.sort.dir === "desc" ? "asc" : "desc" };
      renderDashboard();
      return;
    }
    const more = event.target.closest("[data-dash-more]");
    if (more) {
      dashUi(more.dataset.dashMore).limit += DASH_PAGE;
      renderDashboard();
      return;
    }
    const clear = event.target.closest("[data-dash-clear]");
    if (clear) {
      const ui = dashUi(clear.dataset.dashClear);
      ui.q = "";
      ui.filters = {};
      ui.limit = DASH_PAGE;
      renderDashboard();
      return;
    }
    const open = event.target.closest("[data-dash-open]");
    if (open) {
      loadReviewRecord(open.dataset.dashOpen, open.dataset.dashVia);
      return;
    }
    const goto = event.target.closest("[data-dash-goto]");
    if (goto) {
      switchWorkspaceTab(goto.dataset.dashGoto);
      return;
    }
    const client = event.target.closest("[data-dash-client]");
    if (client) showClient(client.dataset.dashClient);
  });
  root.addEventListener("keydown", (event) => {
    const client = event.target.closest?.("[data-dash-client]");
    if (client && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      showClient(client.dataset.dashClient);
    }
  });
})();

(function bindRelationships() {
  const panel = elements.relationshipTabPanel;
  if (!panel) return;
  let typing = null;
  panel.addEventListener("click", (event) => {
    const rule = event.target.closest("[data-rel-rule]");
    if (rule && rule.dataset.relRule) {
      openRuleDetails(rule.dataset.relRule, rule.dataset.relContext || null);
      return;
    }
    const natType = event.target.closest("[data-rel-nat-type]");
    if (natType) {
      state.relUi.natType = state.relUi.natType === natType.dataset.relNatType ? "" : natType.dataset.relNatType;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rel-nat-issues]")) {
      state.relUi.natIssues = !state.relUi.natIssues;
      state.relUi.natTouched = true;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rel-nat-unused]")) {
      state.relUi.natUnused = !state.relUi.natUnused;
      paintRuleReview();
      return;
    }
    if (event.target.closest("[data-rel-nat-more]")) {
      state.relUi.natLimit += REL_LIST_CAP;
      paintRuleReview();
      return;
    }
    const find = event.target.closest("[data-rel-find]");
    if (find) {
      switchResultTab("findings");
      if (elements.findingSearch) {
        elements.findingSearch.value = find.dataset.relFind;
        elements.findingSearch.dispatchEvent(new Event("input", { bubbles: true }));
      }
      return;
    }
  });
  panel.addEventListener("input", (event) => {
    const natSearch = event.target.closest("[data-rel-nat-search]");
    if (!natSearch) return;
    state.relUi.natQuery = natSearch.value;
    state.relUi.natLimit = REL_LIST_CAP;
    const selector = "[data-rel-nat-search]";
    window.clearTimeout(typing);
    typing = window.setTimeout(() => {
      const caret = event.target.selectionStart;
      paintRuleReview();
      const field = elements.relationshipList.querySelector(selector);
      if (field) {
        field.focus();
        field.setSelectionRange(caret, caret);
      }
    }, 150);
  });
  panel.addEventListener("change", (event) => {
    if (event.target.matches("[data-rel-nat-filter]")) {
      state.relUi.natType = event.target.value;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
    } else if (event.target.matches("[data-rel-nat-unused-toggle]")) {
      state.relUi.natUnused = event.target.checked;
      paintRuleReview();
    } else if (event.target.matches("[data-rel-nat-issues-toggle]")) {
      state.relUi.natIssues = event.target.checked;
      state.relUi.natTouched = true;
      state.relUi.natLimit = REL_LIST_CAP;
      paintRuleReview();
    }
  });
  document.addEventListener("toggle", (event) => {
    if (event.target.matches?.("[data-rel-nat-explainer]")) state.relUi.natExplainerOpen = event.target.open;
  }, true);
  document.addEventListener("click", (event) => {
    if (event.target.closest?.("[data-open-map]")) {
      switchWorkspaceTab("relationships");
      return;
    }
    if (event.target.matches?.(".rule-dialog-backdrop") || event.target.closest?.("button[data-rule-dialog-close], a[data-rule-dialog-close]")) {
      document.querySelector(".rule-dialog-backdrop")?.remove();
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && document.querySelector(".rule-dialog-backdrop")) {
      event.stopPropagation();
      document.querySelector(".rule-dialog-backdrop")?.remove();
    }
  }, true);
})();

(function bindNetworkMap() {
  const card = elements.netmapCard;
  if (!card) return;
  let drag = null;
  let suppressClick = false;
  card.addEventListener("click", (event) => {
    if (suppressClick) {
      suppressClick = false;
      return;
    }
    const action = event.target.closest("[data-netmap-action]")?.dataset.netmapAction;
    if (action === "in") return netmapZoom(0.8);
    if (action === "out") return netmapZoom(1.25);
    if (action === "fit") {
      state.netmapView = null;
      return paintNetworkMap();
    }
    if (action === "clear") {
      state.netmapSelected = null;
      state.netmapFlow = null;
      return paintNetworkMap();
    }
    if (action === "clear-flow") {
      // Back to the zone the flow was opened from, if any.
      state.netmapFlow = null;
      return paintNetworkMap();
    }
    if (action === "full") return netmapToggleFull();
    if (action === "drawer") {
      netmapSetDrawer(!netmapDrawerOpen());
      return paintNetworkMap();
    }
    if (action === "download") return netmapDownload();
    if (action === "clear-trace") {
      state.netmapTrace = null;
      return paintNetworkMap();
    }
    const example = event.target.closest("[data-netmap-trace-example]");
    if (example) {
      const ex = relTraceExamples()[Number(example.dataset.netmapTraceExample)];
      if (ex) netmapRunTrace({ source: ex.src, destination: ex.dst, protocol: ex.protocol, port: ex.port });
      return;
    }
    const rule = event.target.closest("[data-rel-rule]");
    if (rule && rule.dataset.relRule) return openRuleDetails(rule.dataset.relRule, rule.dataset.relContext || null);
    const svg = event.target.closest(".netmap-svg");
    const onNode = event.target.closest(".netmap-node");
    // On the map, a line is picked by nearness to the pointer, not by which
    // line happens to be drawn on top; a zone box still wins over a line.
    // The line lit under the pointer is the one clicked: the click event's
    // whole-pixel position could otherwise land on a neighbour where lines
    // fan out less than a pixel apart. A tap has no hover, so it measures.
    const flow = svg && !onNode
      ? svg.querySelector(".netmap-flow-g.is-hot") || netmapNearestFlow(svg, event.clientX, event.clientY)
      : event.target.closest("button[data-netmap-flow]");
    if (flow) {
      const key = flow.dataset.netmapFlow;
      const drawn = svg && state.netmapFlow && flow.classList.contains("is-picked");
      state.netmapFlow = drawn ? null : key;
      state.netmapTrace = null;
      if (state.netmapFlow && !svg) netmapFocus(key.split("|"));
      return paintNetworkMap();
    }
    const node = event.target.closest("[data-netmap-node]");
    if (node) {
      const id = node.dataset.netmapNode;
      state.netmapSelected = state.netmapSelected === id && !state.netmapFlow ? null : id;
      state.netmapFlow = null;
      if (state.netmapSelected) netmapFocus(netmapPartners(id));
      paintNetworkMap();
    }
  });
  // Hover lights the line a click would pick: the nearest one.
  let hoverFrame = null;
  card.addEventListener("pointermove", (event) => {
    const svg = event.target.closest?.(".netmap-svg");
    if (!svg || drag?.moved) return;
    const { clientX, clientY } = event;
    const onNode = event.target.closest(".netmap-node");
    if (hoverFrame) cancelAnimationFrame(hoverFrame);
    hoverFrame = requestAnimationFrame(() => {
      const hot = onNode ? null : netmapNearestFlow(svg, clientX, clientY);
      svg.querySelectorAll(".netmap-flow-g.is-hot").forEach((group) => group !== hot && group.classList.remove("is-hot"));
      if (hot) hot.classList.add("is-hot");
      svg.classList.toggle("over-line", Boolean(hot));
    });
  });
  card.addEventListener("pointerleave", () => {
    card.querySelectorAll(".netmap-flow-g.is-hot").forEach((group) => group.classList.remove("is-hot"));
  });
  document.addEventListener("fullscreenchange", () => {
    if (!elements.netmapCard.classList.contains("hidden")) paintNetworkMap();
  });
  card.addEventListener("change", (event) => {
    if (event.target.matches?.("[data-netmap-find]")) netmapFind(event.target.value);
  });
  card.addEventListener("submit", (event) => {
    const zones = event.target.closest("[data-netmap-zone-form]");
    if (zones) {
      event.preventDefault();
      const { source, target } = Object.fromEntries(new FormData(zones).entries());
      if (!source || !target) return;
      state.netmapFlow = netmapFlowKey(source, target);
      state.netmapTrace = null;
      netmapFocus([source, target]);
      return paintNetworkMap();
    }
    const form = event.target.closest("[data-netmap-trace-form]");
    if (!form) return;
    event.preventDefault();
    netmapRunTrace(Object.fromEntries(new FormData(form).entries()));
  });
  card.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && card.classList.contains("netmap-maximized")) {
      card.classList.remove("netmap-maximized");
      paintNetworkMap();
      return;
    }
    if (event.key === "Enter" && event.target.matches?.("[data-netmap-find]")) {
      event.preventDefault();
      if (!netmapFind(event.target.value)) event.target.setCustomValidity?.("Not on this map");
      return;
    }
    const flow = event.target.closest?.("[data-netmap-flow]");
    if (flow && flow.tagName !== "BUTTON" && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      state.netmapFlow = flow.dataset.netmapFlow;
      paintNetworkMap();
      return;
    }
    const node = event.target.closest?.("[data-netmap-node]");
    if (node && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      state.netmapSelected = node.dataset.netmapNode;
      state.netmapFlow = null;
      paintNetworkMap();
    }
  });
  card.addEventListener("change", (event) => {
    if (event.target.matches("[data-netmap-context]")) {
      state.netmapContext = Number(event.target.value) || 0;
      state.netmapSelected = null;
      state.netmapFlow = null;
      state.netmapView = null;
      paintNetworkMap();
    } else if (event.target.matches("[data-netmap-flows]")) {
      state.netmapShowFlows = event.target.checked;
      paintNetworkMap();
    } else if (event.target.matches("[data-netmap-exposure]")) {
      const hidden = new Set(state.netmapHide || []);
      if (event.target.checked) hidden.delete(event.target.dataset.netmapExposure);
      else hidden.add(event.target.dataset.netmapExposure);
      state.netmapHide = hidden;
      state.netmapView = null;
      paintNetworkMap();
    }
  });
  let resize = null;
  const setWidth = (width, save) => {
    const canvas = card.querySelector(".netmap-canvas");
    const max = Math.max(300, (canvas?.clientWidth || 900) - 40);
    const clamped = Math.round(Math.min(Math.max(width, 280), max));
    state.netmapDetailsWidth = clamped;
    const aside = card.querySelector(".netmap-canvas > .netmap-details");
    if (aside) aside.style.width = `${clamped}px`;
    if (save) {
      try {
        localStorage.setItem("frrNetmapDetailsWidth", String(clamped));
      } catch (error) {
        /* applied, not remembered */
      }
    }
  };
  card.addEventListener("pointerdown", (event) => {
    const grip = event.target.closest("[data-netmap-resize]");
    if (!grip) return;
    event.preventDefault();
    resize = { x: event.clientX, width: grip.parentElement.getBoundingClientRect().width };
    grip.setPointerCapture?.(event.pointerId);
  });
  card.addEventListener("pointermove", (event) => {
    if (!resize) return;
    // The card is anchored on the right, so dragging its left edge left widens it.
    setWidth(resize.width + (resize.x - event.clientX), false);
  });
  card.addEventListener("pointerup", () => {
    if (!resize) return;
    resize = null;
    setWidth(state.netmapDetailsWidth, true);
  });
  card.addEventListener("dblclick", (event) => {
    if (!event.target.closest("[data-netmap-resize]")) return;
    const canvas = card.querySelector(".netmap-canvas");
    const wide = Math.round((canvas?.clientWidth || 900) * 0.6);
    setWidth(netmapDetailsWidth() >= wide - 10 ? 340 : wide, true);
  });
  card.addEventListener("keydown", (event) => {
    if (!event.target.closest?.("[data-netmap-resize]") || !["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    event.preventDefault();
    setWidth(netmapDetailsWidth() + (event.key === "ArrowLeft" ? 40 : -40), true);
  });
  card.addEventListener("pointerdown", (event) => {
    const svg = event.target.closest(".netmap-svg");
    if (!svg || event.button !== 0) return;
    drag = { x: event.clientX, y: event.clientY, view: { ...state.netmapView }, scale: state.netmapView.w / svg.clientWidth, moved: false };
  });
  window.addEventListener("pointermove", (event) => {
    if (!drag) return;
    const dx = event.clientX - drag.x;
    const dy = event.clientY - drag.y;
    if (!drag.moved && Math.hypot(dx, dy) < 4) return;
    drag.moved = true;
    card.querySelector(".netmap-svg")?.classList.add("is-panning");
    netmapSetView({ ...drag.view, x: drag.view.x - dx * drag.scale, y: drag.view.y - dy * drag.scale });
  });
  window.addEventListener("pointerup", () => {
    if (drag?.moved) suppressClick = true;
    card.querySelector(".netmap-svg")?.classList.remove("is-panning");
    drag = null;
  });
  card.addEventListener(
    "wheel",
    (event) => {
      const svg = event.target.closest(".netmap-svg");
      if (!svg || !(event.ctrlKey || event.metaKey)) return;
      event.preventDefault();
      const rect = svg.getBoundingClientRect();
      const view = state.netmapView;
      const scale = Math.max(view.w / rect.width, view.h / rect.height);
      const x = view.x + (event.clientX - rect.left - (rect.width - view.w / scale) / 2) * scale;
      const y = view.y + (event.clientY - rect.top - (rect.height - view.h / scale) / 2) * scale;
      netmapZoom(event.deltaY > 0 ? 1.15 : 0.87, x, y);
    },
    { passive: false }
  );
})();

elements.loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  elements.loginError.textContent = "";
  try {
    await login(elements.email.value, elements.password.value);
    showWorkspace();
  } catch (error) {
    elements.loginError.textContent = error.message;
  }
});

elements.logoutButton.addEventListener("click", () => {
  localStorage.removeItem("frrToken");
  localStorage.removeItem("frrUser");
  localStorage.removeItem("frrRole");
  localStorage.removeItem("frrName");
  state.token = "";
  state.user = "";
  state.role = "admin";
  state.name = "";
  showLogin();
});

if (elements.userCreateForm) {
  elements.userCreateForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setUserStatus("", false);
    const response = await fetch("/api/v1/users", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        email: elements.newUserEmail.value.trim(),
        name: elements.newUserName.value.trim(),
        role: elements.newUserRole.value,
        password: elements.newUserPassword.value,
        organisation: elements.newUserOrganisation?.value.trim() || "",
      }),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      const message = detail.detail;
      setUserStatus(
        typeof message === "string" ? message : "The account could not be created.",
        true
      );
      return;
    }
    const created = await response.json();
    elements.userCreateForm.reset();
    setUserStatus(`${created.email} added as ${ROLE_LABELS[created.role] || created.role}.`, false);
    await loadUsers();
  });
}

document.addEventListener("change", (event) => {
  const select = event.target.closest(".user-role-select");
  if (!select) {
    return;
  }
  patchUser(select.dataset.userId, { role: select.value }, "Role updated.");
});

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-user-action]");
  if (!button) {
    return;
  }
  const userId = button.dataset.userId;
  const user = state.users.find((candidate) => candidate.id === userId);
  if (!user) {
    return;
  }
  const action = button.dataset.userAction;
  if (action === "toggle") {
    await patchUser(
      userId,
      { active: !user.active },
      `${user.email} ${user.active ? "disabled" : "enabled"}.`
    );
    return;
  }
  if (action === "password") {
    const password = window.prompt(`New password for ${user.email} (at least 8 characters)`);
    if (!password) {
      return;
    }
    await patchUser(userId, { password }, `Password reset for ${user.email}.`);
    return;
  }
  if (action === "delete") {
    if (!window.confirm(`Delete ${user.email}? Their stored reviews and reports stay on disk.`)) {
      return;
    }
    const response = await fetch(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "DELETE",
      headers: authHeaders(),
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      setUserStatus(detail.detail || "The account could not be deleted.", true);
      return;
    }
    setUserStatus(`${user.email} deleted.`, false);
    await loadUsers();
  }
});

elements.configFile.addEventListener("change", async () => {
  const file = elements.configFile.files[0];
  if (!file) {
    return;
  }
  elements.fileName.textContent = file.name;
  // A Word or PDF document is sent as it is: the server extracts the
  // configuration from it. Read as text it would be binary noise.
  if (/\.(docx|pdf)$/i.test(file.name)) {
    state.documentFile = file;
    elements.configText.value = documentPlaceholder(file.name);
    state.documentPlaceholder = elements.configText.value;
    configTextChanged(file.name);
    return;
  }
  state.documentFile = null;
  elements.configText.value = await file.text();
  configTextChanged(file.name);
});

function documentPlaceholder(name) {
  return (
    `# ${name}\n` +
    "# This is a Word/PDF document. When you run the review, the device configuration is\n" +
    "# extracted from it (report text, page headers and wrapped lines are handled) and\n" +
    "# the extracted configuration is shown here, with the line numbers the findings use.\n"
  );
}

elements.checklistFile.addEventListener("change", () => {
  const file = elements.checklistFile.files[0];
  elements.checklistFileName.textContent = file ? file.name : "No checklist file selected";
});

elements.usageFile?.addEventListener("change", () => {
  const file = elements.usageFile.files[0];
  elements.usageFileName.textContent = file ? file.name : "No hit-count export selected";
});

elements.rescanUsageFile?.addEventListener("change", () => {
  const file = elements.rescanUsageFile.files[0];
  elements.rescanUsageFileName.textContent = file ? file.name : "Needed to verify rule-usage findings";
});

elements.reviewButton.addEventListener("click", runReview);

elements.createFolderButton.addEventListener("click", createStorageFolder);

document.querySelectorAll("[data-workspace-tab]").forEach((button) => {
  button.addEventListener("click", () => switchWorkspaceTab(button.dataset.workspaceTab));
});

elements.sampleButton.addEventListener("click", () => {
  elements.configText.value = sampleConfig;
  configTextChanged("Sample Cisco ASA configuration");
  elements.fileName.textContent = "Sample Cisco ASA configuration";
  if (!elements.reviewName.value.trim()) {
    elements.reviewName.value = "Sample Cisco ASA review";
  }
});

elements.findingsTabButton.addEventListener("click", () => switchResultTab("findings"));

elements.ruleReviewTabButton?.addEventListener("click", () => switchResultTab("review"));

elements.inventoryTabButton.addEventListener("click", () => switchResultTab("inventory"));

elements.inventoryContextFilter.addEventListener("change", (event) => {
  state.inventoryContext = event.target.value;
  paintInventory();
});

elements.inventorySearch.addEventListener("input", (event) => {
  state.inventorySearch = event.target.value;
  paintInventory();
});

elements.inventorySectionJump.addEventListener("change", (event) => {
  const key = event.target.value;
  event.target.value = "";
  openInventorySection(key);
});

elements.inventoryDownloadButton.addEventListener("click", downloadInventoryCsv);

// `toggle` does not bubble, so the open/closed set is tracked in the capture phase.
elements.inventoryList.addEventListener(
  "toggle",
  (event) => {
    const key = event.target.dataset?.inventorySection;
    if (!key) {
      return;
    }
    if (event.target.open) {
      state.inventoryOpenSections.add(key);
    } else {
      state.inventoryOpenSections.delete(key);
    }
  },
  true
);

elements.inventoryList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-inventory-expand]");
  if (!button) {
    return;
  }
  state.inventoryExpandedSections.add(button.dataset.inventoryExpand);
  paintInventory();
});

elements.inventorySummary.addEventListener("click", (event) => {
  const tile = event.target.closest("[data-inventory-jump]");
  if (tile) {
    openInventorySection(tile.dataset.inventoryJump);
  }
});

elements.coverageTabButton.addEventListener("click", () => switchResultTab("coverage"));
elements.understandingTabButton?.addEventListener("click", () => switchResultTab("understanding"));

elements.checklistTabButton.addEventListener("click", () => switchResultTab("checklist"));

elements.complianceTabButton.addEventListener("click", () => switchResultTab("compliance"));

elements.assistantTabButton.addEventListener("click", () => switchResultTab("assistant"));

elements.askAssistantButton.addEventListener("click", () => askAssistant());

elements.clearAssistantButton.addEventListener("click", clearAssistantConversation);

document.querySelectorAll("[data-assistant-question]").forEach((button) => {
  button.addEventListener("click", () => askAssistant(button.dataset.assistantQuestion));
});

elements.closeFloatingAssistant.addEventListener("click", () => toggleFloatingAssistant(false));

elements.askFloatingAssistantButton.addEventListener("click", () => askAssistant("", "floating"));

elements.clearFloatingAssistantButton.addEventListener("click", clearAssistantConversation);

function explainFindingWithAi(event) {
  const button = event.target.closest("[data-ai-finding]");
  if (!button) {
    return;
  }
  toggleFloatingAssistant(true);
  askAssistant("Explain this finding: why it matters, its impact, and how to fix it.", "floating", state.panelFindingId || null);
}

elements.findingsList.addEventListener("click", explainFindingWithAi);

// The button lives in the finding panel, which is outside the list: without
// this it did nothing.
elements.findingPanel.addEventListener("click", explainFindingWithAi);

elements.findingPanel.addEventListener("click", explainFindingWithAi);

// ----- register and panel interaction ----------------------------------------
elements.findingsList.addEventListener("click", (event) => {
  if (event.target.closest("a, .proof-jump, summary, details.scoring-logic")) return;
  const view = event.target.closest("[data-finding-view]");
  if (view) {
    state.findingView = view.dataset.findingView;
    state.findingLimit = FINDING_PAGE;
    renderFilteredFindings();
    return;
  }
  const sort = event.target.closest("[data-sort]");
  if (sort) {
    const key = sort.dataset.sort;
    state.findingSort =
      state.findingSort.key === key
        ? { key, dir: state.findingSort.dir === "desc" ? "asc" : "desc" }
        : { key, dir: "desc" };
    renderFilteredFindings();
    return;
  }
  if (event.target.closest("[data-register-more]")) {
    state.findingLimit += FINDING_PAGE;
    renderFilteredFindings();
    return;
  }
  const more = event.target.closest("[data-expand-more]");
  if (more) {
    const key = more.dataset.expandMore;
    state.expandedLimits[key] = (state.expandedLimits[key] || FINDING_PAGE) + FINDING_PAGE;
    renderFilteredFindings();
    return;
  }
  const toggle = event.target.closest("[data-toggle-control]");
  if (toggle) {
    const key = toggle.dataset.toggleControl;
    if (state.expandedControls.has(key)) state.expandedControls.delete(key);
    else state.expandedControls.add(key);
    renderFilteredFindings();
    return;
  }
  const row = event.target.closest("[data-open-finding]");
  if (row) openFindingPanel(row.dataset.openFinding, { order: row.dataset.order });
});

elements.findingsList.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const row = event.target.closest("[data-open-finding], [data-toggle-control]");
  if (!row || event.target !== row) return;
  event.preventDefault();
  row.click();
});

elements.findingPanel.addEventListener("click", (event) => {
  const inline = event.target.closest(".inline-proof");
  if (inline) return toggleInlineProof(inline);
  const pair = event.target.closest(".relation-proof");
  if (pair) return toggleRelationSnippets(pair);
  const copy = event.target.closest(".snippet-copy");
  if (copy) return copySnippet(copy);
  const link = event.target.closest(".panel-copy-link");
  if (link) return copyFindingLink(link);
  if (event.target.closest(".panel-close")) return closeFindingPanel();
  if (event.target.closest(".panel-prev")) return stepFindingPanel(-1);
  if (event.target.closest(".panel-next")) return stepFindingPanel(1);
  const tab = event.target.closest("[data-panel-tab]") || event.target.closest("[data-panel-goto]");
  if (tab) {
    state.panelTab = tab.dataset.panelTab || tab.dataset.panelGoto;
    paintFindingPanel();
  }
});

elements.findingPanelBackdrop.addEventListener("click", closeFindingPanel);

document.addEventListener("keydown", (event) => {
  if (elements.findingPanel.classList.contains("hidden")) return;
  if (event.key === "Escape") {
    closeFindingPanel();
    return;
  }
  // Arrow keys step through findings, except while typing notes.
  if (event.target.closest("input, textarea, select")) return;
  if (event.key === "ArrowLeft") stepFindingPanel(-1);
  if (event.key === "ArrowRight") stepFindingPanel(1);
});

// A proof line opens the configuration window, which the panel would cover.
document.addEventListener("click", (event) => {
  if (event.target.closest("#findingPanel [data-proof-line]")) closeFindingPanel();
}, true);

elements.findingFirewallFilter.addEventListener("change", () => {
  state.findingFirewall = elements.findingFirewallFilter.value;
  state.findingLimit = FINDING_PAGE;
  renderFilteredFindings();
});

elements.findingClearFilters.addEventListener("click", () => {
  resetFindingFilters();
  state.findingView = "control";
  renderFilteredFindings();
});

window.addEventListener("hashchange", openFindingFromHash);

/** `#finding=<id>` opens that finding once a review is on screen. */
function openFindingFromHash() {
  const match = location.hash.match(/^#finding=(.+)$/);
  if (!match || !state.result) return;
  const id = decodeURIComponent(match[1]);
  if (findingById(id) && state.panelFindingId !== id) {
    switchWorkspaceTab("results");
    switchResultTab("findings");
    openFindingPanel(id);
  }
}

elements.floatingAssistantQuestion.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.shiftKey) {
    event.preventDefault();
    askAssistant("", "floating");
  }
});

elements.floatingAssistantQuestion.addEventListener("input", autoGrowComposer);

document.querySelectorAll("[data-floating-question]").forEach((button) => {
  button.addEventListener("click", () => askAssistant(button.dataset.floatingQuestion, "floating"));
});

elements.htmlReportButton.addEventListener("click", () => generateReport("html"));

elements.docxReportButton.addEventListener("click", () => generateReport("docx"));

elements.xlsxReportButton.addEventListener("click", () => generateReport("xlsx"));

elements.pdfReportButton.addEventListener("click", () => generateReport("pdf"));

elements.reportStoredDownloadButton.addEventListener("click", () => {
  if (state.lastReport?.id) {
    downloadStoredFile(state.lastReport.id);
  }
});

elements.reportStoredFilesButton.addEventListener("click", () => switchWorkspaceTab("stored"));

elements.findingSeverityFilter.addEventListener("change", () => {
  state.findingSeverity = elements.findingSeverityFilter.value;
  elements.findingJumpSelect.value = "";
  renderFilteredFindings();
});

elements.findingStatusFilter.addEventListener("change", () => {
  state.findingStatus = elements.findingStatusFilter.value;
  elements.findingJumpSelect.value = "";
  renderFilteredFindings();
});

elements.findingSearch.addEventListener("input", () => {
  state.findingSearch = elements.findingSearch.value;
  elements.findingJumpSelect.value = "";
  renderFilteredFindings();
});

async function saveManualValidation(event) {
  const button = event.target.closest(".manual-save");
  if (!button || !state.reviewId) return;
  const id = button.dataset.taskId;
  const card = button.closest(".manual-task-box");
  const status = card.querySelector(`[data-task-id="${CSS.escape(id)}"].manual-status-select`).value;
  const notes = card.querySelector(".manual-notes").value;
  const evidence = card.querySelector(".manual-evidence").value;
  const response = await fetch(`/api/v1/reviews/${encodeURIComponent(state.reviewId)}/manual-validation/${encodeURIComponent(id)}`, {method: "PATCH", headers: { ...authHeaders(), "Content-Type": "application/json" }, body: JSON.stringify({status, assessor_notes: notes, evidence_record: evidence})});
  if (!response.ok) { setStatus("Could not save manual validation.", true); return; }
  const record = await response.json();
  const openId = state.panelFindingId;
  state.result = record.result;
  renderResult();
  if (openId) openFindingPanel(openId, { tab: "validation" });
  setStatus("Manual validation saved.", false);
}

elements.findingsList.addEventListener("click", saveManualValidation);

elements.findingPanel.addEventListener("click", saveManualValidation);

elements.findingJumpSelect.addEventListener("change", () => {
  if (elements.findingJumpSelect.value === "") {
    renderFilteredFindings();
    return;
  }
  jumpToFinding(elements.findingJumpSelect.value);
});

elements.scanKnowledgeButton.addEventListener("click", scanKnowledgeSources);

elements.scanMarketplaceButton.addEventListener("click", scanBenchmarkMarketplace);

elements.scanVulnerabilityMarketplaceButton.addEventListener("click", scanVulnerabilityMarketplace);

elements.refreshFilesButton.addEventListener("click", loadStoredFiles);

elements.refreshRescanFilesButton.addEventListener("click", () => loadReviewHistory(true));

elements.rescanConfigFile.addEventListener("change", () => {
  const file = elements.rescanConfigFile.files[0];
  elements.rescanFileName.textContent = file ? file.name : "No new file selected";
});

elements.runRescanButton.addEventListener("click", runRescan);

elements.rescanHtmlReportButton.addEventListener("click", () => generateReport("html", true));

elements.rescanDocxReportButton.addEventListener("click", () => generateReport("docx", true));

elements.rescanXlsxReportButton.addEventListener("click", () => generateReport("xlsx", true));

elements.rescanPdfReportButton.addEventListener("click", () => generateReport("pdf", true));

elements.refreshHistoryButton.addEventListener("click", loadReviewHistory);

elements.clearHistoryButton.addEventListener("click", clearReviewHistory);

elements.selectAllFilesButton.addEventListener("click", () => setStoredFileSelection(true));

elements.clearFileSelectionButton.addEventListener("click", () => setStoredFileSelection(false));

elements.deleteSelectedFilesButton.addEventListener("click", deleteSelectedStoredFiles);

elements.reviewHistoryList.addEventListener("click", (event) => {
  const loadButton = event.target.closest("[data-load-review]");
  if (loadButton) {
    loadReviewRecord(loadButton.dataset.loadReview);
    return;
  }
  const deleteButton = event.target.closest("[data-delete-review]");
  if (deleteButton) {
    deleteReviewRecord(deleteButton.dataset.deleteReview);
  }
});

elements.storedFilesSearch.addEventListener("input", (event) => {
  state.storedFilesSearch = event.target.value;
  state.storedFilesShowAll = false;
  paintStoredFiles();
});

elements.storedFilesList.addEventListener("click", (event) => {
  if (event.target.closest("#storedFilesShowAll")) {
    state.storedFilesShowAll = true;
    paintStoredFiles();
    return;
  }
  const loadButton = event.target.closest("[data-load-file]");
  if (loadButton) {
    loadStoredFileIntoEditor(loadButton.dataset.loadFile);
    return;
  }
  const downloadButton = event.target.closest("[data-download-file]");
  if (downloadButton) {
    downloadStoredFile(downloadButton.dataset.downloadFile);
    return;
  }
  const deleteButton = event.target.closest("[data-delete-file]");
  if (!deleteButton) {
    return;
  }
  deleteStoredFile(deleteButton.dataset.deleteFile);
});

elements.knowledgeUpdatesList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-knowledge-action]");
  if (!button) {
    return;
  }
  decideKnowledgeUpdate(button.dataset.updateId, button.dataset.knowledgeAction);
});

elements.benchmarkMarketplaceList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-marketplace-action]");
  if (!button) {
    return;
  }
  decideBenchmarkMarketplaceItem(button.dataset.marketplaceId, button.dataset.marketplaceAction);
});

elements.vulnerabilityMarketplaceList.addEventListener("click", (event) => {
  const button = event.target.closest("[data-vulnerability-action]");
  if (!button) {
    return;
  }
  decideVulnerabilityMarketplaceItem(button.dataset.vulnerabilityId, button.dataset.vulnerabilityAction);
});

// The window starts empty, and nothing had painted it yet: the gutter drew a
// column numbering nothing beside a blank rectangle.
configTextChanged("");

if (state.token) {
  showWorkspace();
} else {
  showLogin();
}
