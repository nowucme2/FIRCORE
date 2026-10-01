// AI assistant window: layout, conversation, markdown.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

// ---- AI assistant window -------------------------------------------------------
// A movable, dockable window. Its layout (position, size, floating or docked)
// is remembered per browser; the conversation is kept per review for the
// session and sent back as history, so follow-up questions have context.

const ASSISTANT_LAYOUT_KEY = "frrAssistantLayout";

const ASSISTANT_MARGIN = 12;

function assistantLayout() {
  try {
    return JSON.parse(localStorage.getItem(ASSISTANT_LAYOUT_KEY) || "{}") || {};
  } catch {
    return {};
  }
}

function saveAssistantLayout(changes) {
  const layout = { ...assistantLayout(), ...changes };
  try {
    localStorage.setItem(ASSISTANT_LAYOUT_KEY, JSON.stringify(layout));
  } catch {
    /* storage unavailable: the layout simply is not remembered */
  }
  return layout;
}

function clampToViewport(x, y, width, height) {
  const maxX = Math.max(ASSISTANT_MARGIN, window.innerWidth - width - ASSISTANT_MARGIN);
  const maxY = Math.max(ASSISTANT_MARGIN, window.innerHeight - height - ASSISTANT_MARGIN);
  return {
    x: Math.min(Math.max(ASSISTANT_MARGIN, x), maxX),
    y: Math.min(Math.max(ASSISTANT_MARGIN, y), maxY),
  };
}

function applyAssistantLayout() {
  const layout = assistantLayout();
  const win = elements.floatingAssistantWindow;
  const launcher = elements.floatingAssistantLauncher;
  const docked = layout.mode === "docked";
  const open = !win.classList.contains("hidden");
  win.classList.toggle("is-docked", docked);
  document.body.classList.toggle("assistant-docked", docked && open);
  elements.dockFloatingAssistant?.classList.toggle("is-active", docked);

  // The launcher keeps its own place, wherever it was dragged.
  if (layout.launcher) {
    const rect = launcher.getBoundingClientRect();
    const spot = clampToViewport(layout.launcher.x, layout.launcher.y, rect.width || 56, rect.height || 56);
    launcher.style.left = `${spot.x}px`;
    launcher.style.top = `${spot.y}px`;
    launcher.style.right = "auto";
    launcher.style.bottom = "auto";
  }
  if (docked || win.classList.contains("expanded")) {
    win.style.left = win.style.top = win.style.width = win.style.height = "";
    return;
  }
  const width = Math.min(layout.width || 440, window.innerWidth - 2 * ASSISTANT_MARGIN);
  const height = Math.min(layout.height || 620, window.innerHeight - 2 * ASSISTANT_MARGIN);
  win.style.width = `${width}px`;
  win.style.height = `${height}px`;
  let x = layout.x;
  let y = layout.y;
  if (x == null || y == null) {
    // First open: above and to the left of the launcher.
    const anchor = launcher.getBoundingClientRect();
    x = anchor.right - width;
    y = anchor.top - height - 10;
  }
  const spot = clampToViewport(x, y, width, height);
  win.style.left = `${spot.x}px`;
  win.style.top = `${spot.y}px`;
}

/** Pointer-drag an element; returns whether the gesture moved (a drag, not a click). */
function makeDraggable(handle, onMove, onEnd, { ignore = "button, textarea, input, a, select" } = {}) {
  let start = null;
  handle.addEventListener("pointerdown", (event) => {
    if (event.button !== 0 || (ignore && event.target.closest(ignore) && event.target.closest(ignore) !== handle)) return;
    start = { x: event.clientX, y: event.clientY, moved: false };
    handle.setPointerCapture(event.pointerId);
  });
  handle.addEventListener("pointermove", (event) => {
    if (!start) return;
    const dx = event.clientX - start.x;
    const dy = event.clientY - start.y;
    if (!start.moved && Math.hypot(dx, dy) < 5) return;
    if (!start.moved) {
      start.moved = true;
      document.body.classList.add("assistant-dragging");
    }
    onMove(dx, dy, start);
  });
  const finish = (event) => {
    if (!start) return;
    const moved = start.moved;
    start = null;
    document.body.classList.remove("assistant-dragging");
    try {
      handle.releasePointerCapture(event.pointerId);
    } catch {
      /* already released */
    }
    onEnd(moved);
  };
  handle.addEventListener("pointerup", finish);
  handle.addEventListener("pointercancel", finish);
}

// ----- conversation state ------------------------------------------------------

function assistantConversationKey() {
  return `frrAssistant:${state.reviewId || "no-review"}`;
}

function assistantConversation() {
  try {
    return JSON.parse(sessionStorage.getItem(assistantConversationKey()) || "[]");
  } catch {
    return [];
  }
}

function saveAssistantConversation(turns) {
  try {
    sessionStorage.setItem(assistantConversationKey(), JSON.stringify(turns.slice(-40)));
  } catch {
    /* storage unavailable: the conversation lives only on screen */
  }
}

function pushAssistantTurn(turn) {
  const turns = assistantConversation();
  turns.push({ ...turn, at: new Date().toISOString() });
  saveAssistantConversation(turns);
  renderAssistantConversation();
}

function replaceAssistantTurn(id, changes) {
  const turns = assistantConversation().map((turn) => (turn.id === id ? { ...turn, ...changes } : turn));
  saveAssistantConversation(turns);
  renderAssistantConversation();
}

function assistantSourceLabel(source, model) {
  if (!source) return "";
  if (source.startsWith("ai-provider:bedrock")) return `Claude on Bedrock${model ? ` · ${model.replace(/^anthropic\./, "")}` : ""} · grounded on FICORE facts`;
  if (source.startsWith("ai-provider:")) return `${source.replace("ai-provider:", "")} AI${model ? ` · ${model}` : ""} · grounded on FICORE facts`;
  if (source === "application-guide") return "FICORE help";
  if (source === "error") return "";
  return "FICORE engine · deterministic";
}

function renderAssistantConversation() {
  const box = elements.floatingAssistantMessages;
  const turns = assistantConversation();
  updateAssistantContext();
  if (!turns.length) {
    box.innerHTML = `<div class="assistant-empty">
      <div class="assistant-empty-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 4.6L18.5 9.5l-4.6 1.9L12 16l-1.9-4.6L5.5 9.5l4.6-1.9z"/><path d="M19 15l.8 1.9 1.9.8-1.9.8L19 20.4l-.8-1.9-1.9-.8 1.9-.8z"/></svg>
      </div>
      <strong>${state.result ? "Ask about this review" : "Ask about FICORE"}</strong>
      <p>${state.result
        ? "Rules, exposure (“is RDP open from the internet?”), priorities, a rule by name, or the finding you have open. Answers link to the findings they cite."
        : "Load or run a review to ask about its rules and findings — or ask how FICORE works."}</p>
    </div>`;
    return;
  }
  box.innerHTML = turns
    .map((original, index) => {
      let turn = original;
      if (turn.role === "user") {
        return `<div class="chat-row chat-user"><div class="chat-bubble">${escapeHtml(turn.content)}${
          turn.focus ? `<small class="chat-focus">about: ${escapeHtml(turn.focus)}</small>` : ""
        }</div></div>`;
      }
      // A reload drops the request; an explanation still "pending" after five
      // minutes is not coming.
      if (turn.kind === "ai" && turn.pending && Date.now() - new Date(turn.at).getTime() > 300000) {
        turn = { ...turn, pending: false, content: "" };
      }
      if (turn.kind === "ai" && turn.pending) {
        const who = state.assistantProvider?.provider === "bedrock" ? "Claude" : "The AI";
        return `<div class="chat-row chat-assistant chat-ai"><div class="chat-bubble chat-pending">
          <span class="chat-ai-label">AI explanation</span>
          <span class="chat-pending-text"><span class="chat-dots"><span></span><span></span><span></span></span>${who} is writing an explanation of these facts…</span>
        </div></div>`;
      }
      if (turn.kind === "ai" && !turn.content) {
        return `<div class="chat-row chat-assistant chat-ai"><div class="chat-note">AI explanation unavailable — the answer above is FICORE's own.</div></div>`;
      }
      const label = assistantSourceLabel(turn.source, turn.model);
      return `<div class="chat-row chat-assistant${turn.kind === "ai" ? " chat-ai" : ""}">
        <div class="chat-bubble">
          ${turn.kind === "ai" ? '<span class="chat-ai-label">AI explanation</span>' : ""}
          <div class="assistant-markdown">${renderAssistantMarkdown(turn.content)}</div>
          <div class="chat-meta">
            ${label ? `<span class="chat-source${turn.source?.startsWith("ai-provider:") ? " is-ai" : ""}">${escapeHtml(label)}</span>` : ""}
            <button type="button" class="chat-action" data-assistant-copy="${index}" title="Copy answer">Copy</button>
          </div>
        </div>
      </div>`;
    })
    .join("");
  box.scrollTop = box.scrollHeight;
}

function showAssistantTyping(on) {
  const box = elements.floatingAssistantMessages;
  box.querySelector(".chat-typing")?.remove();
  if (!on) return;
  box.insertAdjacentHTML(
    "beforeend",
    '<div class="chat-row chat-assistant chat-typing" aria-label="Assistant is answering"><div class="chat-bubble"><span></span><span></span><span></span></div></div>'
  );
  box.scrollTop = box.scrollHeight;
}

function autoGrowComposer() {
  const field = elements.floatingAssistantQuestion;
  field.style.height = "auto";
  field.style.height = `${Math.min(field.scrollHeight, 140)}px`;
}

// ----- context and suggested questions -----------------------------------------

function updateAssistantContext() {
  const chip = elements.assistantContext;
  const prompts = elements.assistantPrompts;
  if (!chip || !prompts) return;
  const finding = state.panelFindingId ? findingById(state.panelFindingId) : null;
  const review = state.result
    ? state.reviewName || state.result.inventory?.device_name || "Current review"
    : "";
  chip.innerHTML = review
    ? `<span class="context-chip" title="The assistant answers about this review"><b>Review</b> ${escapeHtml(review)}</span>${
        finding ? `<span class="context-chip is-focus" title="“this” refers to the open finding"><b>Open finding</b> ${escapeHtml(finding.title)}</span>` : ""
      }`
    : '<span class="context-chip is-muted">No review loaded</span>';

  let questions;
  if (finding) {
    const rule = finding.title.includes(":") ? finding.title.split(":").slice(1).join(":").trim() : "";
    questions = [
      "Explain this finding",
      "How do I fix this?",
      `Why is this ${finding.risk?.band || "priority"}?`,
      rule ? `Explain rule ${rule}` : "Which other rules have this problem?",
    ];
  } else if (state.result) {
    questions = [
      "Summarize this review",
      "What should I fix first?",
      "Which rules allow any to any?",
      "Is RDP open from the internet?",
      "Is SSH open from the internet?",
      "How many P1 findings?",
    ];
  } else {
    questions = ["How do I run a review?", "What does P1 mean?", "What is shadowing?"];
  }
  prompts.innerHTML = questions
    .map((question) => `<button type="button" data-assistant-prompt="${escapeAttribute(question)}">${escapeHtml(question)}</button>`)
    .join("");
}

// ----- Markdown ------------------------------------------------------------------
// Answers are Markdown. HTML is escaped first; only a small, known set of
// constructs is then drawn, and a link is live only for an in-app finding
// (#finding=...) or an https URL.

function renderAssistantMarkdown(text) {
  const blocks = String(text || "").replace(/\r/g, "").split(/```/);
  return blocks
    .map((block, index) => {
      if (index % 2 === 1) {
        const body = block.replace(/^[a-z0-9_-]*\n/i, "");
        return `<pre class="md-code"><code>${escapeHtml(body.replace(/\n$/, ""))}</code></pre>`;
      }
      return renderMarkdownBlocks(block);
    })
    .join("");
}

function renderMarkdownInline(text) {
  let html = escapeHtml(text);
  html = html.replace(/`([^`]+)`/g, "<code>$1</code>");
  html = html.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  html = html.replace(/(^|[\s(])_([^_\n]+)_(?=$|[\s).,;:!?])/g, "$1<em>$2</em>");
  html = html.replace(/(^|[\s(])\*([^*\n]+)\*(?=$|[\s).,;:!?])/g, "$1<em>$2</em>");
  html = html.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (match, label, href) => {
    const target = href.replace(/&amp;/g, "&");
    if (target.startsWith("#finding=")) {
      return `<a class="md-finding-link" href="${escapeAttribute(target)}" data-assistant-finding="${escapeAttribute(decodeURIComponent(target.slice(9)))}">${label}</a>`;
    }
    if (/^https:\/\//i.test(target)) {
      return `<a href="${escapeAttribute(target)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
    }
    return label;
  });
  return html;
}

function renderMarkdownBlocks(text) {
  const lines = text.split("\n");
  const out = [];
  let list = null;
  let paragraph = [];
  let table = [];
  const flushParagraph = () => {
    if (paragraph.length) out.push(`<p>${paragraph.map(renderMarkdownInline).join("<br>")}</p>`);
    paragraph = [];
  };
  const flushList = () => {
    if (list) out.push(`<${list.type}>${list.items.map((item) => `<li>${item}</li>`).join("")}</${list.type}>`);
    list = null;
  };
  const flushTable = () => {
    if (table.length >= 2) {
      const cells = (row) => row.replace(/^\||\|$/g, "").split("|").map((cell) => cell.trim());
      const head = cells(table[0]);
      const body = table.slice(2).map(cells);
      out.push(`<div class="md-table"><table><thead><tr>${head.map((c) => `<th>${renderMarkdownInline(c)}</th>`).join("")}</tr></thead><tbody>${body
        .map((row) => `<tr>${row.map((c) => `<td>${renderMarkdownInline(c)}</td>`).join("")}</tr>`)
        .join("")}</tbody></table></div>`);
    } else if (table.length) {
      paragraph.push(...table);
    }
    table = [];
  };
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, "");
    if (/^\s*\|.*\|\s*$/.test(line)) {
      flushParagraph();
      flushList();
      table.push(line.trim());
      continue;
    }
    flushTable();
    const heading = line.match(/^(#{1,4})\s+(.*)$/);
    const bullet = line.match(/^\s*[-*•]\s+(.*)$/);
    const numbered = line.match(/^\s*\d+[.)]\s+(.*)$/);
    if (!line.trim()) {
      flushParagraph();
      flushList();
    } else if (heading) {
      flushParagraph();
      flushList();
      out.push(`<h${Math.min(6, heading[1].length + 2)} class="md-heading">${renderMarkdownInline(heading[2])}</h${Math.min(6, heading[1].length + 2)}>`);
    } else if (bullet || numbered) {
      flushParagraph();
      const type = bullet && !/^\s{2,}/.test(line) ? "ul" : numbered ? "ol" : "ul";
      const content = renderMarkdownInline((bullet || numbered)[1]);
      if (bullet && /^\s{2,}/.test(line) && list) {
        // An indented bullet continues the item above it.
        list.items[list.items.length - 1] += `<div class="md-sub">${content}</div>`;
      } else {
        if (!list || list.type !== type) {
          flushList();
          list = { type, items: [] };
        }
        list.items.push(content);
      }
    } else {
      flushList();
      paragraph.push(line.trim());
    }
  }
  flushTable();
  flushParagraph();
  flushList();
  return out.join("");
}
