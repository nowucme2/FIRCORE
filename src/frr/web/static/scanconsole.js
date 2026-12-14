"use strict";
/*
 * The scan console: a see-through terminal that stays on screen while a
 * review or rescan runs, and locks the rest of the workspace until it ends.
 *
 * The request is one POST that returns when the review is finished, so the
 * stages are walked while it runs and then every line is filled in from the
 * result itself: the vendor, the counts, the priorities are the real ones.
 * Nothing waits on the animation -- results render as soon as they arrive and
 * the console closes itself a moment later.
 */
(() => {
  const REVIEW_STAGES = [
    ["intake", "checking the file is a configuration export"],
    ["detect vendor", "matching vendor signatures"],
    ["grep", "reading rules, objects, interfaces, NAT, VPN"],
    ["normalise", "writing the common device model"],
    ["integrity", "rules read against rules in the file"],
    ["resolve objects", "names → addresses and ports"],
    ["rule engine", "running the deterministic policies"],
    ["rule order", "shadows · conflicts · overlaps"],
    ["flow tests", "rule-by-rule test cases"],
    ["prioritise", "P1–P4 from severity and exposure"],
    ["remediation", "fix plan for every finding"],
  ];
  const RESCAN_STAGES = [
    ["intake", "checking the file is a configuration export"],
    ["detect vendor", "matching vendor signatures"],
    ["grep", "reading the new configuration"],
    ["normalise", "writing the common device model"],
    ["rule engine", "running the deterministic policies"],
    ["match baseline", "finding each original finding again"],
    ["verify", "resolved or still present"],
  ];
  const HOLD = { review: 6, rescan: 4 };   // the stage that spins until the answer arrives
  const STEP_MS = 380;
  const reduced = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const VENDOR = {
    fortinet_fortigate: "Fortinet FortiGate", palo_alto_networks: "Palo Alto PAN-OS", cisco_asa: "Cisco ASA", cisco_firepower: "Cisco Firepower",
    cisco_ios: "Cisco IOS / NX-OS", juniper_srx: "Juniper SRX", sonicwall: "SonicWall SonicOS", sophos_firewall: "Sophos Firewall",
    check_point: "Check Point Gaia", pfsense: "pfSense", opnsense: "OPNsense",
    arista_eos: "Arista EOS", huawei_vrp: "Huawei VRP", aruba_switch: "Aruba / HPE switch", juniper_junos: "Juniper Junos (EX/MX)",
  };

  let active = null;

  function build(kind, fileName, lineCount) {
    const stages = kind === "rescan" ? RESCAN_STAGES : REVIEW_STAGES;
    const root = document.createElement("div");
    root.className = "scan-console";
    root.setAttribute("role", "dialog");
    root.setAttribute("aria-modal", "true");
    root.setAttribute("aria-label", kind === "rescan" ? "Rescan in progress" : "Review in progress");
    root.innerHTML = `
      <div class="scan-term" tabindex="-1">
        <div class="scan-bar"><span class="scan-dots"><i></i><i></i><i></i></span>
          <span class="scan-title"><b>FICORE</b> · ${kind === "rescan" ? "rescan verification" : "configuration review"}</span>
          <span class="scan-clock" aria-hidden="true">0.0s</span></div>
        <div class="scan-progress"><span></span></div>
        <div class="scan-body" aria-live="polite">
          <div class="scan-cmd"><span class="scan-prompt">ficore@review:~$</span> <span class="scan-typed"></span><span class="scan-caret"></span></div>
          <div class="scan-meta">${esc(fileName || "configuration")} · ${plural(lineCount, "line")}</div>
          <ol class="scan-stages">${stages.map(([label, wait]) => `<li class="pending"><span class="scan-mark"></span><span class="scan-label">${esc(label)}</span><span class="scan-dots-fill"></span><span class="scan-detail">${esc(wait)}</span></li>`).join("")}</ol>
          <div class="scan-summary" hidden></div>
        </div>
        <div class="scan-actions"><span class="scan-note">The workspace is locked until the ${kind === "rescan" ? "rescan" : "review"} finishes.</span><button type="button" class="scan-open" hidden>Open results</button></div>
      </div>`;
    document.body.appendChild(root);
    return { root, stages };
  }

  function lock(on) {
    const app = document.querySelector("#app");
    if (app) app.inert = on;
    document.body.classList.toggle("scan-locked", on);
  }
  function guardUnload(event) { event.preventDefault(); event.returnValue = ""; }

  function open({ kind = "review", fileName = "", lineCount = 0 } = {}) {
    if (active) return active;
    const { root, stages } = build(kind, fileName, lineCount);
    const items = [...root.querySelectorAll(".scan-stages li")];
    const started = performance.now();
    const quick = reduced();
    let shown = 0, timer = 0, finished = false;
    lock(true);
    window.addEventListener("beforeunload", guardUnload);
    requestAnimationFrame(() => root.classList.add("on"));
    root.querySelector(".scan-term").focus();

    const clock = setInterval(() => { root.querySelector(".scan-clock").textContent = `${((performance.now() - started) / 1000).toFixed(1)}s`; }, 100);
    // the command types itself, then the stages start
    const command = `ficore ${kind} "${fileName || "configuration"}"`;
    const typed = root.querySelector(".scan-typed");
    if (quick) typed.textContent = command;
    let chars = 0;
    const typing = quick ? 0 : setInterval(() => { chars += 2; typed.textContent = command.slice(0, chars); if (chars >= command.length) clearInterval(typing); }, 16);

    const setStage = (i, state, detail) => {
      const li = items[i]; if (!li) return;
      li.className = state;
      if (detail !== undefined) li.querySelector(".scan-detail").textContent = detail;
    };
    const advance = () => {
      if (finished) return;
      if (shown > 0) setStage(shown - 1, "done");
      setStage(shown, "running");
      if (shown < HOLD[kind]) { shown += 1; timer = setTimeout(advance, quick ? 60 : STEP_MS); }
    };
    timer = setTimeout(advance, quick ? 0 : 420);

    function close() {
      if (!root.isConnected) return;
      clearInterval(clock); clearInterval(typing); clearTimeout(timer);
      window.removeEventListener("beforeunload", guardUnload);
      lock(false);
      root.classList.remove("on");
      setTimeout(() => root.remove(), quick ? 0 : 220);
      active = null;
    }

    function finishLines(details, summary, ok) {
      finished = true;
      clearTimeout(timer);
      clearInterval(typing); typed.textContent = command;
      root.querySelector(".scan-progress").classList.add(ok ? "complete" : "failed");
      return new Promise((resolve) => {
        let i = 0;
        const next = () => {
          if (i >= items.length) {
            const box = root.querySelector(".scan-summary");
            box.innerHTML = summary; box.hidden = false;
            root.classList.add(ok ? "ok" : "bad");
            const button = root.querySelector(".scan-open");
            button.hidden = false; button.textContent = ok ? "Open results" : "Close";
            button.addEventListener("click", close, { once: true });
            button.focus();
            root.querySelector(".scan-note").textContent = ok ? "Opening the results…" : "No results were produced for this file.";
            resolve();
            return;
          }
          const detail = details[i];
          setStage(i, detail?.state || "done", detail?.text);
          i += 1;
          setTimeout(next, quick ? 0 : 70);
        };
        next();
      });
    }

    async function done(result, payload = {}) {
      if (finished) return;
      const elapsed = ((performance.now() - started) / 1000).toFixed(1);
      clearInterval(clock);
      root.querySelector(".scan-clock").textContent = `${elapsed}s`;
      const facts = kind === "rescan" ? rescanFacts(result, payload) : reviewFacts(result, lineCount);
      await finishLines(facts.lines, facts.summary(elapsed), true);
      setTimeout(close, quick ? 900 : 1700);
    }

    async function fail(message) {
      if (finished) return;
      clearInterval(clock);
      const at = Math.min(shown, items.length - 1);
      const lines = items.map((_, i) => (i < at ? { state: "done" } : i === at ? { state: "failed", text: "stopped" } : { state: "skipped", text: "not run" }));
      await finishLines(lines, `<div class="scan-error"><b>✗ ${kind === "rescan" ? "Rescan" : "Review"} stopped</b><p>${esc(readable(message))}</p></div>`, false);
    }

    active = { done, fail, close, kind };
    return active;
  }

  function readable(message) {
    const text = String(message || "").trim();
    try { const parsed = JSON.parse(text); return parsed.detail?.toString() || text; } catch { return text.slice(0, 600); }
  }

  function contextsOf(result) { return result?.inventory_contexts?.length ? result.inventory_contexts : result?.inventory ? [result.inventory] : []; }
  const sum = (list, key) => list.reduce((n, c) => n + (c?.[key]?.length || 0), 0);

  function reviewFacts(result, lineCount) {
    const contexts = contextsOf(result);
    const primary = result?.inventory || contexts[0] || {};
    const rules = sum(contexts, "security_policies");
    const objects = sum(contexts, "address_objects") + sum(contexts, "service_objects") + sum(contexts, "object_groups");
    const findings = result?.findings || [];
    const status = result?.finding_status_counts || {};
    const bands = result?.risk_summary?.band_counts || {};
    const types = result?.policy_conflict_summary?.type_counts || {};
    const shadows = types["full-shadow"] || 0, overlaps = types["partial-shadow"] || 0, conflicts = types["action-conflict"] || 0;
    const flow = result?.flow_assessment || {};
    const vendor = VENDOR[result?.vendor] || primary.device_type || result?.vendor || "recognised";
    const lines = [
      { text: `${plural(lineCount, "line")} accepted` },
      { text: `${vendor}${primary.os_version ? ` · ${primary.os_version}` : ""}` },
      { text: `${plural(rules, "rule")} · ${plural(objects, "object")} · ${plural(sum(contexts, "interfaces"), "interface")} · ${sum(contexts, "nat_policies")} NAT` },
      { text: `${plural(contexts.length, result?.context_word || "context")} in the common model` },
      { text: "rule count verified" },
      { text: `${result?.object_expansion?.unresolved_reference_count ? `${result.object_expansion.unresolved_reference_count} names unresolved` : "every name resolved"}` },
      { text: `${plural(status.confirmed || 0, "finding")} · ${status.manual_validation || 0} to verify on device` },
      { text: `${shadows} shadowed · ${overlaps} overlapping · ${plural(conflicts, "conflict")}` },
      { text: `${flow.status_counts?.fail ?? 0} of ${flow.test_case_count ?? 0} cases failed` },
      { text: ["P1", "P2", "P3", "P4"].map((b) => `${b} ${bands[b] || 0}`).join(" · ") },
      { text: `${plural(findings.length, "plan")} ready` },
    ];
    const summary = (elapsed) => `<div class="scan-done"><b>✔ Review complete in ${esc(elapsed)}s</b>
      <span>${esc(primary.device_name || "")}${primary.device_name ? " · " : ""}${plural(findings.length, "result")}</span>
      <span class="scan-bands">${["P1", "P2", "P3", "P4"].map((b) => `<i class="band-${b.toLowerCase()}">${b} ${bands[b] || 0}</i>`).join("")}</span></div>`;
    return { lines, summary };
  }

  function rescanFacts(result, payload) {
    const contexts = contextsOf(result);
    const primary = result?.inventory || contexts[0] || {};
    const item = payload?.history_item || {};
    const resolved = item.resolved_count || 0, still = item.still_present_count || 0;
    const vendor = VENDOR[result?.vendor] || primary.device_type || result?.vendor || "recognised";
    const lines = [
      { text: "configuration accepted" },
      { text: `${vendor}${primary.os_version ? ` · ${primary.os_version}` : ""}` },
      { text: `${plural(sum(contexts, "security_policies"), "rule")} read` },
      { text: `${plural(contexts.length, result?.context_word || "context")} in the common model` },
      { text: "policies evaluated" },
      { text: `${plural(resolved + still, "original finding")} checked` },
      { text: `${resolved} resolved · ${still} still present` },
    ];
    const summary = (elapsed) => `<div class="scan-done"><b>✔ Verification complete in ${esc(elapsed)}s</b><span>${resolved} resolved · ${still} still present</span></div>`;
    return { lines, summary };
  }

  window.ScanConsole = { open, isOpen: () => Boolean(active) };
})();
