// Rule review: shadow/conflict lanes, NAT journeys, packet trace, rule details.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

// ---- Rule review and network map: shared renderers (rulereview.js draws the tab) ------------
// The tab used to be one 20,000-pixel page: a card per rule (which Inventory
// already lists), a NAT section where 351 of 351 rows said "no NAT", and
// shadowing written as "tcp/135 ∩ any". It now answers four questions, one
// view each: what talks to what (the network map), where rule order hides a
// rule (drawn as a lane), what NAT translates (drawn as a journey), and what the
// firewall does with one packet (a trace). Heavy views are built only when shown.


/** What each view has that needs a look -- the same numbers drive the summary strip and the tab badges. */
function relAttention() {
  if (state.relAttention?.result === state.result) return state.relAttention;
  const flows = (state.result?.topology?.contexts || []).flatMap((map) => map.flows || []);
  const p1 = flows.filter((flow) => flow.top_band === "P1").length;
  const order = relOrderCounts();
  const nat = relNatRows();
  const natIssues = nat.filter((row) => row.verdict.tone !== "ok").length;
  const natRisk = nat.filter((row) => row.verdict.tone === "risk").length;
  state.relAttention = { result: state.result, p1, flows: flows.length, order, nat: nat.length, natIssues, natRisk };
  return state.relAttention;
}

const REL_LIST_CAP = 50;

const ALLOW_ACTIONS = new Set(["allow", "accept", "permit", "pass"]);

function relContexts() {
  const result = state.result;
  if (!result) return [];
  return result.inventory_contexts?.length ? result.inventory_contexts : [result.inventory];
}

function relPolicy(policyId, contextName) {
  for (const context of relContexts()) {
    if (contextName && (context.context_name || "") !== contextName) continue;
    const found = (context.security_policies || []).find((policy) => policy.id === policyId);
    if (found) return { policy: found, context };
  }
  if (contextName) return relPolicy(policyId, null);
  return null;
}

// "#N" is always the rule's place in the list the firewall checks top to
// bottom. The export's own number is shown beside it, named the way the
// vendor names it, only where the vendor has one and it differs: a FortiGate
// policy ID is a handle, so "#21" above "#19" read as a contradiction.
const RULE_NUMBER_WORD = { fortinet_fortigate: "ID", cisco_ios: "seq", cisco_asa: "line", pf: "ID" };

function ruleNumber(position, sequence, { inner = false } = {}) {
  const word = RULE_NUMBER_WORD[state.result?.vendor];
  if (position == null) return sequence == null ? "#?" : word ? `${word} ${sequence}` : `#${sequence}`;
  if (word && sequence != null && Number(sequence) !== Number(position)) {
    return inner ? `#${position}, ${word} ${sequence}` : `#${position} (${word} ${sequence})`;
  }
  return `#${position}`;
}

const ALWAYS_SCHEDULES = new Set(["", "always", "any", "all", "all the time"]);

/** A rule's schedule for a reader: null when it has no time limit. */
function ruleSchedule(policy, context) {
  const name = String(policy?.schedule || "").trim();
  if (ALWAYS_SCHEDULES.has(name.toLowerCase())) return null;
  const item = (context?.schedules || []).find((entry) => entry.name === name);
  if (item?.kind === "recurring" && (item.days || []).map((day) => day.toLowerCase()).join() === "none") return { text: `“${name}” — never active`, ended: true };
  if (item?.kind === "onetime" && item.end) {
    const end = new Date(item.end.replace(" ", "T"));
    const ended = !Number.isNaN(end.getTime()) && end < new Date();
    const day = Number.isNaN(end.getTime()) ? item.end : end.toLocaleDateString("en-GB", { day: "2-digit", month: "short", year: "numeric" });
    return { text: `“${name}” — ${ended ? "ended" : "until"} ${day}`, ended };
  }
  if (item?.kind === "recurring") return { text: `“${name}” — recurring${item.days?.length ? `: ${item.days.join(", ")}` : ""}${item.start && item.end ? ` ${item.start}–${item.end}` : ""}`, ended: false };
  return { text: `“${name}”`, ended: false };
}

/** The "#N" chip, with the vendor's own number beside it where it differs. */
function rulePosChip(position, sequence) {
  const word = RULE_NUMBER_WORD[state.result?.vendor];
  const place = `<span class="lane-pos" title="Place in the rule list — the firewall checks rules top to bottom">#${escapeHtml(position ?? "?")}</span>`;
  const own = word && sequence != null && Number(sequence) !== Number(position)
    ? `<span class="rule-own-id" title="The ${escapeAttribute(word)} the configuration gives this rule — search the firewall by this">${escapeHtml(word)} ${escapeHtml(sequence)}</span>`
    : "";
  return place + own;
}

function relRuleRef(policy, fallbackName, sequence) {
  const name = policy?.name || fallbackName || "rule";
  return `${ruleNumber(policy?.position, policy?.sequence ?? sequence)} ${name}`;
}

/** "10.0.0.1 255.255.255.255" → "10.0.0.1"; "10.0.0.0 255.255.255.0" → "10.0.0.0/24" (FortiOS, ASA). */
function relAddress(value) {
  const text = String(value || "").trim();
  const match = text.match(/^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (!match) return text.replace(/\/32$/, "");
  const bits = match[2].split(".").reduce((total, octet) => total + (Number(octet) >>> 0).toString(2).replace(/0/g, "").length, 0);
  return bits === 32 ? match[1] : `${match[1]}/${bits}`;
}

function relChips(values, { limit = 4, empty = "any", kind = null } = {}) {
  const list = (values || []).map(relAddress).filter((value) => String(value).trim());
  if (!list.length) return `<span class="rel-chip is-any">${escapeHtml(empty)}</span>`;
  const chip = (value) => kind === "endpoint" ? endpointTag(value)
    : kind && ENTITY_KINDS[kind] && !/^(any|all)$/i.test(value) ? entityTag(kind, value)
    : `<span class="rel-chip" title="${escapeAttribute(value)}">${escapeHtml(value)}</span>`;
  const shown = list.slice(0, limit).map(chip);
  if (list.length > limit) shown.push(`<span class="rel-chip is-more" title="${escapeAttribute(list.slice(limit).join(", "))}">+${list.length - limit}</span>`);
  return shown.join("");
}

function relActionChip(action) {
  const allow = ALLOW_ACTIONS.has(String(action || "").toLowerCase());
  return `<span class="rel-action ${allow ? "is-allow" : "is-deny"}">${escapeHtml(allow ? "Allow" : action || "?")}</span>`;
}

function relRuleButton(policyId, contextName, label) {
  return entityTag("rule", label, {
    inner: `<button type="button" class="link-button rel-rule-link" data-rel-rule="${escapeAttribute(policyId)}" data-rel-context="${escapeAttribute(contextName || "")}">${escapeHtml(label)}</button>`,
  });
}

/** Zones named on a rule, tagged, before its addresses. */
function relZoneChips(zones, empty = "any zone") {
  const list = (zones || []).filter(Boolean);
  if (!list.length) return `<span class="rel-chip is-any">${escapeHtml(empty)}</span>`;
  return list.slice(0, 3).map((zone) => entityTag("zone", zone)).join(" ") + (list.length > 3 ? ` <span class="rel-chip is-more">+${list.length - 3}</span>` : "");
}

/** "a ∩ b" pairs from the conflict engine, read as the traffic both rules share. */
function relShared(pairs) {
  const narrower = (left, right) => {
    const l = left.trim();
    const r = right.trim();
    if (["any", "all", "0.0.0.0/0"].includes(l)) return r;
    if (["any", "all", "0.0.0.0/0"].includes(r)) return l;
    const bits = (value) => (value.includes("/") ? Number(value.split("/")[1]) : 32);
    return bits(r) > bits(l) ? r : l;
  };
  return [...new Set((pairs || []).map((pair) => {
    const [left, right = left] = String(pair).split("∩");
    return relAddress(narrower(relAddress(left), relAddress(right)));
  }))];
}

/** Where the two rules sit, in the reader's terms: the zones, not an internal rulebase key. */
function relLaneLabel(conflict, policy) {
  const zones = policy && (policy.source_zones.length || policy.destination_zones.length)
    ? `${policy.source_zones.join(", ") || "any"} → ${policy.destination_zones.join(", ") || "any"}`
    : "";
  const rulebase = String(conflict.rulebase_name || "").split(":").pop().replace("->", " → ");
  const generic = /^(firewall-policy|security|security-policy|policy|rules?)$/i.test(rulebase);
  return zones || (generic ? "" : rulebase) || "Rulebase";
}

function relFindingFor(conflict) {
  return (state.result?.findings || []).find((finding) => {
    const relation = finding.rule_relation;
    if (relation) return relation.earlier.policy_id === conflict.earlier_policy_id && relation.later.policy_id === conflict.later_policy_id;
    return finding.id.includes(conflict.earlier_policy_id) && finding.id.includes(conflict.later_policy_id);
  });
}

// ----- the tab ------------------------------------------------------------------------

function renderRelationships() {
  state.relUi = { natQuery: "", natType: "", natUnused: false, natIssues: false, natExplainerOpen: false, natLimit: REL_LIST_CAP };
  state.netmapTrace = null;
  state.netmapTraceForm = null;
  paintRuleReview();
  paintRelationshipsPage();
}

// The Rule review tab is drawn in rulereview.js; the network map further below.

// ----- rule order ---------------------------------------------------------------------

function relOrderCounts() {
  const conflicts = state.result?.policy_conflict_summary?.conflicts || [];
  const full = conflicts.filter((item) => item.conflict_type === "full-shadow").length;
  const clash = conflicts.filter((item) => item.conflict_type === "action-conflict").length;
  return { full, clash, overlap: conflicts.length - full - clash, attention: full + clash };
}

/** A conflict's rule number; positions come from the rule itself for reviews read before conflicts carried them. */
function relConflictNumber(conflict, side, options) {
  const policy = relPolicy(conflict[`${side}_policy_id`], conflict.context_name)?.policy;
  return ruleNumber(conflict[`${side}_position`] ?? policy?.position, conflict[`${side}_sequence`], options);
}

function relConflictSentence(conflict, shared) {
  const earlier = `${relConflictNumber(conflict, "earlier")} “${conflict.earlier_policy_name}”`;
  const later = `${relConflictNumber(conflict, "later")} “${conflict.later_policy_name}”`;
  const verb = (action) => (ALLOW_ACTIONS.has(String(action).toLowerCase()) ? "allows" : "blocks");
  const traffic = [
    shared.sources.length ? `from ${shared.sources.slice(0, 2).join(", ")}${shared.sources.length > 2 ? "…" : ""}` : "",
    shared.destinations.length ? `to ${shared.destinations.slice(0, 2).join(", ")}${shared.destinations.length > 2 ? "…" : ""}` : "",
    shared.services.length ? `on ${shared.services.slice(0, 3).join(", ")}${shared.services.length > 3 ? "…" : ""}` : "",
  ].filter(Boolean).join(" ");
  if (conflict.conflict_type === "full-shadow") {
    return `Rule ${later} is never used: ${earlier} is checked first and already ${verb(conflict.earlier_action)} everything ${later} matches.`;
  }
  if (conflict.conflict_type === "action-conflict") {
    return `For traffic ${traffic}, ${earlier} ${verb(conflict.earlier_action)} it and ${later} ${verb(conflict.later_action)} it. The firewall ${verb(conflict.earlier_action)} it, because ${earlier} is checked first.`;
  }
  return `For traffic ${traffic || "they share"}, ${earlier} answers first, so ${later} is not used for that traffic. Everything else ${later} matches still reaches it.`;
}

function renderLane(conflict) {
  const earlierHit = relPolicy(conflict.earlier_policy_id, conflict.context_name);
  const laterHit = relPolicy(conflict.later_policy_id, conflict.context_name);
  const shared = {
    sources: relShared(conflict.source_overlap),
    destinations: relShared(conflict.destination_overlap),
    services: relShared(conflict.service_overlap),
  };
  const full = conflict.conflict_type === "full-shadow";
  const finding = relFindingFor(conflict);
  const pair = relLaneLabel(conflict, earlierHit?.policy);
  const side = (hit, conflictName, sequence, action, role) => {
    const policy = hit?.policy;
    return `<div class="lane-rule lane-${role}${role === "later" && full ? " is-dead" : ""}">
      <div class="lane-rule-head">
        ${rulePosChip(policy?.position, policy?.sequence ?? sequence)}
        ${relRuleButton(policy?.id || "", hit?.context?.context_name || conflict.context_name, policy?.name || conflictName)}
        ${relActionChip(policy?.action || action)}
        <span class="lane-role">${role === "earlier" ? "checked first" : full ? "never reached" : "checked later"}</span>
      </div>
      ${policy ? `<dl class="lane-fields">
        <dt>From</dt><dd>${relZoneChips(policy.source_zones)}${relChips(policy.sources, { kind: "endpoint" })}</dd>
        <dt>To</dt><dd>${relZoneChips(policy.destination_zones)}${relChips(policy.destinations, { kind: "endpoint" })}</dd>
        <dt>Service</dt><dd>${relChips(policy.services, { kind: "svc" })}</dd>
        ${relWhenRow(policy, hit?.context)}
      </dl>` : ""}
    </div>`;
  };
  return `<article class="lane-card lane-${escapeAttribute(conflict.conflict_type)}">
    <header>
      <span class="lane-pair" title="${escapeAttribute(conflict.scope)}">${escapeHtml(pair || "Rulebase")}${relContexts().length > 1 && conflict.context_name ? ` · ${escapeHtml(conflict.context_name)}` : ""}</span>
      <span class="lane-type">${escapeHtml({ "full-shadow": "Never used", "action-conflict": "Allow vs block", "partial-shadow": "Overlap" }[conflict.conflict_type] || conflict.conflict_type)}</span>
    </header>
    <p class="lane-sentence">${escapeHtml(relConflictSentence(conflict, shared))}</p>
    <div class="lane">
      ${side(earlierHit, conflict.earlier_policy_name, conflict.earlier_sequence, conflict.earlier_action, "earlier")}
      <div class="lane-shared">
        <span class="lane-arrow" aria-hidden="true">↓</span>
        <div><strong>${full ? "Takes all of the rule below" : "Takes this traffic first"}</strong>
          <div class="lane-shared-chips">${relChips(shared.sources, { limit: 3, kind: "endpoint" })}<span class="lane-to">→</span>${relChips(shared.destinations, { limit: 3, kind: "endpoint" })}<span class="lane-to">on</span>${relChips(shared.services, { limit: 4, kind: "svc" })}</div>
        </div>
      </div>
      ${side(laterHit, conflict.later_policy_name, conflict.later_sequence, conflict.later_action, "later")}
    </div>
    ${relLaneVerdict(conflict, earlierHit?.policy, laterHit?.policy)}
    ${finding ? `<footer><a class="link-button" href="#finding=${encodeURIComponent(finding.id)}">Open the finding and how to fix it →</a></footer>` : ""}
  </article>`;
}

/** "When" on a rule card: shown only for a rule with a time limit. */
function relWhenRow(policy, context) {
  const schedule = ruleSchedule(policy, context);
  if (!schedule) return "";
  return `<dt>When</dt><dd><span class="rel-when" title="The rule applies only in this time window">${schedule.ended ? '<b class="rel-when-ended">ENDED</b>' : '<b class="rel-when-limited">TIME-LIMITED</b>'}${escapeHtml(schedule.text)}</span></dd>`;
}

/** The same closing line the NAT rows carry: is there an issue, and what to do. */
function relLaneVerdict(conflict, earlier, later) {
  const first = relConflictNumber(conflict, "earlier");
  const second = relConflictNumber(conflict, "later");
  const allows = (action) => ALLOW_ACTIONS.has(String(action || "").toLowerCase());
  const sameAction = allows(conflict.earlier_action) === allows(conflict.later_action);
  const contextOf = (side) => relPolicy(conflict[`${side}_policy_id`], conflict.context_name)?.context;
  const earlierWindow = ruleSchedule(earlier, contextOf("earlier"));
  const laterWindow = ruleSchedule(later, contextOf("later"));
  let tone;
  let title;
  let text;
  if (sameAction && earlier && later && !earlierWindow && laterWindow) {
    // Time-limited access that an always-on rule above already gives: the
    // limit does nothing, and deleting the later rule would not fix that.
    tone = "risk";
    title = "Issue: time limit has no effect";
    text = `${second} limits this access to ${laterWindow.text}, but ${first} is checked first and ${allows(conflict.earlier_action) ? "allows" : "blocks"} ${conflict.conflict_type === "full-shadow" ? "the same traffic" : "part of it"} at all times${laterWindow.ended ? ", so the access did not end when the schedule did" : ""}. If it was meant to be temporary, remove it from ${first}${laterWindow.ended ? `; then delete ${second}, whose window has passed` : ""}.`;
  } else if (conflict.conflict_type === "full-shadow") {
    tone = "warn";
    title = "Issue: dead rule";
    text = sameAction
      ? `${second} can never match and changes nothing: ${first} already does the same for all of its traffic. Delete ${second} to keep the rulebase clean.`
      : `${second} was written to ${allows(conflict.later_action) ? "allow" : "block"} this traffic but never does, because ${first} decides first. If ${second} is right, move it above ${first}; if not, delete it.`;
  } else if (conflict.conflict_type === "action-conflict") {
    tone = "risk";
    title = "Issue: opposite decisions";
    text = `For the shared traffic ${first} wins and ${allows(conflict.earlier_action) ? "allows" : "blocks"} it. If ${second}'s ${allows(conflict.later_action) ? "allow" : "block"} is what was meant, move ${second} above ${first} or narrow ${first}.`;
  } else {
    const logDiffers = earlier && later && Boolean(earlier.logging_enabled) !== Boolean(later.logging_enabled);
    tone = logDiffers ? "warn" : "ok";
    title = logDiffers ? "Check: logging differs" : "No issue";
    text = logDiffers
      ? `The shared traffic is handled by ${first}, which ${earlier.logging_enabled ? "logs" : "does not log"} it, while ${second} ${later.logging_enabled ? "would" : "would not"}. Make sure that is intended.`
      : `Two rules share some traffic and ${first} answers for it. That is normal when the earlier rule is the narrower or the intended one.`;
  }
  return `<p class="rel-verdict rel-verdict-${tone}"><strong>${tone === "ok" ? "✓" : "!"} ${escapeHtml(title)}</strong> ${escapeHtml(text)}</p>`;
}

// ----- NAT ------------------------------------------------------------------------------

function relNatRows() {
  if (state.relNatRows?.result === state.result) return state.relNatRows.rows;
  const orphans = new Set(state.result?.reachability_summary?.orphan_nat_policy_ids || []);
  const rows = [];
  for (const context of relContexts()) {
    const objects = new Map((context.address_objects || []).map((item) => [item.name, item.value]));
    const groups = new Map((context.object_groups || []).map((item) => [item.name, item.members]));
    const outsideZones = new Set((context.zone_details || []).filter((zone) => /wan|internet|untrust|outside|external/i.test(`${zone.zone_type || ""} ${zone.name}`)).map((zone) => zone.name));
    const resolve = (name, depth = 0) => {
      if (!name) return [];
      if (objects.has(name)) return [objects.get(name)];
      if (groups.has(name) && depth < 4) return groups.get(name).flatMap((member) => resolve(member, depth + 1));
      return [];
    };
    const side = (text) => {
      const names = String(text || "").split(",").map((item) => item.trim()).filter((item) => item && item.toLowerCase() !== "none");
      return names.map((name) => ({ name, values: resolve(name), group: groups.has(name) }));
    };
    for (const nat of context.nat_policies || []) {
      const linkedName = String(nat.linked_policy_name || "").trim();
      const linked = linkedName && linkedName.toLowerCase() !== "none"
        ? (context.security_policies || []).find((policy) => policy.name === linkedName)
        : null;
      const kind = nat.translated_source && nat.translated_destination ? "both" : nat.translated_destination ? "destination" : nat.translated_source ? "source" : "none";
      const after = { source: side(nat.translated_source), destination: side(nat.translated_destination) };
      // A NAT rule that states no match of its own (Sophos) matches what its
      // linked firewall rule matches; show that rather than "any". The rule
      // often lists the translated address too -- that is the result, not
      // the traffic before translation, so it is left out of "before".
      const inherit = (own, fromRule, translated) => {
        if (own.length || !linked) return own;
        const result = new Set(translated.map((item) => item.name));
        const all = (fromRule || []).map((name) => ({ name, values: resolve(name), group: groups.has(name), inherited: true }));
        const original = all.filter((item) => !result.has(item.name));
        return original.length ? original : all;
      };
      const row = {
        nat, context, kind, linked, linkedName: linked ? linkedName : "",
        unused: orphans.has(nat.id),
        before: {
          source: inherit(side(nat.source), linked?.sources, after.source),
          destination: inherit(side(nat.destination), linked?.destinations, after.destination),
        },
        after,
        fromOutside: Boolean(linked && (linked.source_zones || []).some((zone) => outsideZones.has(zone) || /^any$/i.test(zone))),
      };
      row.verdict = relNatVerdict(row);
      rows.push(row);
    }
  }
  const order = { risk: 0, warn: 1, ok: 2 };
  const kindOrder = { destination: 0, both: 1, source: 2, none: 3 };
  rows.sort((a, b) => order[a.verdict.tone] - order[b.verdict.tone] || kindOrder[a.kind] - kindOrder[b.kind]);
  state.relNatRows = { result: state.result, rows };
  return rows;
}

const NAT_KIND = {
  destination: ["Publishes a server", "Traffic to a public/outside address is sent on to an inside server (destination NAT)."],
  source: ["Hides inside addresses", "Traffic leaving is given another source address, so the far side sees that instead (source NAT)."],
  both: ["Translates both sides", "Both source and destination are rewritten."],
  none: ["No translation stated", "The rule names no translated address in the export."],
};

function relNatIsAny(items) {
  return !items.length || items.some((item) => /^(any|any4|any6|all|\*|0\.0\.0\.0\/0|0\.0\.0\.0 0\.0\.0\.0)$/i.test(item.name) || item.values.some((value) => /^0\.0\.0\.0(\/0| 0\.0\.0\.0)$/.test(String(value).trim())));
}

function relNatNames(items, fallback) {
  if (!items.length || (fallback && relNatIsAny(items))) return fallback;
  const name = (item) => `${item.name}${item.values.length === 1 && item.values[0] !== item.name ? ` (${relAddress(item.values[0])})` : ""}`;
  return items.length > 2 ? `${items.slice(0, 2).map(name).join(", ")} and ${items.length - 2} more` : items.map(name).join(" and ");
}

/** One plain sentence on what the NAT does, and whether anything about it needs fixing. */
function relNatVerdict(row) {
  const { kind, linked, unused, before, after } = row;
  const src = relNatNames(before.source, "any source");
  const dst = relNatNames(before.destination, "any destination");
  const newSrc = relNatNames(after.source, "");
  const newDst = relNatNames(after.destination, "");
  const services = (linked?.services || []).filter(Boolean);
  // Without a linked rule the ports are set by whichever rule matches the
  // translated traffic -- unknown here, so not called "every port".
  const anyService = Boolean(linked) && (!services.length || services.some((item) => /^(any|all|ip)$/i.test(item)));
  const serviceText = linked ? (anyService ? "on every port" : `on ${services.slice(0, 3).join(", ")}${services.length > 3 ? ` and ${services.length - 3} more` : ""}`) : "";
  let says;
  if (kind === "source") says = `Traffic from ${src} to ${dst} leaves the firewall as ${newSrc}. The far side sees ${newSrc}, not the real address.`;
  else if (kind === "destination") says = `Traffic from ${src} addressed to ${dst} is redirected to ${newDst}${serviceText ? ` ${serviceText}` : ""}.`;
  else if (kind === "both") says = `Traffic from ${src} to ${dst} is rewritten: the source becomes ${newSrc} and the destination becomes ${newDst}.`;
  else says = "The export names no translated address for this NAT rule, so what it changes cannot be read from the configuration.";

  if (linked?.disabled) return { says, tone: "warn", title: "Issue: tied to a disabled rule", text: `Its rule ${linked.name} is disabled, so this NAT never applies. Remove it, or enable the rule if the traffic is still needed.` };
  if (linked && /deny|drop|reject|block/i.test(linked.action || "")) return { says, tone: "warn", title: "Issue: tied to a block rule", text: `Its rule ${linked.name} blocks the traffic, so this NAT never applies. Remove it or link it to the right rule.` };
  if (unused) return { says, tone: "warn", title: "Issue: no matching rule found", text: "No firewall rule in this export matches this NAT's addresses. If none does on the device either, the NAT does nothing: check its hit count, then remove it or tie it to the rule it was meant for." };
  if (kind === "none") return { says, tone: "warn", title: "Check on the device", text: "Open this NAT on the device and confirm what it translates; the export does not say." };
  if (kind === "destination" || kind === "both") {
    const openSource = relNatIsAny(before.source);
    if (openSource && anyService) return { says, tone: "risk", title: "Issue: server open to anyone on every port", text: `Any source can reach ${newDst} on every port${row.fromOutside ? ", including the internet" : ""}. Limit the rule's source to the addresses that need it and its service to the ports the server uses.` };
    if (openSource) return { says, tone: row.fromOutside ? "risk" : "warn", title: `Issue: server open to any source${row.fromOutside ? " on the internet" : ""}`, text: `Anyone can reach ${newDst} ${serviceText}. If only known partners or sites use it, limit the rule's source to their addresses.` };
    if (anyService) return { says, tone: "warn", title: "Issue: every port published", text: `Only ${src} can reach it, but on every port. Limit the rule's service to the ports the server uses.` };
    if (!linked) return { says, tone: "ok", title: "No issue", text: `Limited to ${src}. The ports are decided by the firewall rule that matches the translated traffic; check that rule allows only what the server needs.` };
    return { says, tone: "ok", title: "No issue", text: `Reachable only from ${src} ${serviceText}. Fine, if the server is meant to be reachable from there.` };
  }
  return { says, tone: "ok", title: "No issue", text: "Normal address hiding. Nothing is opened to the outside by this NAT; it only changes the address the far side sees." };
}

function relNatChip(item) {
  const values = item.values.map(relAddress);
  const kind = item.group ? "group" : (values.length === 1 ? addressKind(values[0]) : null) || endpointKind(item.name) || "obj";
  const tag = entityTag(kind, item.name, { title: `${ENTITY_KINDS[kind].meaning}: ${item.name}` });
  if (values.length <= 1) {
    return `<span class="rel-chip" title="${escapeAttribute(values[0] || item.name)}">${tag}${values.length && values[0] !== item.name ? `<small>${escapeHtml(values[0])}</small>` : ""}</span>`;
  }
  return `<details class="rel-chip rel-chip-group"><summary title="Show the ${values.length} addresses">${tag}<small>${item.group ? "group · " : ""}${values.length} addresses ▾</small></summary><ul>${values.map((value) => `<li>${escapeHtml(value)}</li>`).join("")}</ul></details>`;
}

function relNatSide(items, fallback) {
  if (!items.length) return `<span class="rel-chip is-any">${escapeHtml(fallback)}</span>`;
  return items.slice(0, 3).map(relNatChip).join("") + (items.length > 3 ? `<span class="rel-chip is-more" title="${escapeAttribute(items.slice(3).map((item) => item.name).join(", "))}">+${items.length - 3} more</span>` : "");
}

function renderNatJourney(row) {
  const { nat, kind, linked, context, verdict } = row;
  const changedSource = row.after.source.length > 0;
  const changedDestination = row.after.destination.length > 0;
  const part = (items, fallback, changed) => `<div class="nat-part ${changed ? "is-changed" : "is-same"}">${relNatSide(items, fallback)}${changed ? '<em class="nat-flag">changed</em>' : '<em class="nat-flag">unchanged</em>'}</div>`;
  return `<article class="nat-journey tone-${verdict.tone}${row.unused ? " is-unused" : ""}">
    <header class="nat-head">
      ${entityTag("nat", nat.name, { title: `${NAT_KIND[kind][1]} NAT rule: ${nat.name}` })}
      <span class="nat-kind" title="${escapeAttribute(NAT_KIND[kind][1])}">${escapeHtml(NAT_KIND[kind][0])}</span>
      ${relContexts().length > 1 && context.context_name ? `<span class="muted-text">${entityTag("context", context.context_name)}</span>` : ""}
      <span class="nat-verdict nat-verdict-${verdict.tone}">${verdict.tone === "ok" ? "✓" : "!"} ${escapeHtml(verdict.title)}</span>
    </header>
    <p class="nat-says">${escapeHtml(verdict.says)}</p>
    <div class="nat-flow">
      <div class="nat-step">
        <small>Before${(row.before.source[0]?.inherited || row.before.destination[0]?.inherited) ? " · taken from its rule" : ""}</small>
        <div class="nat-part">${relNatSide(row.before.source, "any source")}</div>
        <span class="lane-to">→</span>
        <div class="nat-part">${relNatSide(row.before.destination, "any destination")}</div>
      </div>
      <div class="nat-arrow" aria-hidden="true">➜</div>
      <div class="nat-step">
        <small>After this NAT</small>
        ${part(changedSource ? row.after.source : row.before.source, "any source", changedSource)}
        <span class="lane-to">→</span>
        ${part(changedDestination ? row.after.destination : row.before.destination, "any destination", changedDestination)}
      </div>
      <div class="nat-arrow" aria-hidden="true">➜</div>
      <div class="nat-step nat-allowed">
        <small>Let through by</small>
        ${linked
          ? relRuleButton(linked.id, context.context_name, relRuleRef(linked))
          : row.unused
            ? '<span class="nat-warning">No matching firewall rule found</span>'
            : '<span class="muted-text">the rule that matches the translated traffic</span>'}
      </div>
    </div>
    <p class="nat-advice nat-advice-${verdict.tone}">${escapeHtml(verdict.text)}</p>
  </article>`;
}

function renderNatView() {
  const rows = relNatRows();
  if (!rows.length) {
    return '<div class="relationship-empty"><strong>No NAT rules in this export</strong><p>Addresses pass through the firewall unchanged.</p></div>';
  }
  const ui = state.relUi;
  const query = (ui.natQuery || "").trim().toLowerCase();
  const shown = rows.filter((row) =>
    (!ui.natType || row.kind === ui.natType) &&
    (!ui.natUnused || row.unused) &&
    (!ui.natIssues || row.verdict.tone !== "ok") &&
    (!query || JSON.stringify([row.nat, row.linkedName, row.verdict.says]).toLowerCase().includes(query))
  );
  const count = (kind) => rows.filter((row) => row.kind === kind).length;
  const unused = rows.filter((row) => row.unused).length;
  const issues = rows.filter((row) => row.verdict.tone !== "ok").length;
  const risky = rows.filter((row) => row.verdict.tone === "risk").length;
  const routeGaps = (state.result?.reachability_summary?.status_counts || {}).partial || 0;
  return `
    <details class="nat-explainer"${ui.natExplainerOpen ? " open" : ""} data-rel-nat-explainer>
      <summary>What is NAT and why does it matter?</summary>
      <p><strong>NAT (address translation)</strong> changes an address as traffic passes the firewall. There are two kinds:</p>
      <ul>
        <li><strong>${NAT_KIND.destination[0]}</strong> (destination NAT): outside users reach an inside server through another address. This is how servers are exposed, so these rows matter most. Check who can reach them and on which ports.</li>
        <li><strong>${NAT_KIND.source[0]}</strong> (source NAT): inside machines appear as another address when they go out. The far side never sees the real address. This is normal and opens nothing.</li>
      </ul>
      <p>Each row says in one sentence what the NAT does and then whether there is an issue. Rows with an issue come first.</p>
    </details>
    <div class="rel-tiles">
      <div class="rel-tile ${issues ? (risky ? "tone-red" : "tone-amber") : ""}" data-rel-nat-issues><strong>${issues}</strong><span>Need a look</span><small>${risky ? `${risky} open a server widely` : "none open a server widely"}</small></div>
      <div class="rel-tile" data-rel-nat-type="destination"><strong>${count("destination")}</strong><span>${NAT_KIND.destination[0]}</span><small>destination NAT</small></div>
      <div class="rel-tile" data-rel-nat-type="source"><strong>${count("source")}</strong><span>${NAT_KIND.source[0]}</span><small>source NAT · normally fine</small></div>
      ${count("both") ? `<div class="rel-tile" data-rel-nat-type="both"><strong>${count("both")}</strong><span>${NAT_KIND.both[0]}</span><small>twice NAT</small></div>` : ""}
      <div class="rel-tile ${unused ? "tone-amber" : ""}" data-rel-nat-unused><strong>${unused}</strong><span>No matching rule found</span><small>possible clean-up</small></div>
    </div>
    <div class="rel-toolbar">
      <input type="search" class="dash-search" placeholder="Search NAT rule, object or address…" value="${escapeAttribute(ui.natQuery)}" data-rel-nat-search aria-label="Search NAT rules">
      <select data-rel-nat-filter aria-label="NAT type">
        <option value="">All types</option>
        ${Object.entries(NAT_KIND).filter(([kind]) => count(kind)).map(([kind, [label]]) => `<option value="${kind}"${ui.natType === kind ? " selected" : ""}>${escapeHtml(label)}</option>`).join("")}
      </select>
      <label class="rel-check"><input type="checkbox" data-rel-nat-issues-toggle${ui.natIssues ? " checked" : ""}> Only rows with an issue</label>
      <label class="rel-check"><input type="checkbox" data-rel-nat-unused-toggle${ui.natUnused ? " checked" : ""}> Only NAT with no matching rule</label>
      <span class="dash-count">${shown.length} of ${rows.length}</span>
    </div>
    <div class="nat-list">${shown.slice(0, ui.natLimit).map(renderNatJourney).join("") || '<p class="muted-text rel-empty-line">Nothing matches.</p>'}</div>
    ${shown.length > ui.natLimit ? `<button type="button" class="secondary-action dash-more" data-rel-nat-more>Show ${Math.min(REL_LIST_CAP, shown.length - ui.natLimit)} more</button>` : ""}
    ${routeGaps ? `<p class="rel-footnote">${escapeHtml(routeGaps)} allow rules send traffic to a destination with no confirmed route; they are listed under finding <button type="button" class="link-button" data-rel-find="FRR-REACH-001">FRR-REACH-001</button>.</p>` : ""}`;
}

// ----- packet trace -----------------------------------------------------------------------

function relTraceExamples() {
  // A few real flows from the rulebase, so the form never starts blank.
  const examples = [];
  const host = (values) => (values || []).map(relAddress).find((value) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(value).trim()));
  for (const policy of (state.result?.object_expansion?.policies || [])) {
    const src = host((policy.sources || []).map((item) => item.value));
    const dst = host((policy.destinations || []).map((item) => item.value));
    const svc = (policy.services || []).map((item) => item.value).find((value) => /^(tcp|udp)\/\d+$/i.test(value));
    if (src && dst && svc) {
      const [protocol, port] = svc.toLowerCase().split("/");
      examples.push({ src: src.replace("/32", ""), dst: dst.replace("/32", ""), protocol, port, label: policy.policy_name });
    }
    if (examples.length >= 3) break;
  }
  return examples;
}

function renderTraceRule(rule, context) {
  const findings = (rule.finding_ids || []).map((id) => findingById(id)).filter(Boolean);
  return `<div class="trace-rule">
    <div class="lane-rule-head">
      ${rulePosChip(rule.position, rule.sequence)}
      ${relRuleButton(rule.policy_id, context, rule.name)}
      ${relActionChip(rule.action)}
      ${rule.source_zones?.length || rule.destination_zones?.length ? `<span class="lane-role">${escapeHtml(`${rule.source_zones.join(", ") || "any"} → ${rule.destination_zones.join(", ") || "any"}`)}</span>` : ""}
    </div>
    <dl class="lane-fields">
      <dt>From</dt><dd>${relZoneChips(rule.source_zones)}${relChips(rule.sources, { kind: "endpoint" })}</dd>
      <dt>To</dt><dd>${relZoneChips(rule.destination_zones)}${relChips(rule.destinations, { kind: "endpoint" })}</dd>
      <dt>Service</dt><dd>${relChips(rule.services, { kind: "svc" })}</dd>
      ${rule.condition ? `<dt>Why unsure</dt><dd class="trace-condition">${escapeHtml(rule.condition)}</dd>` : ""}
    </dl>
    ${findings.length ? `<p class="trace-findings">Findings on this rule: ${findings.slice(0, 4).map((f) => `<a class="link-button" href="#finding=${encodeURIComponent(f.id)}">${escapeHtml(f.risk?.band ? `${f.risk.band} · ` : "")}${escapeHtml(f.title.split(":")[0])}</a>`).join(" · ")}</p>` : ""}
  </div>`;
}

function renderTraceResult(trace) {
  if (trace.verdict === "invalid") return `<p class="error-text">${escapeHtml(trace.summary)}</p>`;
  // On FortiGate and ASA the interface is what the rules name; show it as the
  // place when the platform has no separate zone.
  const hop = (h) => {
    const place = h.zone ? entityTag("zone", h.zone) : h.interface ? entityTag("iface", h.interface) : "not placed";
    const extra = h.zone && h.interface && h.interface !== h.zone ? ` ${entityTag("iface", h.interface)}` : "";
    return `${place}${extra}<small>${escapeHtml(h.basis || "")}</small>`;
  };
  const icon = { allowed: "✔", denied: "✖", "no-match": "✖", depends: "?" }[trace.verdict] || "?";
  const nat = trace.nat
    ? `${entityTag("nat", trace.nat.name)} — ${escapeHtml(NAT_KIND[trace.nat.kind]?.[0] || trace.nat.kind)}${trace.nat.translated_source ? `; source becomes <code>${escapeHtml(trace.nat.translated_source)}</code>` : ""}${trace.nat.translated_destination ? `; destination becomes <code>${escapeHtml(trace.nat.translated_destination)}</code>` : ""}`
    : "No NAT rule applies to this packet.";
  return `
    <div class="trace-verdict verdict-${escapeAttribute(trace.verdict)}"><span class="trace-icon">${icon}</span><div><strong>${escapeHtml(trace.summary)}</strong><small class="trace-endpoints">${endpointTag(trace.source)} → ${endpointTag(trace.destination)} · ${entityTag("svc", trace.service)}${trace.contexts.length > 1 ? ` · ${entityTag("context", trace.context)}` : ""}</small></div></div>
    <ol class="trace-steps">
      <li><span class="trace-step-label">Arrives from</span><div>${endpointTag(trace.source)} in ${hop(trace.ingress)}</div></li>
      <li><span class="trace-step-label">Rules checked</span><div>${escapeHtml(trace.rules_checked)} rules with fitting zones, top to bottom${trace.matched ? " — the first that matches decides:" : " — none matched for certain."}
        ${trace.matched ? renderTraceRule(trace.matched, trace.context) : ""}</div></li>
      <li><span class="trace-step-label">NAT</span><div>${nat}</div></li>
      <li><span class="trace-step-label">Leaves towards</span><div>${endpointTag(trace.destination)} through ${hop(trace.egress)}</div></li>
    </ol>
    ${trace.conditional.length ? `<section class="trace-extra"><h4>Also check — earlier rules that might match first</h4>${trace.conditional.map((rule) => renderTraceRule(rule, trace.context)).join("")}</section>` : ""}
    ${trace.never_reached.length ? `<section class="trace-extra"><h4>Never reached for this packet — later rules that also match</h4><p class="muted-text">These rules match the same traffic but come after the deciding rule, so they are not used for it.</p>${trace.never_reached.map((rule) => renderTraceRule(rule, trace.context)).join("")}</section>` : ""}
    <ul class="trace-notes">${trace.notes.map((note) => `<li>${escapeHtml(note)}</li>`).join("")}</ul>`;
}

// ----- rule details (what used to be the object-expansion list) -------------------------

/** Whether a finding id names this rule. A FortiGate rule id holds a colon
 * ("FGT-EDGE:policy-10"), so splitting the finding id on colons never found it. */
function findingIsAboutRule(findingId, policyId) {
  return `:${findingId}:`.includes(`:${policyId}:`);
}

function openRuleDetails(policyId, contextName) {
  const hit = relPolicy(policyId, contextName);
  if (!hit) return;
  const { policy, context } = hit;
  const expansion = (state.result?.object_expansion?.policies || []).find((item) => item.policy_id === policyId && (!item.context_name || !contextName || item.context_name === contextName))
    || (state.result?.object_expansion?.policies || []).find((item) => item.policy_id === policyId);
  const resolved = (title, items) => {
    if (!items?.length) return "";
    return `<div class="rule-detail-col"><h5>${escapeHtml(title)}</h5><ul>${items.slice(0, 40).map((item) => `<li><code>${escapeHtml(item.value)}</code>${
      (item.provenance || []).length ? `<small>${escapeHtml(item.provenance.join(" › "))}</small>` : ""
    }</li>`).join("")}${items.length > 40 ? `<li class="muted-text">and ${items.length - 40} more</li>` : ""}</ul></div>`;
  };
  const findings = (state.result?.findings || []).filter((finding) => findingIsAboutRule(finding.id, policy.id) && (!finding.context_name || finding.context_name === (context.context_name || finding.context_name)));
  document.querySelector(".rule-dialog-backdrop")?.remove();
  document.body.insertAdjacentHTML("beforeend", `
    <div class="rule-dialog-backdrop" data-rule-dialog-close>
      <section class="rule-dialog" role="dialog" aria-modal="true" aria-label="Rule ${escapeAttribute(policy.name)}">
        <header>
          <div><p class="eyebrow">Rule · ${escapeHtml(`${policy.source_zones.join(", ") || "any"} → ${policy.destination_zones.join(", ") || "any"}`)}${relContexts().length > 1 && context.context_name ? ` · ${escapeHtml(context.context_name)}` : ""}</p>
          <h3>${rulePosChip(policy.position, policy.sequence)} ${escapeHtml(policy.name)} ${relActionChip(policy.action)}${policy.disabled ? ' <span class="dash-tag">disabled</span>' : ""}</h3></div>
          <button type="button" class="panel-close" data-rule-dialog-close aria-label="Close">✕</button>
        </header>
        <dl class="lane-fields">
          <dt>From</dt><dd>${relZoneChips(policy.source_zones)}${relChips(policy.sources, { limit: 8, kind: "endpoint" })}</dd>
          <dt>To</dt><dd>${relZoneChips(policy.destination_zones)}${relChips(policy.destinations, { limit: 8, kind: "endpoint" })}</dd>
          <dt>Service</dt><dd>${relChips(policy.services, { limit: 8, kind: "svc" })}</dd>
          ${relWhenRow(policy, context)}
          <dt>Logging</dt><dd>${policy.logging_observable === false ? "not stated in the export" : policy.logging_enabled ? "on" : "off"}</dd>
          ${(policy.matched_identities || []).length ? `<dt>Users</dt><dd>${relChips(policy.matched_identities)}</dd>` : ""}
          ${(policy.applications || []).length ? `<dt>Applications</dt><dd>${relChips(policy.applications)}</dd>` : ""}
        </dl>
        ${expansion ? `<h4 class="rule-detail-title">What the objects resolve to</h4><div class="rule-detail-grid">${resolved("Sources", expansion.sources)}${resolved("Destinations", expansion.destinations)}${resolved("Services", expansion.services)}</div>
          ${(expansion.diagnostics || []).length ? `<p class="nat-warning">${escapeHtml(expansion.diagnostics.join(" · "))}</p>` : ""}` : ""}
        ${findings.length ? `<h4 class="rule-detail-title">Findings on this rule</h4><ul class="rule-detail-findings">${findings.map((f) => `<li><a class="link-button" href="#finding=${encodeURIComponent(f.id)}" data-rule-dialog-close>${escapeHtml(f.risk?.band ? `${f.risk.band} · ` : "")}${escapeHtml(f.title)}</a></li>`).join("")}</ul>` : '<p class="muted-text">No finding was raised on this rule.</p>'}
      </section>
    </div>`);
}
