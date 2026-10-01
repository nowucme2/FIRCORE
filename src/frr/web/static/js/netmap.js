// Network map.
// Classic script sharing one global scope with the others; loaded before app.js (see index.html).

// ---- Network map ------------------------------------------------------------
// Drawn from result.topology, which the server builds from the export alone:
// the device in the centre, its segments around it (internet-facing at the
// top, internal at the bottom), next-hop routers beyond the segment that
// reaches them, the internet beyond those, and VPN peers to the right.

const NETMAP_EXPOSURE_RANK = { internet: 0, untrusted: 1, unclassified: 2, internal: 3 };

const NETMAP_EXPOSURE_LABEL = {
  internet: "Internet-facing",
  untrusted: "Untrusted",
  internal: "Internal",
  unclassified: "Not typed in export",
};

const NETMAP_BAND_RANK = { P1: 0, P2: 1, P3: 2, P4: 3 };

const NETMAP_LIST_CAP = 40;

// A map with this many drawable flows or fewer shows them all; past it, a line
// is drawn only for the zone or flow the reader picks. Forty P1 arrows on one
// firewall were a tangle nobody could follow, and touching one lit another.
const NETMAP_SMALL_FLOWS = 10;

const netmapFlowKey = (source, target) => `${source}|${target}`;

/**
 * One line per pair of zones. A→B and B→A were two curves drawn on top of each
 * other, so a touch could never tell them apart; now they are one line with an
 * arrowhead at each end, and the panel shows both directions. The line is
 * oriented out of the selected zone, and its colour is the worse of the two.
 */
function netmapMergePairs(flows, selected = null) {
  const pairs = new Map();
  flows.forEach((flow) => {
    const pair = [flow.source, flow.target].sort().join("|");
    const entry = pairs.get(pair);
    if (!entry) pairs.set(pair, { ...flow, reverse: null });
    else entry.reverse = flow;
  });
  return [...pairs.values()].map((entry) => {
    if (!entry.reverse) return entry;
    let [a, b] = [entry, entry.reverse];
    if (selected ? b.source === selected : b.rule_count > a.rule_count) [a, b] = [b, a];
    const band = [a.top_band, b.top_band].filter(Boolean).sort((x, y) => NETMAP_BAND_RANK[x] - NETMAP_BAND_RANK[y])[0] || null;
    return { ...a, reverse: { ...b, reverse: null }, top_band: band, rule_count: a.rule_count + b.rule_count, finding_count: a.finding_count + b.finding_count };
  });
}

/**
 * The drawn line nearest a pointer, within a few screen pixels.
 *
 * Picking by what is drawn on top lit a neighbouring line wherever lines ran
 * close or crossed; the nearest line is the one the reader is pointing at.
 * Points along each line are sampled once per paint, in map units.
 */
const netmapLineSamples = new WeakMap();

function netmapNearestFlow(svg, clientX, clientY, maxPixels = 12) {
  let samples = netmapLineSamples.get(svg);
  if (!samples) {
    samples = [...svg.querySelectorAll(".netmap-flow-g")].map((group) => {
      const path = group.querySelector(".netmap-flow");
      const length = path.getTotalLength();
      const steps = Math.max(12, Math.ceil(length / 6));
      const points = [];
      for (let i = 0; i <= steps; i += 1) points.push(path.getPointAtLength((length * i) / steps));
      return { group, points };
    });
    netmapLineSamples.set(svg, samples);
  }
  const matrix = svg.getScreenCTM();
  if (!matrix || !samples.length) return null;
  const point = new DOMPoint(clientX, clientY).matrixTransform(matrix.inverse());
  const limit = maxPixels / matrix.a;
  let best = null;
  let bestDistance = limit;
  samples.forEach(({ group, points }) => {
    for (const q of points) {
      const distance = Math.hypot(q.x - point.x, q.y - point.y);
      if (distance < bestDistance) {
        bestDistance = distance;
        best = group;
      }
    }
  });
  return best;
}

/**
 * Bring the picked item, and every zone it has traffic with, into view, clear
 * of the details panel that opens over the right of the map -- moving as
 * little as possible.
 *
 * Nothing moves when they are already visible; otherwise the map slides just
 * far enough, and zooms out only when they cannot fit. It never zooms in: a
 * zone with no partner fitted tightly filled the screen, and re-centring on a
 * clicked VPN box pushed the firewall off a small map.
 */
function netmapFocus(ids) {
  const map = netmapVisible(netmapCurrent());
  if (!map) return;
  const pos = netmapLayout(map);
  const picked = [...new Set(ids)].map((id) => pos.get(id)).filter(Boolean);
  if (!picked.length) return;
  const box = (list) => ({
    minX: Math.min(...list.map((p) => p.x)) - 130,
    maxX: Math.max(...list.map((p) => p.x)) + 130,
    minY: Math.min(...list.map((p) => p.y)) - 70,
    maxY: Math.max(...list.map((p) => p.y)) + 70,
  });
  const svg = elements.netmapCard?.querySelector(".netmap-svg");
  const sw = svg?.clientWidth || 1000;
  const sh = svg?.clientHeight || 600;
  const current = state.netmapView || netmapFit(pos);
  // The SVG keeps its aspect ("meet"): the area on screen is the view grown to
  // the canvas shape, centred on it. Work in that real visible area.
  let scale = Math.max(current.w / sw, current.h / sh);
  let vw = sw * scale;
  let vh = sh * scale;
  let vx = current.x - (vw - current.w) / 2;
  let vy = current.y - (vh - current.h) / 2;
  const panelPixels = Math.min(sw * 0.65, netmapDetailsWidth() + 24);
  let freeW = vw - panelPixels * scale;
  // A small map that fits beside the panel at this zoom moves whole, so no box
  // is left under the panel where it cannot be clicked next.
  const whole = box([...pos.values()]);
  // On a narrow screen that may take a little zooming out; past 1.75x the
  // boxes get too small to read, so a large map just slides to the pick.
  const fitsWhole = Math.max((whole.maxX - whole.minX) / freeW, (whole.maxY - whole.minY) / vh) <= 1.75;
  const { minX, maxX, minY, maxY } = fitsWhole ? whole : box(picked);
  const zoomOut = Math.max(1, (maxX - minX) / freeW, (maxY - minY) / vh);
  if (zoomOut > 1) {
    scale *= zoomOut;
    vw = sw * scale;
    vh = sh * scale;
    freeW = vw - panelPixels * scale;
    vx = (minX + maxX) / 2 - freeW / 2;
    vy = (minY + maxY) / 2 - vh / 2;
  } else {
    const dx = minX < vx ? minX - vx : maxX > vx + freeW ? maxX - (vx + freeW) : 0;
    const dy = minY < vy ? minY - vy : maxY > vy + vh ? maxY - (vy + vh) : 0;
    if (!dx && !dy) return;
    vx += dx;
    vy += dy;
  }
  state.netmapView = { x: vx, y: vy, w: vw, h: vh };
}

/** The zones a zone has traffic lines with, itself included. */
function netmapPartners(id) {
  const map = netmapVisible(netmapCurrent());
  const partners = [id];
  (map?.flows || []).filter(netmapDrawable).forEach((flow) => {
    if (flow.source === id) partners.push(flow.target);
    if (flow.target === id) partners.push(flow.source);
  });
  return partners;
}

/** Flows that can be drawn as a line: two different, named segments. */
function netmapDrawable(flow) {
  return flow.source !== "seg:any" && flow.target !== "seg:any" && flow.source !== flow.target;
}

function renderNetworkMap(topology) {
  state.netmapData = topology || null;
  state.netmapSelected = null;
  state.netmapFlow = null;
  state.netmapView = null;
  const maps = topology?.contexts || [];
  // Open on the context with the most to show, not an empty root VDOM.
  state.netmapContext = maps.length
    ? maps.reduce((best, map, index) => (map.nodes.length > maps[best].nodes.length ? index : best), 0)
    : 0;
  paintNetworkMap();
}

function netmapCurrent() {
  const maps = state.netmapData?.contexts || [];
  return maps[state.netmapContext] || null;
}

/** A term with its meaning on hover (and on focus, for keyboards). */
function netmapTerm(text, meaning) {
  return `<span class="term" tabindex="0" title="${escapeAttribute(meaning)}">${escapeHtml(text)}</span>`;
}

function netmapTrunc(text, length) {
  const value = String(text ?? "");
  return value.length > length ? `${value.slice(0, length - 1)}…` : value;
}

function netmapLayout(map) {
  const pos = new Map();
  pos.set("device", { x: 0, y: 0 });
  const segments = map.nodes
    .filter((node) => node.kind === "segment")
    .sort(
      (a, b) =>
        (NETMAP_EXPOSURE_RANK[a.exposure] ?? 2) - (NETMAP_EXPOSURE_RANK[b.exposure] ?? 2) || a.label.localeCompare(b.label)
    );
  const count = segments.length;
  // Past a dozen segments one ring is too crowded to read; alternate two.
  const stagger = count > 14;
  // Never closer than the firewall box (sized to its name) plus a segment box.
  const deviceHalf = netmapDeviceHalf(map.nodes.find((node) => node.id === "device"), map);
  // 215 per box: a 172-wide box plus its badge and a clear gap to the next.
  const inner = Math.max(deviceHalf + 86 + 60, (count * (stagger ? 130 : 215)) / (2 * Math.PI));
  const ring = stagger ? inner + 100 : inner;
  const step = count ? (2 * Math.PI) / count : 0;
  const angleOf = new Map();
  // A little flatter than a circle: the canvas is wider than tall, but not by much.
  const place = (angle, radius) => ({ x: Math.cos(angle) * radius, y: Math.sin(angle) * radius * 0.84 });
  // Most exposed at the top, then outwards down both sides, so the internal
  // segments meet at the bottom: top, right, left, right, left ...
  segments.forEach((node, index) => {
    const offset = Math.ceil(index / 2) * (index % 2 ? 1 : -1);
    const angle = -Math.PI / 2 + offset * step;
    angleOf.set(node.id, angle);
    // Stagger by position on the ring, so neighbours alternate inner/outer.
    const slot = (((offset % count) + count) % count);
    pos.set(node.id, place(angle, stagger && slot % 2 ? inner + 100 : inner));
  });

  const parentOf = new Map();
  // Routers, and tunnel peers, sit outward from the segment that reaches them.
  map.links
    .filter((link) => link.kind === "route" || (link.kind === "vpn" && link.source !== "device"))
    .forEach((link) => parentOf.set(link.target, link.source));
  const children = new Map();
  parentOf.forEach((parent, router) => {
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(router);
  });
  children.forEach((routers, parent) => {
    const base = parent === "device" ? Math.PI / 2 : angleOf.get(parent) ?? Math.PI / 2;
    const spread = Math.min(0.26, 1.6 / routers.length);
    routers.forEach((id, index) => {
      const angle = base + (index - (routers.length - 1) / 2) * spread;
      // Far enough out to clear the segment box (half-width 86) and their own label.
      pos.set(id, place(angle, ring + 215 + (index % 2) * 70));
    });
  });

  // Routers fanned out from neighbouring segments can land on each other;
  // push overlapping ones apart until their labels clear.
  const routerIds = [...parentOf.keys()];
  for (let pass = 0; pass < 40; pass += 1) {
    let moved = false;
    for (let i = 0; i < routerIds.length; i += 1) {
      for (let j = i + 1; j < routerIds.length; j += 1) {
        const a = pos.get(routerIds[i]);
        const b = pos.get(routerIds[j]);
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const distance = Math.hypot(dx, dy) || 1;
        if (distance >= 115) continue;
        const push = (115 - distance) / 2;
        a.x -= (dx / distance) * push;
        a.y -= (dy / distance) * push;
        b.x += (dx / distance) * push;
        b.y += (dy / distance) * push;
        moved = true;
      }
    }
    if (!moved) break;
  }

  const points = [...pos.values()];
  const minY = Math.min(...points.map((p) => p.y));
  const maxX = Math.max(...points.map((p) => Math.abs(p.x)));
  if (map.nodes.some((node) => node.id === "internet")) pos.set("internet", { x: 0, y: minY - 140 });
  map.nodes
    .filter((node) => node.kind === "vpn" && !parentOf.has(node.id))
    .forEach((node, index) => pos.set(node.id, { x: maxX + 230, y: minY + index * 74 }));
  return pos;
}

function netmapBandFor(map, id) {
  let band = null;
  let findings = 0;
  for (const flow of map.flows) {
    if (flow.source !== id && flow.target !== id) continue;
    findings += flow.finding_count;
    if (flow.top_band && (band === null || NETMAP_BAND_RANK[flow.top_band] < NETMAP_BAND_RANK[band])) band = flow.top_band;
  }
  return { band, findings };
}

/** The selected element and everything linked to it; the rest is dimmed (focus mode). */
function netmapRelated(map) {
  if (state.netmapFlow) {
    const [source, target] = state.netmapFlow.split("|");
    return new Set(["device", source, target]);
  }
  const id = state.netmapSelected;
  if (!id) return null;
  const related = new Set([id]);
  map.links.forEach((link) => {
    if (link.source === id) related.add(link.target);
    if (link.target === id) related.add(link.source);
  });
  map.flows.forEach((flow) => {
    if (flow.source === id) related.add(flow.target);
    if (flow.target === id) related.add(flow.source);
  });
  return related;
}

function netmapNodeSvg(node, point, map, related = null, positions = null) {
  const selected = (state.netmapSelected === node.id ? " is-selected" : "") + (related && !related.has(node.id) ? " is-dim" : "");
  const title = `<title>${escapeHtml(node.label)}${node.sublabel ? ` — ${escapeHtml(node.sublabel)}` : ""}</title>`;
  const open = `<g class="netmap-node netmap-${escapeAttribute(node.kind)} exp-${escapeAttribute(node.exposure || "none")}${selected}" data-netmap-node="${escapeAttribute(node.id)}" transform="translate(${point.x.toFixed(1)},${point.y.toFixed(1)})" tabindex="0">${title}`;
  if (node.kind === "device") {
    // The instance the map is of, named the way the platform names it:
    // "VDOM VPN", "VSYS vsys1", "CONTEXT admin".
    const { label, instance } = netmapDeviceLines(node, map);
    // Wide enough for both lines: a firewall is known by its hostname and model.
    const half = netmapDeviceHalf(node, map);
    const left = -half + NETMAP_DEVICE_TEXT_X;
    const room = half * 2 - NETMAP_DEVICE_TEXT_X - NETMAP_DEVICE_PAD;
    return `${open}<rect x="${-half}" y="-34" width="${half * 2}" height="68" rx="10" class="netmap-shape"/>
      <g class="netmap-glyph" transform="translate(${-half + 16},-12)"><rect width="26" height="24" rx="3"/><path d="M0 8h26M0 16h26M9 0v8M18 8v8M9 16v8"/></g>
      ${netmapTagSvg(entityTagLabel(deviceKindOf(state.result?.vendor, state.result?.device_kind)), left, -24, "device")}
      <text x="${left}" y="4" class="netmap-label">${escapeHtml(netmapFitText(label, room, "netmap-label"))}</text>
      <text x="${left}" y="22" class="netmap-sub">${escapeHtml(netmapFitText(instance, room, "netmap-sub"))}</text></g>`;
  }
  if (node.kind === "segment") {
    const { band } = netmapBandFor(map, node.id);
    const badge = band ? `<g class="netmap-badge band-${escapeAttribute(band)}" transform="translate(80,-31)"><rect x="-15" y="-9" width="30" height="18" rx="9"/><text y="4">${escapeHtml(band)}</text></g>` : "";
    const isInterface = (node.interfaces || []).some((item) => item.name === node.label);
    return `${open}<rect x="-86" y="-26" width="172" height="52" rx="8" class="netmap-shape"/>
      <rect x="-86" y="-26" width="5" height="52" rx="2" class="netmap-accent"/>
      ${netmapTagSvg(isInterface ? "IF" : "ZONE", -72, -18, "zone")}
      <text x="${isInterface ? -50 : -34}" y="-6" class="netmap-label${node.label.length > (isInterface ? 15 : 13) ? " netmap-label-long" : ""}">${escapeHtml(netmapTrunc(node.label, isInterface ? 17 : 15))}</text>
      <text x="-72" y="15" class="netmap-sub">${escapeHtml(netmapTrunc(node.sublabel, 24))}</text>${badge}</g>`;
  }
  if (node.kind === "router") {
    const glyph = `<circle r="21" class="netmap-shape"/>
      <path class="netmap-glyph-line" d="M-10 0h20M0 -10v20M6 -4l4 4-4 4M-6 -4l-4 4 4 4M-4 -6l4 -4 4 4M-4 6l4 4 4 -4"/>`;
    // A line arriving from above or below would run through a label under
    // the circle (and the default route leaves upwards): put it beside.
    const link = map.links.find((item) => item.target === node.id && item.kind === "route");
    const parent = link && positions?.get(link.source);
    const vertical = parent && Math.abs(point.y - parent.y) > Math.abs(point.x - parent.x) * 0.8;
    if (vertical) {
      return `${open}${glyph}
        ${netmapTagSvg("ROUTER", 28, -24, "router")}
        <text x="28" y="4" class="netmap-label">${escapeHtml(netmapTrunc(node.label, 18))}</text>
        <text x="28" y="20" class="netmap-sub">${escapeHtml(netmapTrunc(node.sublabel || "", 26))}</text></g>`;
    }
    return `${open}${glyph}
      ${netmapTagSvg("ROUTER", -(6 * 6.2 + 8) / 2, 26, "router")}
      <text y="54" class="netmap-label netmap-center">${escapeHtml(netmapTrunc(node.label, 18))}</text>
      <text y="70" class="netmap-sub netmap-center">${escapeHtml(netmapTrunc(node.sublabel || "", 26))}</text></g>`;
  }
  if (node.kind === "internet") {
    return `${open}<path class="netmap-shape" d="M-58 22 C-84 22 -84 -10 -58 -10 C-56 -34 -20 -38 -8 -20 C4 -40 44 -34 42 -8 C70 -8 70 22 44 22 Z"/>
      <text y="4" class="netmap-label netmap-center">${escapeHtml(node.label)}</text>
      <text y="42" class="netmap-sub netmap-center">${escapeHtml(node.sublabel)}</text></g>`;
  }
  return `${open}<rect x="-82" y="-28" width="164" height="56" rx="28" class="netmap-shape"/>
    <g class="netmap-glyph" transform="translate(-68,-9)"><rect y="7" width="14" height="11" rx="2"/><path d="M3 7V3a4 4 0 0 1 8 0v4"/></g>
    ${netmapTagSvg("VPN", -46, -23, "vpn")}
    <text x="-46" y="5" class="netmap-label">${escapeHtml(netmapTrunc(node.label, 15))}</text>
    <text x="-46" y="20" class="netmap-sub">${escapeHtml(netmapTrunc(node.sublabel, 19))}</text></g>`;
}

/** The type tag drawn inside a map box: the same words as everywhere else in the tool. */
function netmapTagSvg(text, x, y, family) {
  const width = text.length * 6.2 + 8;
  return `<g class="netmap-tag tag-${family}" transform="translate(${x},${y})"><rect width="${width}" height="13" rx="3"/><text x="${width / 2}" y="9.8">${escapeHtml(text)}</text></g>`;
}

function netmapLinkSvg(link, pos, byId, related = null) {
  const a = pos.get(link.source);
  const b = pos.get(link.target);
  if (!a || !b) return "";
  const target = byId.get(link.target);
  const exposure = link.kind === "interface" ? target?.exposure || "unclassified" : "";
  const touches = state.netmapSelected === link.source || state.netmapSelected === link.target;
  const selected = state.netmapSelected ? (touches ? " is-related" : related && related.has(link.source) && related.has(link.target) ? "" : " is-dim") : "";
  return `<line class="netmap-link link-${escapeAttribute(link.kind)} exp-${escapeAttribute(exposure || "none")}${selected}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}"/>`;
}

/** The firewall box's two lines: its hostname, and the instance or model under it. */
function netmapDeviceLines(node, map) {
  const instance = map?.context_name && map.context_name !== node.label
    ? `${entityTagLabel("context")} ${map.context_name}`
    : node.sublabel;
  return { label: node.label || "", instance: instance || "" };
}

/** Rendered width of map text in the class it is drawn with (sizes come from
 * styles.css and theme.css, so they are measured, not assumed). */
function netmapTextWidth(text, cls) {
  let probe = netmapTextWidth.probe;
  if (!probe?.isConnected) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("aria-hidden", "true");
    svg.style.cssText = "position:absolute;left:-9999px;top:0;width:0;height:0;visibility:hidden";
    probe = document.createElementNS("http://www.w3.org/2000/svg", "text");
    svg.appendChild(probe);
    document.body.appendChild(svg);
    netmapTextWidth.probe = probe;
  }
  probe.setAttribute("class", cls);
  probe.textContent = String(text ?? "");
  return probe.getComputedTextLength();
}

// The box was sized from the hostname alone, so a short name ("FW1")
// over a long model line ("Fortinet FortiGate Firewall FGT60E") ran the model
// into the border and cut off the part that identifies the device. Both lines
// are measured; past the cap the longer one is shortened to fit.
const NETMAP_DEVICE_TEXT_X = 50;

const NETMAP_DEVICE_PAD = 16;

const NETMAP_DEVICE_MAX_HALF = 190;

function netmapDeviceHalf(node, map) {
  if (!node) return 96;
  if (node._netmapHalf && !map) return node._netmapHalf;
  const { label, instance } = netmapDeviceLines(node, map);
  const text = Math.max(netmapTextWidth(label, "netmap-label"), netmapTextWidth(instance, "netmap-sub"));
  const half = Math.round(Math.min(NETMAP_DEVICE_MAX_HALF, Math.max(96, (NETMAP_DEVICE_TEXT_X + text + NETMAP_DEVICE_PAD) / 2)));
  node._netmapHalf = half;
  return half;
}

/** Shorten text to the pixel width it has, with an ellipsis. */
function netmapFitText(text, width, cls) {
  const value = String(text ?? "");
  if (netmapTextWidth(value, cls) <= width) return value;
  let cut = value.length;
  while (cut > 1 && netmapTextWidth(`${value.slice(0, cut)}…`, cls) > width) cut -= 1;
  return `${value.slice(0, cut)}…`;
}

/** Half width and height of a box, for where an arrow meets its edge. */
function netmapHalf(node) {
  if (!node) return [24, 24];
  if (node.kind === "device") return [netmapDeviceHalf(node), 34];
  if (node.kind === "segment") return [86, 26];
  if (node.kind === "vpn") return [82, 28];
  if (node.kind === "internet") return [70, 28];
  return [22, 22];
}

/** Zone-to-zone flows, drawn so they read: each arc leaves and meets a box at
 * its edge (not its centre), several arcs at one box are spread along that
 * edge instead of meeting in a knot, and an arc whose bend would cross the
 * firewall box is steered round it. */
function netmapFlowSvgs(flows, pos, byId, selected = null) {
  const [deviceHalfW, deviceHalfH] = netmapHalf(byId.get("device"));
  const items = flows.map((flow) => {
    const a = pos.get(flow.source);
    const b = pos.get(flow.target);
    if (!a || !b || flow.source === flow.target) return null;
    // With a zone selected its lines fan out straight from it: lines from one
    // point meet only there, so each can be touched on its own. The curves
    // steered round the firewall crossed each other, and a line could lie
    // under others along its whole length.
    if (selected) return { flow, cx: (a.x + b.x) / 2, cy: (a.y + b.y) / 2, length: Math.hypot(b.x - a.x, b.y - a.y) };
    let cx = (a.x + b.x) * 0.3;
    let cy = (a.y + b.y) * 0.3;
    if (Math.abs(cx) < deviceHalfW + 50 && Math.abs(cy) < deviceHalfH + 50) {
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const length = Math.hypot(dx, dy) || 1;
      // Each direction passes on its own side, so A→B and B→A do not overlap.
      const side = flow.source < flow.target ? 1 : -1;
      cx += (-dy / length) * (deviceHalfH + 110) * side;
      cy += (dx / length) * (deviceHalfH + 110) * side;
    }
    return { flow, cx, cy };
  }).filter(Boolean);
  const ends = new Map();
  const add = (id, entry) => (ends.get(id) || ends.set(id, []).get(id)).push(entry);
  items.forEach((item) => {
    add(item.flow.source, { item, end: "start" });
    add(item.flow.target, { item, end: "end" });
  });
  ends.forEach((list, id) => {
    const centre = pos.get(id);
    const [hw, hh] = netmapHalf(byId.get(id));
    const angle = (entry) => Math.atan2(entry.item.cy - centre.y, entry.item.cx - centre.x);
    list.sort((p, q) => angle(p) - angle(q));
    list.forEach((entry, index) => {
      const dx = entry.item.cx - centre.x;
      const dy = entry.item.cy - centre.y;
      const scale = Math.min(Math.abs(dx) > 0.01 ? hw / Math.abs(dx) : Infinity, Math.abs(dy) > 0.01 ? hh / Math.abs(dy) : Infinity);
      const edgeX = centre.x + dx * scale;
      const edgeY = centre.y + dy * scale;
      const topOrBottom = Math.abs(Math.abs(edgeY - centre.y) - hh) < 0.5;
      const spread = (index - (list.length - 1) / 2) * 15;
      const gap = entry.end === "end" ? 5 : 2;
      entry.item[entry.end] = topOrBottom
        ? { x: Math.min(centre.x + hw - 8, Math.max(centre.x - hw + 8, edgeX + spread)), y: edgeY + Math.sign(dy || 1) * gap }
        : { x: edgeX + Math.sign(dx || 1) * gap, y: Math.min(centre.y + hh - 6, Math.max(centre.y - hh + 6, edgeY + spread)) };
    });
  });
  // Longest first, so a shorter line along the same bearing is drawn over it
  // and the longer one stays exposed beyond it.
  if (selected) items.sort((p, q) => q.length - p.length);
  return items.map(({ flow, cx, cy, start, end }) => {
    // Thin enough that arcs meeting one box stay apart; the count is in the card.
    const width = Math.min(4.5, 1.2 + Math.log2(flow.rule_count + 1) * 0.7);
    const band = flow.top_band ? `band-${flow.top_band}` : "band-none";
    const both = Boolean(flow.reverse);
    const count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
    const a = byId.get(flow.source)?.label;
    const b = byId.get(flow.target)?.label;
    const label = both
      ? `${a} ⇄ ${b}: ${count(flow.rule_count - flow.reverse.rule_count, "allow rule")} ${a} → ${b}, ${count(flow.reverse.rule_count, "allow rule")} back${flow.finding_count ? `, ${count(flow.finding_count, "finding")}` : ""}`
      : `${a} → ${b}: ${count(flow.rule_count, "allow rule")}${flow.finding_count ? `, ${count(flow.finding_count, "finding")}` : ""}`;
    const key = netmapFlowKey(flow.source, flow.target);
    // Out of the picked zone solid, into it dashed, both ways solid with two
    // arrowheads: direction without hunting for a small arrowhead.
    const direction = selected ? (both ? " flow-both" : flow.source === selected ? " flow-out" : " flow-in") : "";
    const picked = state.netmapFlow === key || (both && state.netmapFlow === netmapFlowKey(flow.target, flow.source)) ? " is-picked" : "";
    const d = `M${start.x.toFixed(1)} ${start.y.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${end.x.toFixed(1)} ${end.y.toFixed(1)}`;
    // A pointer picks the nearest line (netmapNearestFlow), so the thin line
    // needs no wider invisible stroke to be touchable.
    return `<g class="netmap-flow-g${picked}" data-netmap-flow="${escapeAttribute(key)}" tabindex="0" role="button" aria-label="${escapeAttribute(label)}"><title>${escapeHtml(label)}</title>
      <path class="netmap-flow ${band}${direction}" style="stroke-width:${width.toFixed(1)}"${both ? ` marker-start="url(#netmapArrow-${flow.top_band || "none"})"` : ""} marker-end="url(#netmapArrow-${flow.top_band || "none"})" d="${d}"/></g>`;
  }).join("");
}

function netmapFit(pos) {
  const points = [...pos.values()];
  const minX = Math.min(...points.map((p) => p.x)) - 130;
  const maxX = Math.max(...points.map((p) => p.x)) + 130;
  const minY = Math.min(...points.map((p) => p.y)) - 70;
  const maxY = Math.max(...points.map((p) => p.y)) + 80;
  return { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
}

/** The side drawer (search, filters, what needs a look): open by default on a wide screen, then as the user left it. */
function netmapDrawerOpen() {
  if (typeof state.netmapDrawer === "boolean") return state.netmapDrawer;
  try {
    const saved = localStorage.getItem("frrNetmapDrawer");
    if (saved === "open" || saved === "closed") return (state.netmapDrawer = saved === "open");
  } catch (error) {
    /* storage unavailable: fall through to the default */
  }
  return (state.netmapDrawer = window.innerWidth >= 1500);
}

function netmapSetDrawer(open) {
  state.netmapDrawer = open;
  try {
    localStorage.setItem("frrNetmapDrawer", open ? "open" : "closed");
  } catch (error) {
    /* not remembered, still applied */
  }
}

/** The map without the segment types the reviewer has hidden, and what hangs off them. */
function netmapVisible(map) {
  const hidden = state.netmapHide || new Set();
  if (!hidden.size) return map;
  const gone = new Set(map.nodes.filter((node) => node.kind === "segment" && hidden.has(node.exposure || "unclassified")).map((node) => node.id));
  // Routers and tunnel peers reached only through a hidden segment go with it.
  map.links.forEach((link) => {
    if (gone.has(link.source) && (link.kind === "route" || link.kind === "vpn")) gone.add(link.target);
  });
  return {
    ...map,
    nodes: map.nodes.filter((node) => !gone.has(node.id)),
    links: map.links.filter((link) => !gone.has(link.source) && !gone.has(link.target)),
    flows: map.flows.filter((flow) => !gone.has(flow.source) && !gone.has(flow.target)),
  };
}

function netmapDrawer(fullMap, map, findOptions, contextPicker) {
  return netmapZoneForm(map) + netmapTraceForm() + netmapDrawerParts(fullMap, map, findOptions, contextPicker);
}

/** "What traffic goes from zone A to zone B?" -- answered from the rules and drawn as one line. */
function netmapZoneForm(map) {
  const segments = map.nodes.filter((node) => node.kind === "segment").sort((a, b) => a.label.localeCompare(b.label));
  if (segments.length < 2) return "";
  const [source, target] = (state.netmapFlow || "|").split("|");
  const options = (chosen) => segments
    .map((node) => `<option value="${escapeAttribute(node.id)}"${node.id === chosen ? " selected" : ""}>${escapeHtml(node.label)}</option>`)
    .join("");
  return `<section class="netmap-drawer-part">
      <h5>Traffic between two zones</h5>
      <form class="netmap-zone-form" data-netmap-zone-form>
        <select name="source" aria-label="From zone"><option value="">From zone…</option>${options(source)}</select>
        <select name="target" aria-label="To zone"><option value="">To zone…</option>${options(target)}</select>
        <button type="submit" class="primary-action">Show</button>
      </form>
    </section>`;
}

function netmapDrawerParts(fullMap, map, findOptions, contextPicker) {
  const byId = new Map(fullMap.nodes.map((node) => [node.id, node]));
  const name = (id) => (id === "seg:any" ? "Any zone" : byId.get(id)?.label || id);
  const risky = fullMap.flows
    .filter((flow) => flow.top_band === "P1" || flow.top_band === "P2")
    .sort((a, b) => NETMAP_BAND_RANK[a.top_band] - NETMAP_BAND_RANK[b.top_band] || b.finding_count - a.finding_count);
  const p1 = risky.filter((flow) => flow.top_band === "P1").length;
  const hidden = state.netmapHide || new Set();
  const counts = {};
  fullMap.nodes.filter((node) => node.kind === "segment").forEach((node) => {
    const key = node.exposure || "unclassified";
    counts[key] = (counts[key] || 0) + 1;
  });
  const notes = (fullMap.notes || []).map((note) => `<li>${escapeHtml(note)}</li>`).join("");
  return `
    <section class="netmap-drawer-part">
      <h5>Find</h5>
      <label class="netmap-find"><span class="visually-hidden">Find</span><input type="search" list="netmapFindList" placeholder="Zone, interface, router, peer…" data-netmap-find aria-label="Find a zone, interface, router or peer"><datalist id="netmapFindList">${findOptions.map((value) => `<option value="${escapeAttribute(value)}"></option>`).join("")}</datalist></label>
      ${contextPicker}
    </section>
    <section class="netmap-drawer-part">
      <h5>Show</h5>
      <label class="netmap-toggle" title="Draw every flow between zones at once. Unticked, a line appears for the zone or flow you pick."><input type="checkbox" data-netmap-flows${state.netmapShowFlows ? " checked" : ""}/> Show all traffic lines</label>
      ${Object.keys(NETMAP_EXPOSURE_LABEL).filter((key) => counts[key]).map((key) => `<label class="netmap-toggle"><input type="checkbox" data-netmap-exposure="${escapeAttribute(key)}"${hidden.has(key) ? "" : " checked"}/> <i class="lg exp-${escapeAttribute(key)}"></i>${escapeHtml(NETMAP_EXPOSURE_LABEL[key])} <small>${counts[key]}</small></label>`).join("")}
    </section>
    <details class="netmap-drawer-part" open>
      <summary><h5>Needs a look</h5></summary>
      ${risky.length
        ? `<p class="rel-verdict rel-verdict-${p1 ? "risk" : "warn"}"><strong>! ${p1 ? `${p1} flow${p1 === 1 ? "" : "s"} with a P1 finding` : "Flows with a P2 finding"}</strong></p>
          <ul class="netmap-risk-list">${risky.slice(0, 8).map((flow) => `<li><button type="button" class="netmap-risk" ${flow.source === "seg:any" || flow.target === "seg:any"
            ? `data-netmap-node="${escapeAttribute(flow.source === "seg:any" ? flow.target : flow.source)}"`
            : `data-netmap-flow="${escapeAttribute(netmapFlowKey(flow.source, flow.target))}"`}>
            <span class="risk-chip risk-${escapeAttribute(flow.top_band)}">${escapeHtml(flow.top_band)}</span>
            <span><strong>${escapeHtml(name(flow.source))} → ${escapeHtml(name(flow.target))}</strong><small>${flow.rule_count} allow rule${flow.rule_count === 1 ? "" : "s"}, ${flow.finding_count} finding${flow.finding_count === 1 ? "" : "s"}</small></span>
          </button></li>`).join("")}</ul>${risky.length > 8 ? `<p class="muted-text">and ${risky.length - 8} more.</p>` : ""}`
        : '<p class="rel-verdict rel-verdict-ok"><strong>✓ No issue</strong> No P1 or P2 finding on any flow between segments.</p>'}
    </details>
    <details class="netmap-drawer-part">
      <summary><h5>Legend</h5></summary>
      <div class="netmap-legend">
        <span><i class="lg exp-internet"></i>Internet-facing</span>
        <span><i class="lg exp-untrusted"></i>Untrusted (DMZ, VPN, Wi-Fi)</span>
        <span><i class="lg exp-internal"></i>Internal</span>
        <span><i class="lg exp-unclassified"></i>Not typed in export</span>
        <span><i class="lg lg-flow band-P1"></i>Flow with P1 finding</span>
        <span><i class="lg lg-flow band-P2"></i>P2</span>
        <span><i class="lg lg-flow band-none"></i>No finding</span>
        <span><i class="lg lg-flow band-none"></i>Out of the selected zone</span>
        <span><i class="lg lg-flow lg-flow-in band-none"></i>Into the selected zone</span>
        <span><i class="lg lg-flow band-none"></i>⇄ Both ways (arrow at each end)</span>
      </div>
    </details>
    ${notes ? `<details class="netmap-drawer-part"><summary><h5>Not drawn</h5></summary><ul class="netmap-notes">${notes}</ul></details>` : ""}`;
}

/** Where a traced packet enters and leaves, as boxes on the current map. */
function netmapTraceOn(map) {
  const trace = state.netmapTrace;
  if (!trace || trace.verdict === "invalid") return null;
  if ((state.netmapData?.contexts || []).length > 1 && map.context_name !== trace.context) return null;
  const segmentFor = (hop) => {
    const names = [hop?.zone, hop?.interface].filter(Boolean).map((name) => String(name).toLowerCase());
    if (!names.length) return null;
    const node = map.nodes.find((item) => item.kind === "segment" && names.includes(item.label.toLowerCase()))
      || map.nodes.find((item) => item.kind === "segment" && (item.interfaces || []).some((iface) => names.includes(String(iface.name).toLowerCase())));
    return node?.id || null;
  };
  return { trace, inId: segmentFor(trace.ingress), outId: segmentFor(trace.egress) };
}

function netmapTraceSvg(on, pos) {
  if (!on) return "";
  const device = pos.get("device");
  const tone = on.trace.verdict === "allowed" ? "allowed" : on.trace.verdict === "depends" ? "depends" : "denied";
  const leg = (id, towards) => {
    const point = pos.get(id);
    if (!point || !device) return "";
    const [a, b] = towards ? [point, device] : [device, point];
    return `<line class="netmap-trace trace-${tone}" x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" marker-end="url(#netmapTraceArrow-${tone})"/>`;
  };
  return `${leg(on.inId, true)}${tone === "allowed" || tone === "depends" ? leg(on.outId, false) : ""}`;
}

/** "Can A reach B?" sits on the map: the answer is drawn as the path it takes. */
function netmapTraceForm() {
  const form = state.netmapTraceForm || {};
  const examples = relTraceExamples();
  return `<section class="netmap-drawer-part">
      <h5>Can A reach B?</h5>
      <form class="netmap-trace-form" data-netmap-trace-form>
        <input name="source" required placeholder="Source IP" aria-label="Source IP" value="${escapeAttribute(form.source || "")}">
        <input name="destination" required placeholder="Destination IP" aria-label="Destination IP" value="${escapeAttribute(form.destination || "")}">
        <div class="netmap-trace-row">
          <select name="protocol" aria-label="Protocol">${["tcp", "udp", "icmp", "any"].map((p) => `<option value="${p}"${(form.protocol || "tcp") === p ? " selected" : ""}>${p.toUpperCase()}</option>`).join("")}</select>
          <input name="port" inputmode="numeric" placeholder="Port" aria-label="Port" value="${escapeAttribute(form.port || "")}">
          <button type="submit" class="primary-action">Trace</button>
        </div>
      </form>
      ${examples.length ? `<p class="netmap-trace-examples"><span class="muted-text">Try:</span> ${examples.map((ex, index) => `<button type="button" class="link-button" data-netmap-trace-example="${index}" title="A flow rule ${escapeAttribute(ex.label)} was written for">${escapeHtml(ex.src)} → ${escapeHtml(ex.dst)} ${escapeHtml(ex.protocol)}/${escapeHtml(ex.port)}</button>`).join("")}</p>` : ""}
      ${state.netmapTrace ? '<button type="button" class="link-button" data-netmap-action="clear-trace">Clear the trace</button>' : ""}
    </section>`;
}

/** The trace beside the path it draws: short, so the path stays in view. The
 * rule opens its full details; the steps are the same the tracer states. */
function netmapTraceCard(trace) {
  if (trace.verdict === "invalid") return `<p class="error-text">${escapeHtml(trace.summary)}</p>`;
  const icon = { allowed: "✔", denied: "✖", "no-match": "✖", depends: "?" }[trace.verdict] || "?";
  const hop = (h) => {
    const place = h.zone ? entityTag("zone", h.zone) : h.interface ? entityTag("iface", h.interface) : '<span class="muted-text">not placed</span>';
    return `${place}<small>${escapeHtml(h.basis || "")}</small>`;
  };
  const rule = trace.matched;
  const nat = trace.nat
    ? `${entityTag("nat", trace.nat.name)}${trace.nat.translated_source ? `<small>source becomes ${escapeHtml(trace.nat.translated_source)}</small>` : ""}${trace.nat.translated_destination ? `<small>destination becomes ${escapeHtml(trace.nat.translated_destination)}</small>` : ""}`
    : '<span class="muted-text">none</span>';
  return `
    <div class="trace-verdict verdict-${escapeAttribute(trace.verdict)}"><span class="trace-icon">${icon}</span><div><strong>${escapeHtml(trace.summary)}</strong><small class="trace-endpoints">${endpointTag(trace.source)} → ${endpointTag(trace.destination)} · ${entityTag("svc", trace.service)}</small></div></div>
    <dl class="netmap-trace-steps">
      <dt>Enters</dt><dd>${hop(trace.ingress)}</dd>
      <dt>Decided by</dt><dd>${rule ? `${relRuleButton(rule.policy_id, trace.context, `${ruleNumber(rule.position, rule.sequence)} ${rule.name}`)} ${relActionChip(rule.action)}<small>${escapeHtml(trace.rules_checked)} rules with fitting zones checked, top to bottom</small>` : `<span class="muted-text">no rule for certain (${escapeHtml(trace.rules_checked)} checked)</span>`}</dd>
      <dt>NAT</dt><dd>${nat}</dd>
      <dt>Leaves by</dt><dd>${hop(trace.egress)}</dd>
    </dl>
    ${trace.conditional.length ? `<p class="muted-text">Also check: ${trace.conditional.slice(0, 3).map((item) => relRuleButton(item.policy_id, trace.context, `${ruleNumber(item.position, item.sequence)} ${item.name}`)).join(" ")} might match first (${escapeHtml(trace.conditional[0].condition)}).</p>` : ""}
    ${trace.never_reached.length ? `<p class="muted-text">${trace.never_reached.length} later rule${trace.never_reached.length === 1 ? "" : "s"} also match this packet but are never reached for it.</p>` : ""}
    <p class="muted-text netmap-trace-note">${escapeHtml(trace.notes?.[0] || "")}</p>`;
}

async function netmapRunTrace(data) {
  state.netmapTraceForm = data;
  if (!state.reviewId) {
    state.netmapTrace = { verdict: "invalid", summary: "Tracing needs a saved review. Run or load a review first." };
    return paintNetworkMap();
  }
  try {
    const response = await fetch(`/api/v1/reviews/${encodeURIComponent(state.reviewId)}/trace`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        source: data.source, destination: data.destination, protocol: data.protocol,
        port: data.port ? Number(data.port) : null,
        context: (state.netmapData?.contexts || []).length > 1 ? netmapCurrent()?.context_name || null : null,
      }),
    });
    if (response.status === 401) return expireSession();
    const payload = await response.json();
    state.netmapTrace = response.ok ? payload : { verdict: "invalid", summary: payload.detail || "The trace failed." };
  } catch (error) {
    state.netmapTrace = { verdict: "invalid", summary: `The trace failed: ${error.message}` };
  }
  // Show the context the packet was traced in.
  const maps = state.netmapData?.contexts || [];
  const index = maps.findIndex((item) => item.context_name === state.netmapTrace.context);
  if (index >= 0 && index !== state.netmapContext) {
    state.netmapContext = index;
    state.netmapView = null;
  }
  state.netmapSelected = null;
  state.netmapFlow = null;
  paintNetworkMap();
}

function paintNetworkMap() {
  const card = elements.netmapCard;
  const maps = state.netmapData?.contexts || [];
  if (!maps.length) {
    card.classList.add("hidden");
    card.innerHTML = "";
    return;
  }
  card.classList.remove("hidden");
  const fullMap = netmapCurrent();
  const map = netmapVisible(fullMap);
  const pos = netmapLayout(map);
  const byId = new Map(map.nodes.map((node) => [node.id, node]));
  if (state.netmapSelected && !byId.has(state.netmapSelected)) state.netmapSelected = null;
  if (!state.netmapView) state.netmapView = netmapFit(pos);
  const view = state.netmapView;
  const selected = state.netmapSelected;
  const traceOn = netmapTraceOn(map);
  const related = netmapRelated(map) || (traceOn ? new Set(["device", traceOn.inId, traceOn.outId].filter(Boolean)) : null);
  const findOptions = fullMap.nodes
    .filter((node) => node.kind !== "device")
    .flatMap((node) => [node.label, ...(node.interfaces || []).map((item) => item.name)])
    .filter((value, index, all) => value && all.indexOf(value) === index)
    .sort((a, b) => a.localeCompare(b));
  const full = document.fullscreenElement === card || card.classList.contains("netmap-maximized");
  // The map opens on how things connect. Traffic lines are drawn for what the
  // reader asks about: one picked flow, the flows of the picked zone, or all of
  // them when asked (or when there are few enough to read).
  const drawable = map.flows.filter(netmapDrawable);
  if (state.netmapFlow) {
    const [source, target] = state.netmapFlow.split("|");
    if (!byId.has(source) || !byId.has(target)) state.netmapFlow = null;
  }
  const allFlows = state.netmapShowFlows || drawable.length <= NETMAP_SMALL_FLOWS;
  const flows = state.netmapFlow
    ? drawable.filter((flow) => {
        const [source, target] = state.netmapFlow.split("|");
        return (flow.source === source && flow.target === target) || (flow.source === target && flow.target === source);
      })
    : selected
      ? drawable.filter((flow) => flow.source === selected || flow.target === selected)
      : allFlows
        ? drawable
        : [];
  const linesHidden = !state.netmapFlow && !selected && !allFlows && drawable.length > 0;
  const markers = ["P1", "P2", "P3", "P4", "none"]
    .map((band) => `<marker id="netmapArrow-${band}" class="band-${band}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z"/></marker>`)
    .join("") + ["allowed", "denied", "depends"].map((tone) => `<marker id="netmapTraceArrow-${tone}" class="trace-${tone}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="4" markerHeight="4" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z"/></marker>`).join("");
  const contextPicker =
    maps.length > 1
      ? `<label class="netmap-context">${escapeHtml(entityTagLabel("context"))} <select data-netmap-context>${maps
          .map((item, index) => `<option value="${index}"${index === state.netmapContext ? " selected" : ""}>${escapeHtml(item.context_name)}</option>`)
          .join("")}</select></label>`
      : "";
  const segmentCount = map.nodes.filter((node) => node.kind === "segment").length;
  const routerCount = map.nodes.filter((node) => node.kind === "router").length;
  const drawerOpen = netmapDrawerOpen();
  card.innerHTML = `
    <header class="netmap-head">
      <div class="netmap-title">
        <button type="button" class="secondary-action netmap-drawer-toggle" data-netmap-action="drawer" aria-expanded="${drawerOpen}" title="${drawerOpen ? "Hide" : "Show"} trace, search, filters and what needs a look">${drawerOpen ? "«" : "»"} Trace, search &amp; filters</button>
        <div>
          <p class="netmap-context-line">${maps.length > 1 ? entityTag("context", fullMap.context_name) : entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), fullMap.device_label)}</p>
          <p>${netmapTerm(`${segmentCount} segment${segmentCount === 1 ? "" : "s"}`, "A segment is one network part the firewall connects: a zone, or an interface where the platform has no zones.")} · ${netmapTerm(`${routerCount} next-hop router${routerCount === 1 ? "" : "s"}`, "A router the routing table sends traffic to. Only its address is known; it is not part of this review.")} · ${netmapTerm(`${map.flows.length} zone-to-zone flow${map.flows.length === 1 ? "" : "s"}`, "A flow is all the allow rules from one segment to another, drawn as one arrow. Its colour is the worst finding on those rules.")}</p>
        </div>
      </div>
      <div class="netmap-tools">
        <span class="netmap-zoom">
          <button type="button" class="secondary-action" data-netmap-action="in" aria-label="Zoom in">+</button>
          <button type="button" class="secondary-action" data-netmap-action="out" aria-label="Zoom out">−</button>
          <button type="button" class="secondary-action" data-netmap-action="fit">Fit</button>
          <button type="button" class="secondary-action" data-netmap-action="download" title="Save the map as a picture for a report">⤓ Image</button>
          <button type="button" class="secondary-action" data-netmap-action="full" title="${full ? "Exit full screen (Esc)" : "Full screen"}" aria-label="${full ? "Exit full screen" : "Full screen"}">${full ? "Exit full screen" : "⤢ Full screen"}</button>
        </span>
      </div>
    </header>
    <div class="netmap-body${drawerOpen ? " drawer-open" : ""}">
      ${drawerOpen ? `<aside class="netmap-drawer" aria-label="Search, filters and what needs a look">${netmapDrawer(fullMap, map, findOptions, contextPicker)}</aside>` : ""}
      <div class="netmap-canvas">
        <svg class="netmap-svg" viewBox="${view.x} ${view.y} ${view.w} ${view.h}" role="img" aria-label="Network map of ${escapeAttribute(map.device_label)}">
          <defs>${markers}</defs>
          <g class="netmap-links">${map.links.map((link) => netmapLinkSvg(link, pos, byId, related)).join("")}</g>
          <g class="netmap-flows">${netmapFlowSvgs(netmapMergePairs(flows, selected), pos, byId, state.netmapFlow ? null : selected)}</g>
          <g class="netmap-trace-layer">${netmapTraceSvg(traceOn, pos)}</g>
          <g class="netmap-nodes">${map.nodes.map((node) => netmapNodeSvg(node, pos.get(node.id), map, related, pos)).join("")}</g>
        </svg>
        ${state.netmapFlow
          ? `<aside class="netmap-details" aria-label="Traffic flow" style="width:${netmapDetailsWidth()}px">${netmapGrip()}<button type="button" class="panel-close netmap-details-close" data-netmap-action="clear-flow" aria-label="Close the flow">✕</button>${netmapPairDetails(map, byId)}</aside>`
          : selected && byId.has(selected)
          ? `<aside class="netmap-details" aria-label="Details" style="width:${netmapDetailsWidth()}px">${netmapGrip()}<button type="button" class="panel-close netmap-details-close" data-netmap-action="clear" aria-label="Close details">✕</button>${netmapDetails(map, byId)}</aside>`
          : state.netmapTrace
            ? `<aside class="netmap-details netmap-trace-result" aria-label="Trace" style="width:${netmapDetailsWidth()}px">${netmapGrip()}<button type="button" class="panel-close netmap-details-close" data-netmap-action="clear-trace" aria-label="Clear the trace">✕</button><p class="eyebrow">Can A reach B?</p>${netmapTraceCard(state.netmapTrace)}</aside>`
            : ""}
        <p class="netmap-hint">${linesHidden
          ? `Showing how the network connects. Traffic lines (${drawable.length}) appear when you click a zone, pick a flow under “Needs a look”, or tick “Show all traffic lines”.`
          : state.netmapFlow
            ? "Showing one traffic flow · click another line or a zone, or ✕ to go back"
            : selected && byId.get(selected)?.kind === "segment"
              ? "Solid line: traffic out of the selected zone · dashed: traffic into it · click a line for its rules"
              : selected
              ? "Details on the right · click a zone for its traffic"
              : "Click a line for its rules · click a zone for its traffic"} · Drag to pan · Ctrl + scroll to zoom</p>
      </div>
    </div>`;
}

/** The worst priority band among a rule's open findings, for the chip beside it. */
function netmapRuleBand(policyId) {
  const cache = state.netmapBands?.result === state.result ? state.netmapBands : (state.netmapBands = { result: state.result, bands: new Map() });
  if (!cache.bands.has(policyId)) {
    const bands = (state.result?.findings || [])
      .filter((finding) => finding.assessment_status !== "informational" && findingIsAboutRule(finding.id, policyId))
      .map((finding) => finding.risk?.band)
      .filter(Boolean)
      .sort((x, y) => (NETMAP_BAND_RANK[x] ?? 9) - (NETMAP_BAND_RANK[y] ?? 9));
    cache.bands.set(policyId, bands[0] || null);
  }
  return cache.bands.get(policyId);
}

function netmapRuleLink(policyId, contextName, fallbackName) {
  const hit = relPolicy(policyId, contextName);
  const label = hit ? `${ruleNumber(hit.policy.position, hit.policy.sequence)} ${hit.policy.name}` : fallbackName || policyId;
  const band = netmapRuleBand(policyId);
  return `<li>${relRuleButton(policyId, hit?.context?.context_name || contextName, label)}${band ? ` <span class="risk-chip risk-${escapeAttribute(band)}">${escapeHtml(band)}</span>` : ""}</li>`;
}

const NETMAP_FLOW_RULES_SHOWN = 3;

const NETMAP_FLOW_RULES_CAP = 60;

function netmapFlowRows(flows, byId, direction, map) {
  if (!flows.length) return "";
  const other = (flow) => (direction === "out" ? flow.target : flow.source);
  const name = (id) => (id === "seg:any" ? "Any zone" : byId.get(id)?.label || id);
  const context = map?.context_name || null;
  const rows = flows
    .slice()
    .sort((a, b) => (NETMAP_BAND_RANK[a.top_band] ?? 9) - (NETMAP_BAND_RANK[b.top_band] ?? 9) || b.rule_count - a.rule_count)
    .map((flow) => {
      // Same-zone traffic has no line to draw; say so rather than naming the
      // zone as its own destination.
      const self = flow.source === flow.target;
      const heading = self ? "↻ Within this zone" : `${direction === "out" ? "→" : "←"} ${escapeHtml(name(other(flow)))}`;
      const open = netmapDrawable(flow)
        ? ` <button type="button" class="link-button" data-netmap-flow="${escapeAttribute(netmapFlowKey(flow.source, flow.target))}">Show line</button>`
        : "";
      return `<li>
        <div class="netmap-flow-row">
          <strong>${heading}</strong>
          <span>${flow.rule_count} rule${flow.rule_count === 1 ? "" : "s"}${flow.finding_count ? ` · ${flow.finding_count} finding${flow.finding_count === 1 ? "" : "s"}` : ""}</span>
          ${flow.top_band ? `<span class="risk-chip risk-${escapeAttribute(flow.top_band)}">${escapeHtml(flow.top_band)}</span>` : ""}${open}
        </div>
        ${netmapFlowRuleList(flow, context)}
      </li>`;
    })
    .join("");
  return `<h5>${direction === "out" ? "Allowed out to" : "Allowed in from"}</h5><ul class="netmap-flow-list">${rows}</ul>`;
}

/** A flow's rules, those with a finding first: those are the ones to open. */
function netmapFlowRuleList(flow, context, shown = NETMAP_FLOW_RULES_SHOWN) {
  const ids = flow.rule_ids || [];
  if (!ids.length) return `<small>${escapeHtml((flow.rule_names || []).join(", "))}</small>`;
  const ordered = ids.slice().sort((x, y) => (NETMAP_BAND_RANK[netmapRuleBand(x)] ?? 9) - (NETMAP_BAND_RANK[netmapRuleBand(y)] ?? 9));
  const first = ordered.slice(0, shown);
  const rest = ordered.slice(shown, NETMAP_FLOW_RULES_CAP);
  return `<ul class="netmap-flow-rules">${first.map((id) => netmapRuleLink(id, context)).join("")}</ul>
    ${rest.length ? `<details class="netmap-flow-more"><summary>Show all ${ids.length} rules</summary><ul class="netmap-flow-rules">${rest.map((id) => netmapRuleLink(id, context)).join("")}</ul>${ids.length > NETMAP_FLOW_RULES_CAP ? `<small>and ${ids.length - NETMAP_FLOW_RULES_CAP} more — search them on the Findings tab.</small>` : ""}</details>` : ""}`;
}

/**
 * Traffic from one zone to another, whether or not a line can be drawn for it.
 *
 * The line is only the rules that name both zones. Rules naming "any" zone on
 * either side let the same traffic through and are not drawn, so they are
 * listed here too -- otherwise the map would read as "only these rules" when
 * an any-zone rule allows more.
 */
function netmapPairDetails(map, byId) {
  const [source, target] = state.netmapFlow.split("|");
  const name = (id) => (id === "seg:any" ? "Any zone" : byId.get(id)?.label || id);
  const find = (s, t) => map.flows.find((flow) => flow.source === s && flow.target === t);
  const context = map?.context_name || null;
  const direct = find(source, target);
  const viaAny = [find("seg:any", target), find(source, "seg:any"), find("seg:any", "seg:any")].filter(Boolean);
  const reverse = source !== target ? find(target, source) : null;
  const bands = [direct, ...viaAny].filter(Boolean).map((flow) => flow.top_band).filter(Boolean)
    .sort((x, y) => NETMAP_BAND_RANK[x] - NETMAP_BAND_RANK[y]);
  const rules = [direct, ...viaAny].filter(Boolean).reduce((total, flow) => total + flow.rule_count, 0);
  const zoneButton = (id) => `<button type="button" class="link-button" data-netmap-node="${escapeAttribute(id)}">${escapeHtml(name(id))}</button>`;
  const verdict = !rules
    ? `<p class="rel-verdict rel-verdict-ok"><strong>No enabled allow rule</strong> names ${escapeHtml(name(source))} as source and ${escapeHtml(name(target))} as destination${source === target ? ". Some platforms allow traffic within one zone by default (PAN-OS intrazone-default), which the export's rule list does not show" : ""}.</p>`
    : bands[0] === "P1" || bands[0] === "P2"
      ? `<p class="rel-verdict rel-verdict-${bands[0] === "P1" ? "risk" : "warn"}"><strong>! ${escapeHtml(bands[0])} finding</strong> on the rules that allow this traffic. Open them below.</p>`
      : `<p class="rel-verdict rel-verdict-ok"><strong>✓ No P1 or P2 finding</strong> on the rules that allow this traffic.</p>`;
  const block = (title, flow, note = "") => flow
    ? `<h5>${title} <span class="status-badge">${flow.rule_count}</span>${flow.top_band ? ` <span class="risk-chip risk-${escapeAttribute(flow.top_band)}">${escapeHtml(flow.top_band)}</span>` : ""}</h5>${note}${netmapFlowRuleList(flow, context, 5)}`
    : "";
  return `<p class="eyebrow">Traffic flow</p>
    <h4>${entityTag("zone", name(source))} → ${entityTag("zone", name(target))}</h4>
    <p>${rules} enabled allow rule${rules === 1 ? "" : "s"}${direct?.finding_count ? ` · ${direct.finding_count} finding${direct.finding_count === 1 ? "" : "s"} on the drawn ones` : ""}</p>
    ${verdict}
    ${!direct && reverse ? `<p class="muted-text">No rule names ${escapeHtml(name(source))} as source and ${escapeHtml(name(target))} as destination. The line on the map is the other direction, ${escapeHtml(name(target))} → ${escapeHtml(name(source))}; its arrow points that way.</p>` : ""}
    ${block(source === target ? "Rules within the zone" : "Rules naming both zones (the line)", direct)}
    ${viaAny.map((flow) => block(
      flow.source === "seg:any" && flow.target === "seg:any" ? "Rules from any zone to any zone"
        : flow.source === "seg:any" ? `Rules from any zone to ${escapeHtml(name(target))}` : `Rules from ${escapeHtml(name(source))} to any zone`,
      flow,
      '<p class="muted-text">Not drawn: a rule on “any” zone has no single line. It lets this traffic through as well.</p>'
    )).join("")}
    ${reverse ? `<h5>Other direction: ${escapeHtml(name(target))} → ${escapeHtml(name(source))} <span class="status-badge">${reverse.rule_count}</span>${reverse.top_band ? ` <span class="risk-chip risk-${escapeAttribute(reverse.top_band)}">${escapeHtml(reverse.top_band)}</span>` : ""}</h5>${netmapFlowRuleList(reverse, context, 3)}` : ""}
    <p class="muted-text">These are the rules that allow the traffic, read in the export's order. A deny rule above them can still stop part of it; for one exact packet use “Can A reach B?” with addresses.</p>
    <p>${reverse ? `<button type="button" class="link-button" data-netmap-flow="${escapeAttribute(netmapFlowKey(target, source))}">Start from ${escapeHtml(name(target))} instead</button> · ` : source !== target ? '<span class="muted-text">No rule in the other direction.</span> · ' : ""}Zones: ${zoneButton(source)}${source !== target ? ` · ${zoneButton(target)}` : ""}</p>`;
}

/** A titled list that shows its first few items and folds the rest, so a long
 * list of networks does not push the rule flows out of the card. */
function netmapList(title, values, kind = null) {
  if (!values.length) return "";
  const item = (value) => `<li>${kind ? endpointTag(value) : escapeHtml(value)}</li>`;
  const first = values.slice(0, 5);
  const rest = values.slice(5, NETMAP_LIST_CAP);
  const beyond = values.length > NETMAP_LIST_CAP ? `<li class="muted-text">and ${values.length - NETMAP_LIST_CAP} more</li>` : "";
  return `<h5>${escapeHtml(title)} <span class="status-badge">${values.length}</span></h5><ul class="netmap-values">${first.map(item).join("")}</ul>${
    rest.length ? `<details class="netmap-flow-more"><summary>Show all ${values.length}</summary><ul class="netmap-values">${rest.map(item).join("")}${beyond}</ul></details>` : ""
  }`;
}

function netmapDetails(map, byId) {
  const node = byId.get(state.netmapSelected);
  if (!node) return "";
  const close = `<button type="button" class="link-button" data-netmap-action="clear">Clear selection</button>`;
  if (node.kind === "segment") {
    const interfaces = node.interfaces.length
      ? `<h5>Interfaces</h5>${renderInventoryTable(
          ["Name", "IP", "VLAN", "Status"],
          node.interfaces.map((item) => [
            item.name,
            item.ip_address || "No IP",
            item.vlan_id ?? "—",
            item.enabled ? "Enabled" : "Disabled",
          ]),
          ["iface", "host"]
        )}${netmapList(
          "Management services on these interfaces",
          [...new Set(node.interfaces.flatMap((item) => item.management_services || []))]
        )}`
      : `<p class="muted-text">A zone the rules name with no interface in the export.</p>`;
    const out = map.flows.filter((flow) => flow.source === node.id);
    const inbound = map.flows.filter((flow) => flow.target === node.id && flow.source !== node.id);
    const { findings, band } = netmapBandFor(map, node.id);
    const isInterface = (node.interfaces || []).some((item) => item.name === node.label);
    const worst = [...out, ...inbound].filter((flow) => flow.top_band === band);
    const verdict = band === "P1" || band === "P2"
      ? `<p class="rel-verdict rel-verdict-${band === "P1" ? "risk" : "warn"}"><strong>! Issue: ${band} finding on its rules</strong> ${escapeHtml(worst.map((flow) => `${flow.source === node.id ? "to" : "from"} ${flow.source === node.id ? byId.get(flow.target)?.label || "any zone" : byId.get(flow.source)?.label || "any zone"}`).slice(0, 3).join(", "))}. Open the rules below, then their findings.</p>`
      : `<p class="rel-verdict rel-verdict-ok"><strong>✓ ${findings ? "No P1 or P2 issue" : "No issue"}</strong> ${findings ? "Only lower-priority findings on the rules into or out of it." : "No finding on the rules into or out of it."}</p>`;
    return `<p class="eyebrow">Segment${node.zone_type ? ` · zone type ${escapeHtml(node.zone_type)}` : ""}</p>
      <h4>${entityTag(isInterface ? "iface" : "zone", node.label)}</h4>
      <p><span class="netmap-exp exp-${escapeAttribute(node.exposure)}">${escapeHtml(NETMAP_EXPOSURE_LABEL[node.exposure] || node.exposure)}</span>${findings ? ` · ${findings} finding${findings === 1 ? "" : "s"} on its rules` : ""}</p>
      ${verdict}${interfaces}${netmapList("Networks", node.networks, "endpoint")}
      ${netmapFlowRows(out, byId, "out", map)}${netmapFlowRows(inbound, byId, "in", map)}
      ${!out.length && !inbound.length ? '<p class="muted-text">No enabled allow rule names this segment.</p>' : ""}${close}`;
  }
  if (node.kind === "router") {
    const via = map.links.find((link) => link.target === node.id && link.kind === "route");
    const carriesDefault = map.links.some((link) => link.source === node.id && link.kind === "default-route");
    return `<p class="eyebrow">Next-hop router</p><h4>${entityTag("router", node.label)}</h4>
      <p>Reached through <strong>${escapeHtml(byId.get(via?.source)?.label || "the device")}</strong>${carriesDefault ? " · carries the default route" : ""}.</p>
      <p class="muted-text">Known only as a gateway address in the routing table; its own configuration is not part of this review.</p>
      ${netmapList("Networks routed through it", node.networks, "endpoint")}${close}`;
  }
  if (node.kind === "internet") {
    const exits = map.links.filter((link) => link.target === node.id).map((link) => byId.get(link.source)?.label || link.source);
    return `<p class="eyebrow">${escapeHtml(node.sublabel)}</p><h4>${escapeHtml(node.label)}</h4>
      ${node.label !== "Internet" ? '<p class="muted-text">The default route leaves this context, but the export does not show that path reaching the internet (it may run over a VPN or to another context).</p>' : ""}
      ${netmapList("Reached through", exits)}${close}`;
  }
  if (node.kind === "vpn") {
    const tunnel = map.links.find((link) => link.target === node.id && link.kind === "vpn" && link.source !== "device");
    const tunnelNode = tunnel ? byId.get(tunnel.source) : null;
    const flows = tunnelNode ? map.flows.filter((flow) => flow.source === tunnelNode.id || flow.target === tunnelNode.id) : [];
    const rules = flows.reduce((total, flow) => total + flow.rule_count, 0);
    const worst = flows.map((flow) => flow.top_band).filter(Boolean).sort((x, y) => NETMAP_BAND_RANK[x] - NETMAP_BAND_RANK[y])[0];
    return `<p class="eyebrow">${tunnelNode ? "VPN peer" : "VPN"}</p><h4>${entityTag("vpn", node.label)}</h4>
      ${tunnelNode
        ? `<p>The far end of tunnel <button type="button" class="link-button" data-netmap-node="${escapeAttribute(tunnelNode.id)}">${escapeHtml(tunnelNode.label)}</button>: ${tunnelNode.networks.length} network${tunnelNode.networks.length === 1 ? "" : "s"} routed through it, ${rules} allow rule${rules === 1 ? "" : "s"} into or out of it${worst ? ` <span class="risk-chip risk-${escapeAttribute(worst)}">${escapeHtml(worst)}</span>` : ""}.</p>
          ${netmapList("Networks through the tunnel", tunnelNode.networks, "endpoint")}`
        : `<p>Peer: <strong>${escapeHtml(node.sublabel)}</strong></p>`}
      ${netmapVpnSettings(map)}${close}`;
  }
  const segments = map.nodes.filter((item) => item.kind === "segment");
  return `<p class="eyebrow">Reviewed device</p><h4>${entityTag(deviceKindOf(state.result?.vendor, state.result?.device_kind), node.label)}</h4><p>${escapeHtml(node.sublabel)}</p>
    ${netmapList("Segments", segments.map((item) => `${item.label} — ${NETMAP_EXPOSURE_LABEL[item.exposure] || item.exposure}`))}${close}`;
}

/** The VPN settings the export states for this context, and the VPN findings on them. */
function netmapVpnSettings(map) {
  const context = relContexts().find((item) => (item.context_name || "") === (map.context_name || "")) || relContexts()[0];
  const crypto = context?.vpn_crypto || {};
  const rows = [
    ["IKE", crypto.ike_version],
    ["Phase 1", [crypto.phase1_encryption, crypto.phase1_hash, crypto.phase1_dh_group && `DH ${crypto.phase1_dh_group}`, crypto.phase1_lifetime_seconds && `${Math.round(crypto.phase1_lifetime_seconds / 3600)} h`].filter(Boolean).join(" · ")],
    ["Phase 2", [crypto.phase2_encryption, crypto.phase2_hash, crypto.phase2_dh_group && `DH ${crypto.phase2_dh_group}`].filter(Boolean).join(" · ")],
    ["PFS", crypto.pfs_enabled == null ? "" : crypto.pfs_enabled ? "on" : "off"],
  ].filter(([, value]) => value);
  const findings = (state.result?.findings || []).filter((finding) =>
    /FRR-VPN-\d+/.test(finding.id) && finding.assessment_status !== "informational" && (!finding.context_name || finding.context_name === context?.context_name));
  if (!rows.length && !findings.length) return "";
  return `<h5>VPN settings in this ${escapeHtml(entityTagLabel("context"))}</h5>
    ${rows.length ? `<dl class="netmap-kv">${rows.map(([key, value]) => `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value)}</dd>`).join("")}</dl>
      <p class="muted-text">As the export states them for this ${escapeHtml(entityTagLabel("context"))}; it does not tie them to one tunnel.</p>` : ""}
    ${findings.length ? `<ul class="netmap-finding-list">${findings.slice(0, 5).map((finding) => `<li><a class="link-button" href="#finding=${encodeURIComponent(finding.id)}">${escapeHtml(finding.risk?.band ? `${finding.risk.band} · ` : "")}${escapeHtml(finding.title)}</a></li>`).join("")}</ul>` : '<p class="muted-text">No VPN finding in this review.</p>'}`;
}

function netmapGrip() {
  return '<div class="netmap-details-grip" data-netmap-resize role="separator" aria-orientation="vertical" aria-label="Drag to make the card wider or narrower; double-click to switch between narrow and wide" title="Drag to resize · double-click: narrow / wide" tabindex="0"></div>';
}

/** The details card's width: dragged by its left edge, remembered per browser. */
function netmapDetailsWidth() {
  if (typeof state.netmapDetailsWidth === "number") return state.netmapDetailsWidth;
  try {
    const saved = Number(localStorage.getItem("frrNetmapDetailsWidth"));
    state.netmapDetailsWidth = saved >= 280 ? saved : 340;
  } catch (error) {
    state.netmapDetailsWidth = 340;
  }
  return state.netmapDetailsWidth;
}

function netmapSetView(view) {
  state.netmapView = view;
  const svg = elements.netmapCard.querySelector(".netmap-svg");
  if (svg) svg.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
}

function netmapZoom(factor, centerX, centerY) {
  const view = state.netmapView;
  if (!view) return;
  const cx = centerX ?? view.x + view.w / 2;
  const cy = centerY ?? view.y + view.h / 2;
  const w = Math.min(Math.max(view.w * factor, 200), 12000);
  const scale = w / view.w;
  netmapSetView({ x: cx - (cx - view.x) * scale, y: cy - (cy - view.y) * scale, w, h: view.h * scale });
}

/** Full screen: the browser's own where available, a window-filling overlay otherwise. */
function netmapToggleFull() {
  const card = elements.netmapCard;
  if (document.fullscreenElement === card) {
    document.exitFullscreen?.();
    return;
  }
  if (card.classList.contains("netmap-maximized")) {
    card.classList.remove("netmap-maximized");
    paintNetworkMap();
    return;
  }
  if (card.requestFullscreen) {
    card.requestFullscreen().catch(() => {
      card.classList.add("netmap-maximized");
      paintNetworkMap();
    });
  } else {
    card.classList.add("netmap-maximized");
    paintNetworkMap();
  }
}

/** Save the map as it is shown (filters, selection, zoom) as a PNG for a report.
 * The page's stylesheet does not travel with the SVG, so every drawn element
 * carries its computed style into the copy first. */
function netmapDownload() {
  const svg = elements.netmapCard.querySelector(".netmap-svg");
  if (!svg) return;
  const copy = svg.cloneNode(true);
  const properties = ["fill", "stroke", "stroke-width", "stroke-dasharray", "opacity", "font-size", "font-weight", "font-family", "text-anchor", "filter"];
  const originals = svg.querySelectorAll("*");
  copy.querySelectorAll("*").forEach((element, index) => {
    const computed = getComputedStyle(originals[index]);
    element.setAttribute("style", properties.map((name) => `${name}:${computed.getPropertyValue(name)}`).join(";"));
  });
  const [x, y, w, h] = (svg.getAttribute("viewBox") || "0 0 1200 800").split(/\s+/).map(Number);
  const scale = Math.min(3, 2400 / w);
  copy.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  copy.setAttribute("width", String(Math.round(w * scale)));
  copy.setAttribute("height", String(Math.round(h * scale)));
  const background = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  Object.entries({ x, y, width: w, height: h, fill: getComputedStyle(document.body).backgroundColor || "#0e1520" }).forEach(([key, value]) => background.setAttribute(key, value));
  copy.insertBefore(background, copy.firstChild);
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)], { type: "image/svg+xml" }));
  const image = new Image();
  image.onload = () => {
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(w * scale);
    canvas.height = Math.round(h * scale);
    canvas.getContext("2d").drawImage(image, 0, 0);
    URL.revokeObjectURL(url);
    const map = netmapCurrent();
    const link = document.createElement("a");
    link.download = `network-map-${String(map?.context_name || "firewall").replace(/[^\w.-]+/g, "_")}.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  };
  image.src = url;
}

/** Jump to a zone, interface or router by name: select it and centre the view on it. */
function netmapFind(text) {
  const wanted = String(text || "").trim().toLowerCase();
  if (wanted) state.netmapHide = new Set();
  const map = netmapCurrent();
  if (!wanted || !map) return false;
  const node = map.nodes.find((item) => item.label.toLowerCase() === wanted)
    || map.nodes.find((item) => (item.interfaces || []).some((i) => i.name.toLowerCase() === wanted))
    || map.nodes.find((item) => item.kind !== "device" && item.label.toLowerCase().includes(wanted));
  if (!node) return false;
  const point = netmapLayout(map).get(node.id);
  const fit = netmapFit(netmapLayout(map));
  const width = Math.min(state.netmapView?.w || fit.w, fit.w * 0.55);
  const height = width * (fit.h / fit.w);
  state.netmapSelected = node.id;
  state.netmapFlow = null;
  state.netmapView = { x: point.x - width / 2, y: point.y - height / 2, w: width, h: height };
  paintNetworkMap();
  return true;
}
