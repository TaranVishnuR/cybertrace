"use strict";
// CyberTrace side panel. All evidence text is inserted with textContent (never
// innerHTML): evidence is untrusted and must not be able to run code here.

const $ = (s) => document.querySelector(s);
const state = { backend: "http://localhost:8000", officer: "officer-demo", caseInfo: null, caseId: null,
                events: {}, masked: new Set(), keyIds: new Set() };

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c !== undefined && c !== null) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}
const svgEl = (tag, attrs = {}, ...children) => {
  const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  for (const c of children) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
};

// replaceChildren() does not flatten arrays and prints null as "null"; this does both.
const fill = (node, ...kids) => node.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
const rupees = (x) => "Rs " + Number(x || 0).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const maskCode = (t) => t.replace(/(?<!\d)\d{4,8}(?!\d)/g, (m) => m.slice(0, 2) + "•".repeat(m.length - 2));
const short = (s, n = 90) => { s = String(s || "").replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n) + "…" : s; };

function setStatus(text, isError = false) { const s = $("#status"); s.textContent = text; s.className = "status" + (isError ? " err" : ""); }

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-Officer-Id": state.officer }, opts.headers || {});
  const res = await fetch(state.backend.replace(/\/$/, "") + path, Object.assign({}, opts, { headers }));
  const body = await res.json().catch(() => ({}));
  if (!res.ok) { const err = new Error(body.detail || res.statusText); err.status = res.status; throw err; }
  return body;
}

// ------------------------------------------------------------ source boxes
function sourceBox(eventId) {
  const ev = state.events[eventId];
  if (!ev) return el("div", { class: "source-box" }, "Source not loaded.");
  const ref = ev.source_ref;
  const where = ref.line_start ? `line ${ref.line_start}${ref.line_end && ref.line_end !== ref.line_start ? "–" + ref.line_end : ""}`
    : ref.row ? (ref.page ? `page ${ref.page}, table row ${ref.row}` : `sheet ${ref.sheet}, row ${ref.row}`)
    : ref.bubble ? `chat bubble ${ref.bubble}`
    : ref.record ? `record ${ref.record}${ref.event_record_id ? ", EventRecordID " + ref.event_record_id : ""}`
    : ref.mime_part ? `MIME part ${ref.mime_part}` : "whole file";
  let excerpt = ref.excerpt || "";
  if (state.masked.has(eventId)) excerpt = maskCode(excerpt);
  return el("div", { class: "source-box" },
    el("b", {}, ref.source_name), ` · ${where} · SHA-256 `, el("code", {}, (ref.sha256 || "").slice(0, 16) + "…"),
    el("pre", {}, excerpt.length > 600 ? excerpt.slice(0, 600) + "…" : excerpt));
}

function sourcesToggle(eventIds) {
  const ids = (eventIds || []).filter((id) => state.events[id]);
  if (!ids.length) return null;
  const holder = el("div");
  const btn = el("button", { class: "linkbtn", onclick: () => {
    if (holder.childElementCount) { holder.replaceChildren(); btn.textContent = `Show source (${ids.length})`; return; }
    holder.replaceChildren(...ids.slice(0, 6).map(sourceBox));
    btn.textContent = "Hide source";
  } }, `Show source (${ids.length})`);
  return el("div", {}, btn, holder);
}

// -------------------------------------------------------------- case state
async function loadCase() {
  if (!state.caseId) return;
  try {
    const c = await api(`/cases/${state.caseId}`);
    const events = await api(`/cases/${state.caseId}/events`);
    state.caseInfo = c;
    state.events = Object.fromEntries(events.map((e) => [e.event_id, e]));
    const processed = new Set(events.map((e) => e.evidence_id));
    const done = c.evidence.filter((ev) => processed.has(ev.evidence_id)).length;
    $("#case-bar").replaceChildren(el("b", {}, `Complaint ${c.ncrp_complaint_no}`),
      ` · ${c.category} · ${c.evidence.length} file(s), ${done} processed`);
    $("#btn-process").disabled = c.evidence.length === 0;
    $("#btn-analyse").disabled = events.length === 0;
    $("#btn-report").disabled = events.length === 0;
    renderEvidence(c, events);
  } catch (e) {
    setStatus(`Cannot load complaint: ${e.message}. Is the backend running at ${state.backend}?`, true);
  }
}

async function processEvidence() {
  const c = state.caseInfo;
  let ok = 0; const problems = [];
  for (const [i, ev] of c.evidence.entries()) {
    setStatus(`Processing ${i + 1}/${c.evidence.length}: ${ev.original_name}…`);
    try { await api(`/evidence/${ev.evidence_id}/ingest`, { method: "POST" }); ok++; }
    catch (e) { problems.push(`${ev.original_name}: ${e.message}`); }
  }
  setStatus(`${ok} file(s) processed.` + (problems.length ? ` Skipped: ${problems.join("; ")}` : ""), problems.length > 0 && ok === 0);
  await loadCase();
}

async function analyse() {
  setStatus("Analysing…");
  try {
    await api(`/cases/${state.caseId}/playbooks/run`, { method: "POST" });
    const [analysis, graph] = await Promise.all([api(`/cases/${state.caseId}/analysis`), api(`/cases/${state.caseId}/graph`)]);
    await loadCase();
    state.masked = new Set(analysis.playbooks.flatMap((pb) => pb.stages.filter((s) => s.stage === "otp_shared").flatMap((s) => s.event_ids)));
    const matched = analysis.playbooks.filter((pb) => pb.matched);
    state.keyIds = new Set((matched.length ? matched : analysis.playbooks).flatMap((pb) => pb.event_ids));
    renderSummary(analysis);
    renderTimeline(analysis);
    renderGraph(graph, analysis);
    $("#tabs").hidden = false;
    showTab("summary");
    setStatus(`Analysed ${analysis.event_count} events.`);
  } catch (e) { setStatus(`Analysis failed: ${e.message}`, true); }
}

function openReport() {
  const url = `${state.backend.replace(/\/$/, "")}/cases/${state.caseId}/report?officer=${encodeURIComponent(state.officer)}`;
  chrome.tabs.create({ url });
}

// ---------------------------------------------------------------- renderers
function renderSummary(a) {
  const out = [];
  const matched = a.playbooks.filter((pb) => pb.matched);
  const shown = matched.length ? matched : a.playbooks;
  if (!matched.length) out.push(el("p", { class: "muted" }, `No scenario pattern matched (checked: ${a.playbooks.map((pb) => pb.title).join("; ")}).`));
  for (const pb of shown) {
    const s = pb.summary;
    const kpis = s.cards
      ? s.cards.map((c) => el("div", { class: "kpi" }, c.label, el("b", {}, c.value)))
      : [el("div", { class: "kpi" }, "Amount lost", el("b", {}, rupees(s.total_loss))),
         el("div", { class: "kpi" }, "Payee UPI IDs", el("b", {}, String(s.payees.length))),
         el("div", { class: "kpi" }, "Clusters", el("b", {}, String(a.clusters.length))),
         el("div", { class: "kpi" }, "Conflicts / gaps", el("b", {}, `${a.timeline.conflicts.length} / ${a.timeline.gaps.length}`))];
    out.push(el("div", { class: "verdict" + (pb.matched ? "" : " low") },
      el("div", { class: "muted" }, pb.title),
      el("div", { class: "big" }, pb.matched ? `Pattern matched · ${pb.confidence} confidence` : "Pattern not matched"),
      el("div", { class: "muted" }, `${s.stages_matched} steps found`),
      el("div", { class: "kpis" }, kpis)));

    if (pb.alerts.length) out.push(el("h3", {}, "Recommended actions"));
    for (const al of pb.alerts) {
      let title, lines = [];
      if (al.type === "freeze_request") {
        title = `Freeze request · ${al.payee}`;
        lines = [`${rupees(al.total_amount)} · ${al.payee_app_bank}`, `UPI ref: ${al.upi_refs.join(", ") || "—"}`, ...al.when];
      } else if (al.type === "phishing_url") {
        title = "Phishing link takedown"; lines = [al.url, al.imitates ? `Imitates ${al.imitates}` : "", `Seen in ${al.files.length} file(s)`];
      } else if (al.type === "fraud_number") {
        title = "Fraud phone number"; lines = [al.phone, `Seen in ${al.files.length} file(s)`];
      } else {
        title = al.title || al.type; lines = al.lines || [];
      }
      out.push(el("div", { class: "card" },
        el("div", { class: "row" }, el("b", {}, title), el("span", { class: `pill ${al.priority}` }, al.priority)),
        lines.filter(Boolean).map((l) => el("div", { class: "muted" }, l)),
        el("div", { class: "muted" }, al.action), sourcesToggle(al.event_ids)));
    }

    out.push(el("h3", {}, "How it happened"));
    pb.stages.forEach((st, i) => out.push(el("div", { class: "stage " + (st.matched ? "yes" : "no") },
      el("span", { class: "mark" }, st.matched ? "✔" : "–"),
      el("div", {}, el("div", {}, `${i + 1}. ${st.label}`), st.notes.map((n) => el("div", { class: "muted" }, n)),
         st.matched ? sourcesToggle(st.event_ids) : null))));
    out.push(el("p", { class: "muted" }, pb.note));
  }
  fill($("#tab-summary"), ...out);
}

function renderTimeline(a) {
  const t = a.timeline;
  const issues = [];
  for (const c of t.conflicts) issues.push(el("div", { class: "card" }, el("span", { class: "pill warning" }, c.type), " ", c.reason, sourcesToggle(c.event_ids)));
  for (const g of t.gaps) issues.push(el("div", { class: "card" }, el("span", { class: "pill info" }, "gap"), " ", g.reason, sourcesToggle([g.after_event_id, g.before_event_id])));
  const keyOnly = el("input", { type: "checkbox", checked: "" });
  const list = el("div", { class: "tl" });
  const draw = () => {
    const all = t.timeline.filter((r) => !keyOnly.checked || state.keyIds.has(r.event_id));
    // collapse runs of the same action in the same file (e.g. 140 failed logons) into one row
    const rows = [];
    for (const r of all) {
      const last = rows[rows.length - 1];
      if (last && last.r.action === r.action && last.r.source === r.source && !["message", "debit", "credit"].includes(r.action)) {
        last.more.push(r);
      } else rows.push({ r, more: [] });
    }
    fill(list, rows.map(({ r, more }) => {
      const ev = state.events[r.event_id] || {};
      const attrs = ev.attributes || {};
      let text = r.action;
      if (r.action === "message") text = short(state.masked.has(r.event_id) ? maskCode(ev.source_ref.excerpt) : ev.source_ref.excerpt);
      if (attrs.amount) text = `${r.action} ${rupees(attrs.amount)}` + (attrs.counterparty_vpa ? ` → ${attrs.counterparty_vpa}` : "");
      if (attrs.subject) text = `e-mail: ${attrs.subject}`;
      if (attrs.platform === "cert_logs" || attrs.platform === "windows_events") text = short(ev.source_ref.excerpt, 110);
      return el("div", { class: "item" + (state.keyIds.has(r.event_id) ? " key" : "") + (r.time_precision === "date" ? " inferred" : "") },
        el("div", { class: "when" }, r.timestamp_display + (r.tz_assumed ? " †" : "")),
        el("div", { class: "src" }, `${r.source}${r.actor ? " · " + r.actor : ""}`),
        el("div", { class: "txt" }, text),
        more.length ? el("div", { class: "muted" }, `+${more.length} more like this, until ${more[more.length - 1].timestamp_display}`) : null,
        (r.window_basis || []).map((b) => el("div", { class: "muted" }, `${b.bound === "not_before" ? "Not before" : "Not after"}: ${b.reason}`)),
        sourcesToggle([r.event_id, ...more.map((m) => m.event_id)]));
    }));
  };
  keyOnly.addEventListener("change", draw);
  draw();
  fill($("#tab-timeline"), 
    el("h3", {}, `Inconsistencies (${issues.length})`), issues.length ? issues : el("div", { class: "muted" }, "None found."),
    el("h3", {}, "Timeline"), el("label", { class: "muted" }, keyOnly, " Key events only"), list,
    el("p", { class: "muted" }, "† no time zone in the source: read as IST, except organisation logs (shown in their own local time). Dashed dots: date-only rows placed in an inferred window."));
}

const PALETTE = ["#2f6fb5", "#c2571a", "#2e8b57", "#8e44ad", "#5d6d7e", "#b7950b", "#17a2b8"];

function renderGraph(graph, a) {
  let g = graph;
  const MAX_EVENTS = 40;
  // The graph shows links BETWEEN files: keep identifiers seen in two or more files.
  const crossIds = new Set(g.nodes.filter((n) => n.data.kind === "entity" && n.data.source_count >= 2 && !n.data.hub).map((n) => n.data.id));
  const multi = a.clusters.filter((c) => c.sources.length >= 2);
  const crossNodes = g.nodes.filter((n) => crossIds.has(n.data.id));
  if (crossNodes.length && crossNodes.every((n) => n.data.entity_type === "host")) {
    fill($("#tab-graph"), el("h3", {}, "Evidence graph"),
      el("p", { class: "muted" }, `These files are linked only by the computer they came from (${crossNodes.map((n) => n.data.label).join(", ")}): they are logs of the same machine. The attack itself is in the Summary and Timeline tabs.`));
    return;
  }
  if (!crossIds.size) {
    fill($("#tab-graph"), el("h3", {}, "Evidence graph"),
      el("p", { class: "muted" }, "No phone number, UPI ID, link, e-mail address or IP appears in more than one evidence file, so there are no cross-file links to draw. For single-source logs, see the Summary and Timeline tabs."));
    return;
  }
  g = { nodes: g.nodes.filter((n) => n.data.kind === "event" || crossIds.has(n.data.id)),
        edges: g.edges.filter((e) => crossIds.has(e.data.target)) };
  const linked = new Set(g.edges.map((e) => e.data.source));
  let events = g.nodes.filter((n) => n.data.kind === "event" && linked.has(n.data.id));
  let trimmed = 0;
  if (events.length > MAX_EVENTS) {
    // Log cases have hundreds of linked events: draw the pattern's own events first,
    // then events whose identifiers also appear in another file.
    const rank = (n) => (state.keyIds.has(n.data.event_id) ? 0 : 1);
    const keep = events.slice().sort((x, y) => rank(x) - rank(y)).slice(0, MAX_EVENTS);
    trimmed = events.length - keep.length;
    events = keep;
  }
  events.sort((x, y) => (x.data.source + x.data.timestamp_utc).localeCompare(y.data.source + y.data.timestamp_utc));
  const drawn = new Set(events.map((n) => n.data.id));
  const edges = g.edges.filter((e) => drawn.has(e.data.source));
  const usedEnts = new Set(edges.map((e) => e.data.target));
  const ents = g.nodes.filter((n) => n.data.kind === "entity" && usedEnts.has(n.data.id));
  const sources = [...new Set(events.map((n) => n.data.source))];
  const color = Object.fromEntries(sources.map((s, i) => [s, PALETTE[i % PALETTE.length]]));
  const W = Math.max(300, Math.min(document.body.clientWidth - 24, 460)), H = W, cx = W / 2, cy = H / 2;
  const pos = {};
  events.forEach((n, i) => { const t = (2 * Math.PI * i) / events.length - Math.PI / 2; pos[n.data.id] = [cx + W * 0.42 * Math.cos(t), cy + H * 0.42 * Math.sin(t)]; });
  ents.forEach((n, i) => { const t = (2 * Math.PI * i) / Math.max(ents.length, 1) - Math.PI / 2; const r = ents.length > 1 ? W * 0.2 : 0;
                           pos[n.data.id] = [cx + r * Math.cos(t), cy + r * Math.sin(t)]; });
  const svg = svgEl("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Evidence graph" });
  const detail = el("div");
  for (const e of edges) {
    const [a1, b1] = [pos[e.data.source], pos[e.data.target]];
    if (a1 && b1) svg.append(svgEl("line", { x1: a1[0], y1: a1[1], x2: b1[0], y2: b1[1], stroke: "#c3c9d4", "stroke-width": 1 }));
  }
  for (const n of ents) {
    const [x, y] = pos[n.data.id];
    const raw = n.data.label.replace(/^https?:\/\//, ""); const label = raw.length > 22 ? raw.slice(0, 21) + "…" : raw;
    const grp = svgEl("g", {}, svgEl("title", {}, `${n.data.entity_type}: ${n.data.label} (in ${n.data.source_count} files)`),
      svgEl("rect", { x: x - 7, y: y - 7, width: 14, height: 14, rx: 3, fill: n.data.hub ? "#bbb" : "#1d3a6e", transform: `rotate(45 ${x} ${y})` }),
      svgEl("text", { x, y: y + 18, "text-anchor": "middle", fill: "#1d2330" }, label));
    svg.append(grp);
  }
  for (const n of events) {
    const [x, y] = pos[n.data.id];
    const key = state.keyIds.has(n.data.event_id);
    const c = svgEl("circle", { cx: x, cy: y, r: key ? 7 : 5, fill: color[n.data.source], stroke: key ? "#111" : "#fff", "stroke-width": key ? 2.5 : 2, style: "cursor:pointer" },
      svgEl("title", {}, `${n.data.source}\n${n.data.label}${n.data.actor ? " · " + n.data.actor : ""}`));
    c.addEventListener("click", () => detail.replaceChildren(sourceBox(n.data.event_id)));
    svg.append(c);
  }
  const hidden = g.nodes.filter((n) => n.data.kind === "event").length - events.length - trimmed;
  fill($("#tab-graph"), 
    el("h3", {}, "Evidence graph"),
    el("div", { class: "muted" }, "Diamonds: identifiers found in two or more files (phone numbers, UPI IDs, links, e-mail addresses, accounts, computers). Dots: events, coloured by file; black ring = part of the matched pattern. Click a dot for its source."),
    svg,
    el("div", { class: "legend" }, sources.map((s) => el("span", {}, el("i", { style: `background:${color[s]}` }), s))),
    hidden ? el("div", { class: "muted" }, `${hidden} event(s) share nothing with other evidence and are not drawn.`) : null,
    trimmed ? el("div", { class: "muted" }, `${trimmed} more linked event(s) not drawn, to keep the graph readable (pattern events shown first).`) : null,
    detail,
    el("h3", {}, "Clusters across files"),
    multi.length ? multi.map((c) => el("div", { class: "card" }, el("b", {}, `${c.cluster_id}: ${c.event_count} events in ${c.sources.length} files`),
      c.bridging_entities.filter((b) => b.sources.length >= 2).map((b) => el("div", { class: "muted" }, b.reason))))
      : el("div", { class: "muted" }, "None."));
}

function renderEvidence(c, events) {
  const counts = {};
  for (const e of events) counts[e.evidence_id] = (counts[e.evidence_id] || 0) + 1;
  const rows = c.evidence.map((ev) => {
    const status = el("span", { class: "muted" }, "—");
    const btn = el("button", { class: "linkbtn", onclick: async () => {
      try { const r = await api(`/evidence/${ev.evidence_id}/verify`, { method: "POST" });
            status.className = r.ok ? "ok" : "bad"; status.textContent = r.ok ? "✔ unchanged" : "✘ CHANGED"; }
      catch (e) { status.className = "bad"; status.textContent = e.message; }
    } }, "check");
    return el("tr", {}, el("td", {}, ev.original_name), el("td", {}, String(counts[ev.evidence_id] || 0)),
      el("td", {}, el("code", {}, ev.sha256.slice(0, 12) + "…")), el("td", {}, status, " ", btn));
  });
  fill($("#tab-evidence"), el("h3", {}, "Evidence files"),
    el("table", {}, el("tr", {}, el("th", {}, "File"), el("th", {}, "Events"), el("th", {}, "SHA-256"), el("th", {}, "Integrity")), rows),
    el("p", { class: "muted" }, "Originals are read-only; analysis uses working copies. Every check is written to the audit log."));
}

function showTab(name) {
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll("main section").forEach((s) => { s.hidden = s.id !== `tab-${name}`; });
}

// ------------------------------------------------------------------- wiring
async function init() {
  const saved = await chrome.storage.local.get(["backend", "officer"]);
  if (saved.backend) state.backend = saved.backend;
  if (saved.officer) state.officer = saved.officer;
  $("#backend").value = state.backend;
  $("#officer").value = state.officer;
  $("#backend").addEventListener("change", (e) => { state.backend = e.target.value; chrome.storage.local.set({ backend: state.backend }); loadCase(); });
  $("#officer").addEventListener("change", (e) => { state.officer = e.target.value; chrome.storage.local.set({ officer: state.officer }); });
  $("#settings-toggle").addEventListener("click", () => { $("#settings").hidden = !$("#settings").hidden; });
  $("#btn-process").addEventListener("click", processEvidence);
  $("#btn-analyse").addEventListener("click", analyse);
  $("#btn-report").addEventListener("click", openReport);
  document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

  const pick = (cur) => {
    if (!cur || cur.caseId === state.caseId) return;
    state.caseId = cur.caseId;
    $("#tabs").hidden = true;
    document.querySelectorAll("main section").forEach((s) => s.replaceChildren());
    setStatus("");
    loadCase();
  };
  pick((await chrome.storage.session.get("currentCase")).currentCase);
  chrome.storage.onChanged.addListener((changes, area) => { if (area === "session" && changes.currentCase) pick(changes.currentCase.newValue); });
}

init();
