// Render dashboard data with textContent to prevent XSS
"use strict";

const S = { user: null, csrf: null };
const $ = (sel) => document.querySelector(sel);
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

function h(tag, attrs, ...kids) {
  const el = document.createElementNS(tag.startsWith("svg:") ? "http://www.w3.org/2000/svg" : "http://www.w3.org/1999/xhtml",
    tag.replace("svg:", ""));
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.setAttribute("class", v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const chip = (cls, text) => h("span", { class: `chip ${cls}` }, text);
const sev = (s) => chip(`sev-${s}`, s);
const dec = (d) => chip(`dec-${d}`, d);
const st = (s) => chip(`st st-${s}`, s.replace("_", " "));
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "—");
const can = (...roles) => S.user && roles.includes(S.user.role);

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  if (opts.method && opts.method !== "GET" && S.csrf) headers["X-CSRF-Token"] = S.csrf;
  const res = await fetch(path, { method: opts.method || "GET", headers, body: opts.body, credentials: "same-origin" });
  if (opts.raw && res.ok) return res;
  let data = {};
  try { data = await res.json(); } catch (_) {  }
  if (!res.ok) {
    const err = new Error((data.error && data.error.message) || `Request failed (${res.status})`);
    err.code = data.error && data.error.code; err.status = res.status;
    if (res.status === 401 && path !== "/api/auth/login") { showLogin(err.message); }
    throw err;
  }
  return data;
}

function flash(msg, isErr) {
  const f = $("#flash"); f.replaceChildren(h("div", { class: "msg" + (isErr ? " err" : "") }, msg));
  setTimeout(() => { if (f.firstChild && f.firstChild.textContent === msg) f.replaceChildren(); }, 7000);
}
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { flash(`${e.code ? e.code + ": " : ""}${e.message}`, true); } };

function confirmDialog(title, bodyNodes, okLabel = "Confirm", danger = false) {
  return new Promise((resolve) => {
    const m = $("#modal");
    $("#modal-title").textContent = title;
    $("#modal-body").replaceChildren(...bodyNodes);
    const ok = $("#modal-ok"); ok.textContent = okLabel; ok.className = danger ? "danger" : "primary";
    m.returnValue = "";
    m.onclose = () => resolve(m.returnValue === "ok");
    m.showModal();
  });
}

function showLogin(msg) {
  S.user = null; S.csrf = null;
  $("#app-view").classList.add("hidden"); $("#login-view").classList.remove("hidden");
  $("#login-error").textContent = msg || "";
}
$("#login-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  try {
    const r = await api("/api/auth/login", { method: "POST", json: { username: fd.get("username"), password: fd.get("password") } });
    S.user = r.user; S.csrf = r.csrf; ev.target.reset(); boot();
  } catch (e) { $("#login-error").textContent = e.message; }
});
$("#logout").addEventListener("click", guard(async () => { await api("/api/auth/logout", { method: "POST" }); showLogin(); }));

const ROUTES = [
  { path: "overview", label: "Overview", roles: ["admin", "analyst", "viewer"], view: viewOverview },
  { path: "scan", label: "New scan", roles: ["admin", "analyst"], view: viewNewScan },
  { path: "incidents", label: "Incidents", roles: ["admin", "analyst", "viewer"], view: viewIncidents },
  { path: "scans", label: "Scan history", roles: ["admin", "analyst", "viewer"], view: viewScans },
  { path: "bypass", label: "Bypass requests", roles: ["admin", "analyst"], view: viewBypass },
  { path: "reports", label: "Trends & reports", roles: ["admin", "analyst", "viewer"], view: viewReports },
  { sep: "Settings", roles: ["admin", "analyst"] },
  { path: "tokens", label: "CLI tokens", roles: ["admin", "analyst"], view: viewTokens },
  { path: "allowlist", label: "Allowlist", roles: ["admin", "analyst"], view: viewAllowlist },
  { path: "config", label: "Rules & thresholds", roles: ["admin", "analyst"], view: viewConfig },
  { path: "users", label: "Users", roles: ["admin"], view: viewUsers },
  { path: "audit", label: "Audit log", roles: ["admin"], view: viewAudit },
];
const DETAIL = { incident: viewIncident, scan: viewScan };

function renderNav(active) {
  $("#nav").replaceChildren(...ROUTES.filter((r) => r.roles.includes(S.user.role)).map((r) =>
    r.sep ? h("div", { class: "sep" }, r.sep)
      : h("a", { href: `#/${r.path}`, class: r.path === active ? "active" : null }, r.label)));
}

async function route() {
  if (!S.user) return;
  const [, name = "overview", id] = location.hash.split("/");
  const r = ROUTES.find((x) => x.path === name);
  const content = $("#content"); content.replaceChildren(h("p", { class: "muted" }, "Loading…"));
  $("#page-actions").replaceChildren(); $("#flash").replaceChildren();
  renderNav(r ? r.path : name === "incident" ? "incidents" : name === "scan" && id ? "scans" : name);
  try {
    if (id && DETAIL[name]) await DETAIL[name](content, decodeURIComponent(id));
    else if (r && r.roles.includes(S.user.role)) { $("#page-title").textContent = r.label; await r.view(content); }
    else { $("#page-title").textContent = "Not available"; content.replaceChildren(h("p", {}, "This page is not available for your role.")); }
  } catch (e) {
    content.replaceChildren(h("div", { class: "panel" }, h("p", { class: "error" }, `${e.code || "ERROR"}: ${e.message}`)));
  }
}
window.addEventListener("hashchange", route);

async function boot() {
  try {
    const me = await api("/api/auth/me");
    S.user = me.user; S.csrf = me.csrf;
  } catch (_) { return showLogin(); }
  $("#login-view").classList.add("hidden"); $("#app-view").classList.remove("hidden");
  $("#who").textContent = `${S.user.username} · ${S.user.role}`;
  if (!location.hash) location.hash = "#/overview"; else route();
}

function stackedDaily(daily) {
  const W = 640, H = 180, P = 28;
  if (!daily.length) return h("p", { class: "muted" }, "No scans in this period yet.");
  const max = Math.max(1, ...daily.map((d) => d.scans));
  const bw = Math.max(6, Math.min(36, (W - P * 2) / daily.length - 6));
  const svg = h("svg:svg", { viewBox: `0 0 ${W} ${H + 24}`, width: "100%", role: "img", "aria-label": "Scans per day by decision" });
  svg.appendChild(h("svg:line", { x1: P, y1: H, x2: W - 6, y2: H, stroke: "#e3e0da" }));
  daily.forEach((d, i) => {
    const x = P + i * ((W - P * 2) / daily.length) + 3;
    let y = H;
    for (const [k, cls] of [["passed", "pass"], ["warned", "warn"], ["blocked", "block"]]) {
      const v = d[k] || 0; const bh = (v / max) * (H - 16);
      if (v) { y -= bh; svg.appendChild(h("svg:rect", { x, y, width: bw, height: bh, class: `bar ${cls}`, rx: 2 },
        h("svg:title", {}, `${d.d}: ${v} ${k}`))); }
    }
    if (daily.length <= 14 || i % Math.ceil(daily.length / 10) === 0)
      svg.appendChild(h("svg:text", { x: x + bw / 2, y: H + 16, "text-anchor": "middle" }, d.d.slice(5)));
  });
  svg.appendChild(h("svg:text", { x: 2, y: 12 }, String(max)));
  return h("div", {}, svg, h("div", { class: "legend" },
    h("span", {}, h("i", { class: "lg-block" }), "BLOCK"), h("span", {}, h("i", { class: "lg-warn" }), "WARN"),
    h("span", {}, h("i", { class: "lg-pass" }), "PASS")));
}
function hbars(items, label, value) {
  if (!items.length) return h("p", { class: "muted" }, "No data yet.");
  const max = Math.max(...items.map(value));
  return h("div", {}, items.map((it) => h("div", { class: "hbar-row" },
    h("span", {}, label(it)),
    h("svg:svg", { viewBox: "0 0 100 10", preserveAspectRatio: "none", height: 12, width: "100%" },
      h("svg:rect", { x: 0, y: 0, height: 10, width: Math.max(1, (value(it) / max) * 100), class: "bar", rx: 1 })),
    h("span", { class: "mono" }, value(it)))));
}

async function viewOverview(el) {
  const t = await api("/api/trends?days=30");
  const open = (t.incidents_by_status.open || 0) + (t.incidents_by_status.reopened || 0) + (t.incidents_by_status.investigating || 0);
  const kpi = (v, l) => h("div", { class: "kpi" }, h("div", { class: "v" }, v), h("div", { class: "l" }, l));
  const inc = await api("/api/incidents?limit=8&status=open");
  el.replaceChildren(
    h("div", { class: "grid kpis" },
      kpi(open, "Open incidents"), kpi(t.incidents_total, "Incidents (all time)"),
      kpi(`${Math.round(t.recurrence_rate * 100)}%`, "Recurrence rate"),
      kpi(t.mttr_hours === null ? "—" : `${t.mttr_hours}h`, "Mean time to resolve"),
      kpi(t.bypasses.redeemed, "Bypasses used"), kpi(`${t.scan_latency_ms.avg} ms`, "Avg scan latency")),
    h("div", { class: "grid two" },
      h("div", { class: "panel" }, h("h2", {}, "Scans per day (30 days)"), stackedDaily(t.daily)),
      h("div", { class: "panel" }, h("h2", {}, "Findings by rule"), hbars(t.by_rule.slice(0, 8), (r) => `${r.rule_id} ${r.rule_name}`, (r) => r.n))),
    h("div", { class: "panel" }, h("h2", {}, "Newest open incidents"), incidentTable(inc.items)));
}

function incidentTable(items) {
  if (!items.length) return h("p", { class: "muted" }, "No incidents match.");
  return h("table", {}, h("thead", {}, h("tr", {}, ["Severity", "Rule", "Value", "Last file", "Status", "Seen", "Last seen"].map((c) => h("th", {}, c)))),
    h("tbody", {}, items.map((i) => h("tr", { class: "click", tabindex: 0, onclick: () => (location.hash = `#/incident/${i.id}`),
      onkeydown: (e) => { if (e.key === "Enter") location.hash = `#/incident/${i.id}`; } },
      h("td", {}, sev(i.severity)), h("td", {}, `${i.rule_id} · ${i.rule_name}`), h("td", { class: "mono" }, i.redacted),
      h("td", { class: "mono" }, i.last_file || "—"), h("td", {}, st(i.status)),
      h("td", {}, `${i.occurrences}×${i.recurrences ? ` (${i.recurrences} recur.)` : ""}`), h("td", {}, when(i.last_seen))))));
}

async function viewIncidents(el) {
  const f = { status: "", severity: "", q: "" };
  const list = h("div", { class: "panel" });
  const load = guard(async () => {
    const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v));
    list.replaceChildren(incidentTable((await api(`/api/incidents?${qs}`)).items));
  });
  const sel = (key, opts) => h("select", { onchange: (e) => { f[key] = e.target.value; load(); }, "aria-label": key },
    opts.map(([v, l]) => h("option", { value: v }, l)));
  el.replaceChildren(
    h("div", { class: "row panel" },
      sel("status", [["", "Any status"], ...["open", "reopened", "investigating", "rotated", "resolved", "false_positive"].map((s) => [s, s.replace("_", " ")])]),
      sel("severity", [["", "Any severity"], ...["critical", "high", "medium", "low"].map((s) => [s, s])]),
      h("input", { placeholder: "Search file or rule…", maxlength: 100, "aria-label": "search",
        oninput: (e) => { f.q = e.target.value; clearTimeout(load.t); load.t = setTimeout(load, 300); } })),
    list);
  await load();
}

function evidence(f) {
  return h("dl", { class: "evidence" },
    h("dt", {}, "Rule"), h("dd", {}, `${f.rule_id} — ${f.rule_name} `, sev(f.severity)),
    h("dt", {}, "Location"), h("dd", { class: "mono" }, `${f.file}:${f.line}${f.col ? ":" + f.col : ""}${f.commit_sha ? "  @ " + f.commit_sha.slice(0, 10) : ""}`),
    h("dt", {}, "Redacted value"), h("dd", { class: "mono" }, f.redacted),
    f.fingerprint ? [h("dt", {}, "Fingerprint"), h("dd", { class: "mono" }, f.fingerprint)] : null,
    h("dt", {}, "Confidence / entropy"), h("dd", {}, `${f.confidence} · ${f.entropy} bits/char · ${f.length} chars`),
    f.snippet !== undefined ? [h("dt", {}, "Line (redacted)"), h("dd", {}, h("div", { class: "code" }, f.snippet))] : null,
    h("dt", {}, "Why flagged"), h("dd", {}, h("ul", { class: "reasons" }, f.reasons.map((r) => h("li", {}, r)))),
    f.suppressed ? [h("dt", {}, "Suppressed"), h("dd", {}, f.suppressed_reason)]
      : [h("dt", {}, "Recommended action"), h("dd", {}, f.remediation)]);
}

async function viewIncident(el, id) {
  const d = await api(`/api/incidents/${encodeURIComponent(id)}`);
  const i = d.incident;
  $("#page-title").replaceChildren(`Incident · ${i.rule_name} `, sev(i.severity), " ", st(i.status));
  const doTransition = (to) => guard(async () => {
    const note = h("textarea", { maxlength: 500, placeholder: "Note (what was done / why)", class: "" });
    note.style.minHeight = "80px";
    const nodes = [h("p", {}, `Move incident from "${i.status}" to "${to.replace("_", " ")}"?`), note];
    let allow = null;
    if (to === "rotated") nodes.push(h("p", { class: "muted" }, "Confirm the credential was revoked/rotated at the provider — removing it from code alone is not enough."));
    if (to === "false_positive") { allow = h("input", { type: "checkbox" }); nodes.push(h("label", { class: "row" }, allow, "Also allowlist this fingerprint (admin)")); }
    if (!(await confirmDialog("Change incident status", nodes, "Confirm", to === "false_positive"))) return;
    await api(`/api/incidents/${encodeURIComponent(id)}/transition`, { method: "POST",
      json: { to, note: note.value, confirm: true, allowlist: allow ? allow.checked : false } });
    flash(`Incident moved to ${to}.`); route();
  });
  const actions = can("admin", "analyst") ? d.allowed_transitions.filter((t) => t !== "false_positive" || can("admin"))
    .map((t) => h("button", { class: t === "false_positive" ? "" : "primary", onclick: doTransition(t) }, `→ ${t.replace("_", " ")}`)) : [];
  if (can("admin", "analyst") && ["open", "reopened", "investigating"].includes(i.status))
    actions.push(h("button", { onclick: () => requestBypass([i.id]) }, "Request commit bypass"));
  $("#page-actions").replaceChildren(h("div", { class: "row" }, actions));
  el.replaceChildren(
    h("div", { class: "grid two" },
      h("div", { class: "panel" }, h("h2", {}, "Summary"), h("dl", { class: "evidence" },
        h("dt", {}, "Redacted value"), h("dd", { class: "mono" }, i.redacted),
        i.fingerprint ? [h("dt", {}, "Fingerprint"), h("dd", { class: "mono" }, i.fingerprint)] : null,
        h("dt", {}, "First seen"), h("dd", {}, when(i.first_seen)), h("dt", {}, "Last seen"), h("dd", {}, when(i.last_seen)),
        h("dt", {}, "Occurrences"), h("dd", {}, `${i.occurrences} (recurred after resolution ${i.recurrences}×)`),
        h("dt", {}, "Resolved"), h("dd", {}, when(i.resolved_at)))),
      h("div", { class: "panel" }, h("h2", {}, "History"), h("ul", { class: "timeline" }, d.events.map((e) =>
        h("li", {}, h("strong", {}, `${e.from_status ? e.from_status + " → " : ""}${e.to_status}`), " · ", e.actor, " · ",
          h("span", { class: "muted" }, when(e.at)), e.note ? h("div", { class: "muted" }, e.note) : null))))),
    h("div", { class: "panel" }, h("h2", {}, `Evidence (${d.occurrences.length} occurrence${d.occurrences.length === 1 ? "" : "s"})`),
      d.occurrences.slice(0, 5).map((f) => h("div", { class: "panel" }, evidence(f),
        h("p", { class: "muted" }, "Scan: ", h("a", { href: `#/scan/${f.scan_id}` }, f.scan_id.slice(0, 8)), " · ", when(f.created_at))))));
}

async function requestBypass(ids) {
  const j = h("textarea", { maxlength: 1000, placeholder: "Why must this commit go through? (min 20 chars)" });
  j.style.minHeight = "90px";
  if (!(await confirmDialog("Request commit bypass", [h("p", { class: "muted" },
    "An admin (not you) must approve. You will receive a one-time code valid for a few hours, usable only for these findings."), j], "Submit request"))) return;
  await guard(async () => {
    await api("/api/bypass", { method: "POST", json: { incident_ids: ids, justification: j.value } });
    flash("Bypass requested. An admin will review it."); })();
}

async function viewNewScan(el) {
  const ta = h("textarea", { placeholder: "Paste a config file, .env, or source snippet here. Content is scanned in memory and never stored.", maxlength: 524288 });
  const name = h("input", { value: "pasted.env", maxlength: 120, "aria-label": "filename" });
  const file = h("input", { type: "file", "aria-label": "file" });
  const out = h("div");
  const show = (r) => out.replaceChildren(h("div", { class: `banner ${r.decision}` }, dec(r.decision), " ", r.decision_reason,
    h("div", { class: "muted" }, `${r.summary.active} active · ${r.summary.suppressed} suppressed · ${r.new_incidents} new incident(s) · ${r.recurrences} recurrence(s) `,
      h("a", { href: `#/scan/${r.scan_id}` }, "View evidence →"))));
  el.replaceChildren(h("div", { class: "panel" },
    h("div", { class: "row" }, h("label", { class: "field" }, "File name (sets type)", name)), h("p"), ta,
    h("div", { class: "row" }, h("button", { class: "primary", onclick: guard(async () => {
      show(await api("/api/scans/text", { method: "POST", json: { filename: name.value, content: ta.value } })); }) }, "Scan text"),
      h("span", { class: "spacer" }), file,
      h("button", { onclick: guard(async () => {
        if (!file.files[0]) throw new Error("Choose a file first.");
        const fd = new FormData(); fd.append("file", file.files[0]);
        show(await api("/api/scans/upload", { method: "POST", body: fd })); }) }, "Upload & scan")),
    h("p", { class: "muted" }, "Text files only, max 512 KB. Developers normally scan via the CLI / git hook; this page is for ad-hoc checks.")), out);
}

async function viewScans(el) {
  const d = await api("/api/scans?limit=200");
  el.replaceChildren(h("div", { class: "panel" }, d.items.length ? h("table", {},
    h("thead", {}, h("tr", {}, ["When", "Decision", "Source", "Target", "Active", "Suppressed", "ms", "Config"].map((c) => h("th", {}, c)))),
    h("tbody", {}, d.items.map((s) => h("tr", { class: "click", onclick: () => (location.hash = `#/scan/${s.id}`) },
      h("td", {}, when(s.created_at)), h("td", {}, dec(s.decision)), h("td", {}, `${s.source}/${s.mode}`),
      h("td", { class: "mono" }, s.target), h("td", {}, s.active_count), h("td", {}, s.suppressed_count),
      h("td", {}, s.duration_ms), h("td", {}, s.config_version ? `v${s.config_version}` : "—"))))) : h("p", { class: "muted" }, "No scans yet.")));
