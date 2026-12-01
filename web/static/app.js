/* MiniSOC web client - vanilla JS single-page app (no external dependencies). */
"use strict";

// ------------------------------------------------------------------ helpers
const $ = (s, r = document) => r.querySelector(s);
const SEV = ["Critical", "High", "Medium", "Low", "Info"];
const SEVC = {Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#3b82f6", Info: "#94a3b8", Unknown: "#a78bfa"};
const PAL = ["#06b6d4", "#8b5cf6", "#f97316", "#22c55e", "#eab308", "#ec4899", "#3b82f6", "#94a3b8"];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const fmtBytes = (n) => { n = +n || 0; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (Math.abs(n) >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; };
const sevBadge = (s) => s ? `<span class="sev ${esc(s)}">${esc(s)}</span>` : "";
const pill = (cls, text) => `<span class="sev ${cls}">${esc(text)}</span>`;
const stBadge = (s) => s ? `<span class="st ${esc(s)}">${esc(s)}</span>` : "";
const h = (html) => { const t = document.createElement("template"); t.innerHTML = html.trim(); return t.content.firstElementChild; };

async function api(path, opts = {}) {
  const init = {method: opts.method || "GET", headers: {"X-Requested-With": "MiniSOC"}, credentials: "same-origin"};
  if (opts.form) init.body = opts.form;
  else if (opts.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
  let r;
  try { r = await fetch(path, init); } catch (e) { throw new Error("MiniSOC server is not reachable - is it still running?"); }
  if (r.status === 401 && !path.startsWith("/api/login") && !path.startsWith("/api/me")) { showLogin(); throw new Error("Session expired - please sign in again"); }
  let j;
  try { j = await r.json(); } catch (e) { throw new Error(`HTTP ${r.status}`); }
  if (!j.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
const get = (p) => api(p).then((j) => j.data);
const post = (p, b) => api(p, {method: "POST", body: b || {}});

function toast(msg, kind = "info", ms = 4500) {
  const t = h(`<div class="toast ${kind}">${esc(msg)}</div>`);
  $("#toasts").appendChild(t); setTimeout(() => t.remove(), ms);
  setStatus(msg, kind);
}
function setStatus(msg, kind = "info") {
  const el = $("#status"); el.textContent = String(msg).slice(0, 220);
  el.style.color = {error: "#f87171", ok: "#4ade80", warn: "#facc15"}[kind] || "";
}
function fail(e) { toast(e.message || e, "error", 7000); }

// modal: fields = [{k,label,type:'text|password|select|textarea|checkbox',value,options}]
function modal(title, fields, okText = "OK", html = "") {
  return new Promise((resolve) => {
    $("#modal-title").textContent = title;
    const body = $("#modal-body"); body.innerHTML = html;
    fields.forEach((f) => {
      let inp;
      if (f.type === "select") inp = `<select id="mf-${f.k}">${f.options.map((o) => `<option ${o === f.value ? "selected" : ""}>${esc(o)}</option>`).join("")}</select>`;
      else if (f.type === "textarea") inp = `<textarea id="mf-${f.k}" rows="6">${esc(f.value || "")}</textarea>`;
      else if (f.type === "checkbox") { body.appendChild(h(`<div class="form-row"><label class="cb"><input type="checkbox" id="mf-${f.k}"> ${esc(f.label)}</label></div>`)); return; }
      else inp = `<input id="mf-${f.k}" type="${f.type || "text"}" value="${esc(f.value || "")}">`;
      body.appendChild(h(`<div class="form-row"><label class="muted small">${esc(f.label)}</label>${inp}</div>`));
    });
    $("#modal-ok").textContent = okText;
    $("#modal").classList.remove("hidden");
    const first = body.querySelector("input,select,textarea"); if (first) first.focus();
    const close = (val) => { $("#modal").classList.add("hidden"); $("#modal-ok").onclick = $("#modal-cancel").onclick = null; resolve(val); };
    $("#modal-cancel").onclick = () => close(null);
    $("#modal-ok").onclick = () => {
      const out = {};
      fields.forEach((f) => { const el = $(`#mf-${f.k}`); out[f.k] = f.type === "checkbox" ? el.checked : el.value; });
      close(out);
    };
  });
}
const confirmBox = (text, okText = "Yes") => modal("Please confirm", [], okText, `<p>${esc(text)}</p>`).then((r) => r !== null);

async function authorize(target, tool) {
  const r = await modal("Authorization required", [{k: "agree", label: `I OWN or have WRITTEN AUTHORIZATION to test ${target}`, type: "checkbox"}], "Start scan",
    `<div class="legal"><b>LEGAL NOTICE</b><br>Scanning systems without permission is illegal (IT Act 2000 Sec. 43/66 in India, CFAA in the USA, Computer Misuse Act in the UK).<br><br>Target: <b>${esc(target)}</b><br>Tool(s): <b>${esc(tool)}</b><br><br>Your confirmation is recorded in the audit log.</div><br>`);
  if (r && !r.agree) toast("Scan not started - authorization was not confirmed", "warn");
  return !!(r && r.agree);
}

// ------------------------------------------------------------------ table
class Table {
  constructor(el, cols, o = {}) {
    this.el = el; this.cols = cols; this.o = o; this.rows = []; this.filterText = ""; this.sort = null; this.sel = new Set(); this.max = o.max || 3000;
    el.classList.add("tbl-wrap"); if (o.height) el.style.maxHeight = o.height + "px";
    el.addEventListener("click", (e) => this._click(e)); el.addEventListener("dblclick", (e) => this._dbl(e));
    this.render();
  }
  key(r) { return r.id ?? r.seq ?? r.no ?? JSON.stringify(r).slice(0, 80); }
  setRows(rows) { this.rows = rows || []; const keys = new Set(this.rows.map((r) => this.key(r))); this.sel = new Set([...this.sel].filter((k) => keys.has(k))); this.render(); }
  append(rows) { this.rows = this.rows.concat(rows); if (this.rows.length > this.max) this.rows = this.rows.slice(-this.max); this.render(true); }
  filter(t) { this.filterText = (t || "").toLowerCase(); this.render(); }
  selected() { return this.rows.filter((r) => this.sel.has(this.key(r))); }
  visible() {
    let rows = this.filterText ? this.rows.filter((r) => Object.values(r).some((v) => v != null && typeof v !== "object" && String(v).toLowerCase().includes(this.filterText))) : this.rows.slice();
    if (this.sort) { const {k, d} = this.sort; const rank = (v) => SEV.includes(v) ? 10 - SEV.indexOf(v) : v;
      rows.sort((a, b) => { const x = rank(a[k]), y = rank(b[k]); const n = (typeof x === "number" && typeof y === "number") ? x - y : String(x ?? "").localeCompare(String(y ?? ""), undefined, {numeric: true}); return d ? -n : n; }); }
    return rows;
  }
  render(scroll) {
    const rows = this.visible(); this._vis = rows;
    const head = this.cols.map((c, i) => `<th data-i="${i}" style="${c.w ? `min-width:${c.w}px` : ""}">${esc(c.t)}${this.sort && this.sort.k === c.k ? (this.sort.d ? " \u25BC" : " \u25B2") : ""}</th>`).join("");
    const body = rows.slice(0, 5000).map((r, i) => {
      const cls = [this.sel.has(this.key(r)) ? "sel" : "", this.o.flag && this.o.flag(r) ? "flag" : ""].join(" ");
      return `<tr data-r="${i}" class="${cls}">${this.cols.map((c) => `<td>${c.f ? c.f(r[c.k], r) : esc(r[c.k])}</td>`).join("")}</tr>`;
    }).join("");
    this.el.innerHTML = `<table><thead><tr>${head}</tr></thead><tbody>${body || `<tr><td colspan="${this.cols.length}" class="empty">${esc(this.o.empty || "No data")}</td></tr>`}</tbody></table>`;
    if (scroll && this.o.autoscroll) this.el.scrollTop = this.el.scrollHeight;
  }
  _click(e) {
    const th = e.target.closest("th");
    if (th) { const k = this.cols[+th.dataset.i].k; this.sort = {k, d: this.sort && this.sort.k === k ? !this.sort.d : false}; this.render(); return; }
    const tr = e.target.closest("tr[data-r]"); if (!tr) return;
    const r = this._vis[+tr.dataset.r]; const k = this.key(r);
    if (this.o.multi && (e.ctrlKey || e.metaKey)) { this.sel.has(k) ? this.sel.delete(k) : this.sel.add(k); }
    else this.sel = new Set([k]);
    this.render(); if (this.o.onSelect) this.o.onSelect(this.selected(), r);
  }
  _dbl(e) { const tr = e.target.closest("tr[data-r]"); if (tr && this.o.onDbl) this.o.onDbl(this._vis[+tr.dataset.r]); }
}

// ----------------------------------------------------------------- charts
function noData(el) { el.innerHTML = `<div class="empty">No data yet</div>`; }
function barChart(el, data, colors, horizontal) {
  const ent = Object.entries(data || {}); if (!ent.length || !ent.some(([, v]) => v)) return noData(el);
  const max = Math.max(...ent.map(([, v]) => v)) || 1; const col = (k, i) => (colors && colors[k]) || (Array.isArray(colors) ? colors[0] : PAL[0]);
  if (horizontal) {
    const W = 420, rh = 24, H = ent.length * rh + 8;
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}">${ent.map(([k, v], i) => { const w = (v / max) * (W - 190);
      return `<text x="128" y="${i * rh + 17}" fill="#94a3b8" font-size="11" text-anchor="end">${esc(String(k).slice(0, 22))}</text><rect x="134" y="${i * rh + 5}" width="${Math.max(w, 1)}" height="16" rx="3" fill="${col(k, i)}"/><text x="${140 + w}" y="${i * rh + 17}" fill="#e2e8f0" font-size="11">${v}</text>`; }).join("")}</svg>`;
    return;
  }
  const W = 420, H = 190, bw = (W - 30) / ent.length;
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}">${ent.map(([k, v], i) => { const bh = (v / max) * 130; const x = 20 + i * bw;
    return `<rect x="${x + bw * 0.15}" y="${155 - bh}" width="${bw * 0.7}" height="${Math.max(bh, 1)}" rx="3" fill="${col(k, i)}"/><text x="${x + bw / 2}" y="${150 - bh}" fill="#e2e8f0" font-size="11" text-anchor="middle">${v}</text><text x="${x + bw / 2}" y="172" fill="#94a3b8" font-size="10.5" text-anchor="middle">${esc(String(k).slice(0, 12))}</text>`; }).join("")}<line x1="15" y1="155" x2="${W - 5}" y2="155" stroke="#1f2d4a"/></svg>`;
}
function donut(el, data, colors) {
  const ent = Object.entries(data || {}).filter(([, v]) => v); if (!ent.length) return noData(el);
  const tot = ent.reduce((a, [, v]) => a + v, 0); let a0 = -Math.PI / 2; const R = 70, r = 42, cx = 85, cy = 85;
  const arcs = ent.map(([k, v], i) => { const a1 = a0 + (v / tot) * Math.PI * 2 - 1e-4; const large = a1 - a0 > Math.PI ? 1 : 0;
    const p = (rad, ang) => `${cx + rad * Math.cos(ang)},${cy + rad * Math.sin(ang)}`;
    const d = `M${p(R, a0)} A${R},${R} 0 ${large} 1 ${p(R, a1)} L${p(r, a1)} A${r},${r} 0 ${large} 0 ${p(r, a0)}Z`; a0 = a1 + 1e-4;
    return `<path d="${d}" fill="${(colors && colors[k]) || PAL[i % PAL.length]}"/>`; }).join("");
  const leg = ent.map(([k, v], i) => `<rect x="185" y="${12 + i * 20}" width="11" height="11" rx="2" fill="${(colors && colors[k]) || PAL[i % PAL.length]}"/><text x="202" y="${22 + i * 20}" fill="#e2e8f0" font-size="11">${esc(String(k).slice(0, 18))} (${v})</text>`).join("");
  el.innerHTML = `<svg viewBox="0 0 420 ${Math.max(175, ent.length * 20 + 20)}">${arcs}<text x="${cx}" y="${cy + 5}" fill="#e2e8f0" font-size="15" font-weight="700" text-anchor="middle">${tot}</text>${leg}</svg>`;
}
function lineChart(el, labels, values) {
  if (!values || !values.length) return noData(el);
  const W = 420, H = 180, max = Math.max(...values, 1), step = (W - 40) / Math.max(values.length - 1, 1);
  const pts = values.map((v, i) => [30 + i * step, 150 - (v / max) * 125]);
  const path = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + "," + p[1].toFixed(1)).join("");
  const lbl = labels.map((l, i) => i % 4 === 0 ? `<text x="${30 + i * step}" y="168" fill="#94a3b8" font-size="10" text-anchor="middle">${esc(l)}</text>` : "").join("");
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}"><path d="${path} L${pts[pts.length - 1][0]},150 L30,150Z" fill="#06b6d433"/><path d="${path}" fill="none" stroke="#06b6d4" stroke-width="2"/>${pts.map((p, i) => values[i] ? `<circle cx="${p[0]}" cy="${p[1]}" r="2.5" fill="#06b6d4"/>` : "").join("")}<text x="4" y="30" fill="#94a3b8" font-size="10">${max}</text><line x1="25" y1="150" x2="${W}" y2="150" stroke="#1f2d4a"/>${lbl}</svg>`;
}

// ---------------------------------------------------------------- console
function consoleWrite(el, lines) {
  if (!lines || !lines.length) return;
  const frag = lines.map((l) => { const s = String(l), lo = s.toLowerCase();
    const c = (s.includes("[!]") || lo.includes("error") || lo.includes("failed")) ? "e" : lo.includes("warning") ? "w" : s.startsWith("[*]") || s.startsWith("=====") ? "i" : s.startsWith("[+]") ? "o" : "";
    return c ? `<span class="${c}">${esc(s)}</span>\n` : esc(s) + "\n"; }).join("");
  el.insertAdjacentHTML("beforeend", frag);
  if (el.childNodes.length > 6000) el.innerHTML = el.innerHTML.slice(-400000);
  el.scrollTop = el.scrollHeight;
}

// poll a background job; returns {cancel()}
function trackJob(job, {cons, prog, onDone, onError, onTick}) {
  let next = 0, stopped = false;
  if (prog) { prog.classList.add("ind"); }
  const tick = async () => {
    if (stopped) return;
    let v;
    try { v = (await api(`/api/jobs/${job.id}?since=${next}`)).data; } catch (e) { fail(e); stopped = true; return; }
    next = v.next; if (cons) consoleWrite(cons, v.lines); if (onTick) onTick(v);
    if (v.status === "running") { setTimeout(tick, 800); return; }
    stopped = true; if (prog) prog.classList.remove("ind");
    if (v.status === "done") onDone && onDone(v.result); else { toast(v.error || "Job failed", "error", 8000); onError && onError(v.error); }
  };
  tick();
  return {cancel: () => post(`/api/jobs/${job.id}/cancel`).catch(fail)};
}

function tabs(el, names, onChange) {
  const bar = h(`<div class="tabs">${names.map((n) => `<button data-n="${esc(n)}">${esc(n)}</button>`).join("")}</div>`);
  el.appendChild(bar); const panes = {};
  names.forEach((n) => { panes[n] = h(`<div class="pane hidden"></div>`); el.appendChild(panes[n]); });
  const show = (n) => { bar.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.n === n)); Object.entries(panes).forEach(([k, p]) => p.classList.toggle("hidden", k !== n)); onChange && onChange(n); };
  bar.onclick = (e) => { const b = e.target.closest("button"); if (b) show(b.dataset.n); };
  show(names[0]); return {panes, show};
}
const dot = (text, color) => `<span class="dot" style="--dc:${color}">${esc(text)}</span>`;
const detailHTML = (segs) => segs.map(([t, c]) => c ? `<span class="${c}">${esc(t)}</span>` : esc(t)).join("");

// ================================================================== PAGES
const PAGES = {};

// ---------------------------------------------------------------- dashboard
PAGES.dashboard = {title: "SOC Dashboard", sub: "Real-time security overview", icon: "\u25A3", interval: 5000,
  mount(root) {
    root.innerHTML = `<div class="kpis" id="d-kpi"></div><div class="kpis" id="d-lkpi" style="grid-template-columns:repeat(4,1fr)"></div>
    <div class="grid g4"><div class="card"><h4>Alerts by severity</h4><div class="chart" id="d-sev"></div></div>
      <div class="card"><h4>Alerts - last 24 hours</h4><div class="chart" id="d-tl"></div></div>
      <div class="card"><h4>Network traffic by protocol (24h)</h4><div class="chart" id="d-proto"></div></div>
      <div class="card"><h4>System resources</h4><div id="d-res"></div></div></div>
    <div class="grid g2"><div class="card"><h4>Recent incidents</h4><div id="d-inc"></div></div>
      <div class="card"><h4>Recent scans</h4><div id="d-scans"></div></div></div>
    <div class="card"><h4>Live security events (sign-ins &amp; monitored logs)</h4><div id="d-ev"></div></div>
    <div class="grid g2"><div class="card"><h4>Suspicious IP addresses</h4><div id="d-ips"></div></div>
      <div class="card"><h4>Vulnerability scan summary</h4><div class="chart" id="d-vuln"></div></div></div>`;
    this.tev = new Table($("#d-ev"), [{k: "timestamp", t: "Time"}, {k: "severity", t: "Severity", f: sevBadge}, {k: "rule", t: "Event"}, {k: "username", t: "User"}, {k: "src_ip", t: "Source IP"}, {k: "message", t: "Details"}], {height: 240, empty: "No events yet - sign-ins appear here live", onDbl: () => go("logs")});
    this.ti = new Table($("#d-inc"), [{k: "id", t: "ID", f: (v) => "INC-" + String(v).padStart(4, "0")}, {k: "severity", t: "Sev", f: sevBadge}, {k: "status", t: "Status", f: stBadge}, {k: "title", t: "Title"}], {height: 260, onDbl: () => go("alerts")});
    this.ts = new Table($("#d-scans"), [{k: "tool", t: "Tool"}, {k: "target", t: "Target"}, {k: "status", t: "Status", f: stBadge}, {k: "summary", t: "Summary"}], {height: 260});
    this.tip = new Table($("#d-ips"), [{k: "ip", t: "IP address"}, {k: "alerts", t: "Alerts"}, {k: "last_seen", t: "Last seen"}], {height: 220, empty: "No suspicious IPs"});
  },
  async refresh() {
    const d = await get("/api/dashboard"); const s = d.stats, a = s.alerts_by_severity;
    const k = (t, v, c, sub = "") => `<div class="kpi" style="--c:${c}"><small>${t}</small><b>${v}</b><span>${sub}</span></div>`;
    $("#d-kpi").innerHTML = k("Security events", s.total_events, "#06b6d4", `${s.events_24h} in 24h`) + k("Critical", a.Critical, SEVC.Critical) + k("High", a.High, SEVC.High) +
      k("Medium", a.Medium, SEVC.Medium) + k("Low", a.Low, SEVC.Low) + k("Open incidents", s.open_incidents, "#a78bfa") +
      k("Suspicious IPs", s.suspicious_ips.length, "#f472b6") + k("Active connections", d.connections ?? "n/a", "#22c55e", "established TCP");
    barChart($("#d-sev"), {Critical: a.Critical, High: a.High, Medium: a.Medium, Low: a.Low}, SEVC);
    lineChart($("#d-tl"), d.timeline.labels, d.timeline.values);
    donut($("#d-proto"), d.protocols);
    const fs = s.findings_by_severity; barChart($("#d-vuln"), {Critical: fs.Critical || 0, High: fs.High || 0, Medium: fs.Medium || 0, Low: fs.Low || 0, Info: fs.Info || 0}, SEVC);
    const y = d.system, bar = (l, p, t) => `<div class="res-row"><div class="lab">${l}: ${t}</div><div class="prog"><i style="width:${p}%;background:${p > 90 ? SEVC.Critical : p > 75 ? SEVC.Medium : "#06b6d4"}"></i></div></div>`;
    $("#d-res").innerHTML = bar("CPU", y.cpu, `${y.cpu.toFixed(0)}% (${y.cores} cores)`) + bar("Memory", y.mem, `${y.mem.toFixed(0)}% of ${fmtBytes(y.mem_total)}`) + bar("Disk", y.disk, `${y.disk.toFixed(0)}% of ${fmtBytes(y.disk_total)}`) +
      `<div class="res-row lab muted small">Network: sent ${fmtBytes(y.sent)} | received ${fmtBytes(y.recv)}<br>Monitor: ${esc(d.monitor.engine)} (${d.monitor.packets} packets) | Logs: ${esc(d.monitor.logs)}<br>Scans: ${s.scans_total} | IOCs: ${s.iocs_total} (${s.malicious_iocs} malicious)</div>`;
    const lc = d.log_counts || {};
    $("#d-lkpi").innerHTML = k("Log events", lc.total ?? 0, "#06b6d4", "sign-ins & monitored logs") + k("Failed logins", lc.failed ?? 0, "#f97316") + k("Brute force", lc.bruteforce ?? 0, "#ef4444") + k("Web attacks", lc.web ?? 0, "#eab308", "from monitored web logs");
    this.ti.setRows(d.recent_incidents); this.ts.setRows(d.recent_scans); this.tip.setRows(s.suspicious_ips); this.tev.setRows(d.recent_events || []);
  }};

// ---------------------------------------------------------------- network
PAGES.network = {title: "Network Monitoring", sub: "Live packets, connections and traffic anomaly detection", icon: "\u21C4", interval: 1000,
  async mount(root) {
    const info = await get("/api/network/info"); this.next = 0; this.tick = 0;
    root.innerHTML = `<div class="card bar"><label class="lbl">Interface</label><select id="n-if"><option value="">All interfaces</option>${info.interfaces.map((i) => `<option ${i.name === info.default_interface ? "selected" : ""}>${esc(i.name)}</option>`).join("")}</select>
      <label class="lbl">BPF filter</label><input id="n-bpf" placeholder="e.g. tcp or udp port 53" size="22">
      <label class="lbl">Engine</label><select id="n-eng"><option value="scapy" ${info.can_sniff ? "selected" : ""}>Scapy (packet capture)</option><option value="psutil" ${info.can_sniff ? "" : "selected"}>psutil (connections)</option></select>
      <button class="btn success" id="n-start">&#9654; Start</button><button class="btn danger" id="n-stop" disabled>&#9632; Stop</button><span id="n-st">${dot("Stopped", "#64748b")}</span></div>
      <div class="muted small" style="margin:-4px 0 8px">Capture capability: ${esc(info.reason)}</div>
      <div class="kpis" id="n-kpi"></div><div id="n-tabs"></div>`;
    const t = tabs($("#n-tabs"), ["Live Packets", "Active Connections", "Detections", "Interfaces"], (n) => { if (n === "Active Connections") this.loadConns(); });
    t.panes["Live Packets"].innerHTML = `<div class="bar"><input id="n-q" placeholder="Filter displayed packets..." size="34"><button class="btn sm" id="n-clear">Clear</button><label class="cb"><input type="checkbox" id="n-pause"> Pause view</label></div><div id="n-live"></div>`;
    t.panes["Active Connections"].innerHTML = `<div class="bar"><button class="btn sm" id="n-cref">&#8635; Refresh</button><label class="cb"><input type="checkbox" id="n-ext"> External only</label><span id="n-cinfo" class="muted small"></span></div><div id="n-conns"></div>`;
    t.panes["Detections"].innerHTML = `<div id="n-det"></div>`; t.panes["Interfaces"].innerHTML = `<div id="n-ifs"></div>`;
    this.live = new Table($("#n-live"), [{k: "no", t: "#"}, {k: "time", t: "Time"}, {k: "src", t: "Source"}, {k: "sport", t: "S.Port"}, {k: "dst", t: "Destination"}, {k: "dport", t: "D.Port"}, {k: "proto_disp", t: "Protocol"}, {k: "length", t: "Len"}, {k: "info", t: "Info"}], {height: 430, max: 1500, autoscroll: true, empty: "Click Start to begin monitoring"});
    this.conns = new Table($("#n-conns"), [{k: "proto", t: "Proto"}, {k: "local", t: "Local"}, {k: "remote", t: "Remote"}, {k: "status", t: "State"}, {k: "pid", t: "PID"}, {k: "process", t: "Process"}, {k: "suspicious", t: "Suspicious indicators"}], {height: 430, flag: (r) => !!r.suspicious});
    this.det = new Table($("#n-det"), [{k: "time", t: "Time"}, {k: "severity", t: "Severity", f: sevBadge}, {k: "rule", t: "Rule"}, {k: "src", t: "Source"}, {k: "dst", t: "Destination"}, {k: "description", t: "Description"}], {height: 430, empty: "No detections"});
    new Table($("#n-ifs"), [{k: "name", t: "Interface"}, {k: "up", t: "Status", f: (v) => v ? "UP" : "DOWN"}, {k: "ipv4", t: "IPv4"}, {k: "ipv6", t: "IPv6"}, {k: "mac", t: "MAC"}, {k: "speed", t: "Mbps"}, {k: "bytes_sent", t: "Sent", f: fmtBytes}, {k: "bytes_recv", t: "Received", f: fmtBytes}]).setRows(info.interfaces);
    $("#n-q").oninput = (e) => this.live.filter(e.target.value); $("#n-clear").onclick = () => this.live.setRows([]);
    $("#n-cref").onclick = () => this.loadConns(); $("#n-ext").onchange = () => this.loadConns();
    $("#n-start").onclick = async () => { try { const j = await post("/api/network/start", {interface: $("#n-if").value, bpf: $("#n-bpf").value, engine: $("#n-eng").value});
      if ($("#n-eng").value === "scapy" && j.data.engine !== "scapy") toast("Scapy capture needs Administrator/root - using psutil connection monitor", "warn"); else toast(`Monitoring started (${j.data.engine})`, "ok"); this.live.setRows([]); this.next = 0; } catch (e) { fail(e); } };
    $("#n-stop").onclick = () => post("/api/network/stop").then(() => toast("Monitoring stopped")).catch(fail);
  },
  async loadConns() { try { const rows = (await api(`/api/network/connections?external=${$("#n-ext").checked ? 1 : 0}`)).data; this.conns.setRows(rows);
    $("#n-cinfo").textContent = `${rows.length} sockets, ${rows.filter((r) => r.status === "ESTABLISHED").length} established, ${rows.filter((r) => r.suspicious).length} suspicious`; } catch (e) { fail(e); } },
  async refresh() {
    const s = (await api(`/api/network/status?since=${this.next}`)).data; const c = s.counters;
    const sum = (ks) => ks.reduce((a, k) => a + (c[k] || 0), 0);
    const k = (t, v, col) => `<div class="kpi" style="--c:${col}"><small>${t}</small><b>${v}</b></div>`;
    $("#n-kpi").innerHTML = k("Packets/events", c.TOTAL || 0, "#06b6d4") + k("Traffic", fmtBytes(s.bytes), "#22c55e") + k("Packets/sec", s.pps.toFixed(1), "#a78bfa") +
      k("TCP", sum(["TCP", "HTTP", "TLS", "SSH", "FTP", "TELNET", "SMTP", "RDP", "SMB"]), "#3b82f6") + k("UDP", sum(["UDP", "NTP", "DHCP", "SNMP", "MDNS", "SSDP"]), "#f97316") +
      k("ICMP", sum(["ICMP", "ICMPV6"]), "#eab308") + k("DNS", c.DNS || 0, "#ec4899") + k("Detections", s.detections.length, "#ef4444");
    $("#n-st").innerHTML = s.running ? dot(`Monitoring (${s.engine}) - ${s.uptime}s`, "#22c55e") : dot("Stopped", "#64748b");
    $("#n-start").disabled = s.running; $("#n-stop").disabled = !s.running;
    if (s.error) setStatus(s.error, "warn");
    if (s.packets.length) { this.next = s.next; if (!$("#n-pause").checked) this.live.append(s.packets.map((p) => ({...p, proto_disp: p.app || p.proto}))); }
    if (s.detections.length !== this.det.rows.length) this.det.setRows(s.detections.slice().reverse());
    if (++this.tick % 5 === 1 && !$("#n-conns").closest(".pane").classList.contains("hidden")) this.loadConns();
  }};

// ------------------------------------------------------------------- nmap
PAGES.nmap = {title: "Nmap Network Scanner", sub: "Host discovery, port, service & OS detection", icon: "\u25CE",
  async mount(root) {
    const o = await get("/api/nmap/options"); this.o = o;
    root.innerHTML = `${o.available ? "" : `<div class="notice">\u26A0 ${esc(o.hint)}</div>`}
      <div class="card"><div class="bar"><label class="lbl">Target</label><input id="m-t" size="34" placeholder="IP / CIDR / range / hostname e.g. 192.168.56.0/24">
        <label class="lbl">Profile</label><select id="m-p">${Object.keys(o.profiles).map((p) => `<option ${p === "Service & Version Detection" ? "selected" : ""}>${esc(p)}</option>`).join("")}</select>
        <label class="lbl">Ports</label><input id="m-ports" size="16" placeholder="22,80,443 or 1-1024"></div>
      <div class="bar" style="margin:0"><label class="lbl">Timing</label><select id="m-tm">${o.timings.map((t) => `<option ${t.startsWith("T3") ? "selected" : ""}>${t}</option>`).join("")}</select>
        <label class="cb"><input type="checkbox" id="m-pn"> Skip host discovery (-Pn)</label><label class="cb"><input type="checkbox" id="m-sc"> Default NSE scripts (-sC)</label>
        <button class="btn success" id="m-go">&#9654; Start Scan</button><button class="btn danger" id="m-cancel" disabled>&#9632; Cancel</button><div class="prog" id="m-prog"><i></i></div><span id="m-st"></span></div></div>
      <div class="muted small">${o.available ? `Nmap ${esc(o.version)} at ${esc(o.path)}. ` : ""}${o.admin ? "Running as Administrator/root: SYN, OS & UDP scans available." : "Not Administrator/root: TCP connect scans; OS/UDP profiles fall back automatically."}</div><div id="m-tabs"></div>`;
    const t = tabs($("#m-tabs"), ["Results", "Hosts", "Visualization", "Console Output", "Scan History"], (n) => n === "Scan History" && this.loadHist()); this.t = t;
    t.panes.Results.innerHTML = `<div class="bar"><input id="m-q" placeholder="Search results..." size="28"><label class="cb"><input type="checkbox" id="m-open" checked> Open ports only</label><b id="m-sum" style="color:var(--accent)"></b></div><div id="m-res"></div>`;
    t.panes.Hosts.innerHTML = `<div id="m-hosts"></div>`;
    t.panes.Visualization.innerHTML = `<div class="grid g2"><div class="card"><h4>Open ports per host</h4><div class="chart" id="m-c1"></div></div><div class="card"><h4>Services discovered</h4><div class="chart" id="m-c2"></div></div></div>`;
    t.panes["Console Output"].innerHTML = `<pre class="console" id="m-con"></pre>`;
    t.panes["Scan History"].innerHTML = `<div class="bar"><button class="btn sm" id="m-hr">&#8635; Refresh</button><button class="btn sm danger" id="m-hd">Delete selected</button><span class="muted small">Double-click a scan to load it</span></div><div id="m-hist"></div>`;
    this.res = new Table($("#m-res"), [{k: "host", t: "Host"}, {k: "hostname", t: "Hostname"}, {k: "port", t: "Port"}, {k: "protocol", t: "Proto"}, {k: "state", t: "State"}, {k: "service", t: "Service"}, {k: "version", t: "Product / Version"}, {k: "severity", t: "Risk", f: sevBadge}, {k: "why", t: "Assessment"}], {height: 440, empty: "Run a scan to see results"});
    this.hosts = new Table($("#m-hosts"), [{k: "address", t: "Address"}, {k: "state", t: "State"}, {k: "hostnames", t: "Hostnames"}, {k: "mac", t: "MAC"}, {k: "vendor", t: "Vendor"}, {k: "open", t: "Open ports"}, {k: "os", t: "OS guess"}], {height: 440});
    this.hist = new Table($("#m-hist"), [{k: "id", t: "ID"}, {k: "started_at", t: "Started"}, {k: "target", t: "Target"}, {k: "scan_type", t: "Profile"}, {k: "status", t: "Status", f: stBadge}, {k: "summary", t: "Summary"}], {height: 440, onDbl: (r) => this.load(r.id)});
    $("#m-q").oninput = (e) => this.res.filter(e.target.value); $("#m-open").onchange = () => this.show(this.hostsData || []);
    $("#m-p").onchange = () => { $("#m-ports").disabled = !o.profiles[$("#m-p").value].ports; };
    $("#m-hr").onclick = () => this.loadHist();
    $("#m-hd").onclick = async () => { const s = this.hist.selected(); if (s.length && await confirmBox(`Delete scan #${s[0].id} and its findings?`)) { await api(`/api/scans/${s[0].id}`, {method: "DELETE"}); this.loadHist(); } };
    $("#m-go").onclick = () => this.start(); $("#m-cancel").onclick = () => this.job && this.job.cancel();
  },
  async start() {
    const target = $("#m-t").value.trim(); if (!target) return toast("Enter a target", "warn");
    if (!await authorize(target, "Nmap")) return;
    try {
      const j = await post("/api/nmap/scan", {target, profile: $("#m-p").value, ports: $("#m-ports").value, timing: $("#m-tm").value, skip_ping: $("#m-pn").checked, scripts: $("#m-sc").checked, authorized: true});
      $("#m-con").innerHTML = ""; this.t.show("Console Output"); $("#m-go").disabled = true; $("#m-cancel").disabled = false; $("#m-st").innerHTML = dot(`Scanning ${target} ...`, "#06b6d4");
      const end = () => { $("#m-go").disabled = false; $("#m-cancel").disabled = true; };
      this.job = trackJob(j.data, {cons: $("#m-con"), prog: $("#m-prog"), onDone: (r) => { end(); $("#m-st").innerHTML = dot(`${r.status}: ${r.summary}`, r.status === "Completed" ? "#22c55e" : "#facc15"); toast(`Nmap ${r.status}: ${r.summary}`, "ok"); this.show(r.hosts); if (r.hosts.length) this.t.show("Results"); }, onError: () => { end(); $("#m-st").innerHTML = dot("Error", "#ef4444"); }});
    } catch (e) { fail(e); }
  },
  async show(hosts) {
    this.hostsData = hosts; const open = $("#m-open").checked; const rows = [], hrows = [], per = {}, svc = {};
    const cls = (await post("/api/nmap/classify", {hosts})).data;
    cls.forEach((p) => { if (p.state === "open") { per[p.host] = (per[p.host] || 0) + 1; svc[p.service || "unknown"] = (svc[p.service || "unknown"] || 0) + 1; }
      if (!open || p.state === "open") { const hn = hosts.find((x) => x.address === p.host); rows.push({...p, id: p.host + ":" + p.port + p.protocol, hostname: (hn.hostnames || []).join(", "), version: [p.product, p.version].filter(Boolean).join(" ")}); } });
    hosts.forEach((x) => hrows.push({id: x.address, address: x.address, state: x.state, hostnames: x.hostnames.join(", "), mac: x.mac, vendor: x.vendor, open: per[x.address] || 0, os: x.os.map((z) => `${z.name} (${z.accuracy}%)`).join("; ") || "-"}));
    rows.sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
    this.res.setRows(rows); this.hosts.setRows(hrows);
    $("#m-sum").textContent = `${hosts.filter((x) => x.state === "up").length} host(s) up | ${Object.values(per).reduce((a, b) => a + b, 0)} open port(s)`;
    barChart($("#m-c1"), Object.fromEntries(Object.entries(per).sort((a, b) => b[1] - a[1]).slice(0, 12)), null, true);
    donut($("#m-c2"), Object.fromEntries(Object.entries(svc).sort((a, b) => b[1] - a[1]).slice(0, 8)));
  },
  async load(id) { const s = await get(`/api/scans/${id}`); this.show((s.result || {}).hosts || []); $("#m-con").innerHTML = ""; consoleWrite($("#m-con"), (s.raw_output || "").split("\n")); this.t.show("Results"); $("#m-st").innerHTML = dot(`Loaded scan #${id}: ${s.summary}`, "#06b6d4"); },
  async loadHist() { this.hist.setRows(await get("/api/scans?tools=nmap")); },
  refresh() {}};

// -------------------------------------------------------------- wireshark
PAGES.wireshark = {title: "Wireshark / TShark Analyzer", sub: "Live capture to PCAP and offline packet analysis", icon: "\u2261", interval: 800,
  async mount(root) {
    const o = await get("/api/tshark/info"); this.o = o; this.next = 0; this.capturing = false; this.pkts = [];
    root.innerHTML = `${o.available ? "" : `<div class="notice">\u26A0 TShark not installed - live capture disabled. PCAP files are still analysed with Scapy / the built-in parser.\n${esc(o.hint)}</div>`}${o.error ? `<div class="notice">${esc(o.error)}</div>` : ""}
      <div class="card"><div class="bar"><label class="lbl">Interface</label><select id="w-if">${o.interfaces.map((i) => `<option value="${esc(i.name)}">${esc(i.label)}</option>`).join("") || "<option value=''>(no interfaces)</option>"}</select>
        <label class="lbl">Capture filter</label><input id="w-cf" size="22" placeholder="empty = capture everything"><label class="lbl">Duration (s, 0=manual)</label><input id="w-dur" size="5" value="60"><label class="lbl">Max packets</label><input id="w-max" size="7" value="5000">
        <button class="btn success" id="w-start" ${o.available ? "" : "disabled"}>&#9679; Start Capture</button><button class="btn danger" id="w-stop" disabled>&#9632; Stop</button></div>
      <div class="bar" style="margin:0"><input type="file" id="w-file" accept=".pcap,.pcapng,.cap" class="hidden"><button class="btn primary" id="w-open">Open PCAP...</button>
        <label class="lbl">Display filter</label><input id="w-df" size="26" placeholder="dns or tcp.port==80 (TShark)"><button class="btn" id="w-apply">Apply</button><div class="prog" id="w-prog"><i></i></div><span id="w-st"></span></div></div>
      <div id="w-tabs"></div>`;
    const t = tabs($("#w-tabs"), ["Packets", "Statistics", "Suspicious Patterns", "Capture History"], (n) => n === "Capture History" && this.loadHist()); this.t = t;
    t.panes.Packets.innerHTML = `<div class="bar"><input id="w-q" placeholder="Quick search packets..." size="28"><select id="w-pf">${["All protocols", "TCP", "UDP", "DNS", "HTTP", "TLS", "ICMP", "ARP"].map((p) => `<option>${p}</option>`).join("")}</select><span id="w-cnt" class="muted small"></span></div><div id="w-pk"></div><div class="detail mono" id="w-det" style="margin-top:6px;min-height:90px">Select a packet to see its details.</div>`;
    t.panes.Statistics.innerHTML = `<div class="grid g2"><div class="card"><h4>Protocol hierarchy</h4><div class="chart" id="w-c1"></div></div><div class="card"><h4>Top talkers (packets)</h4><div class="chart" id="w-c2"></div></div><div class="card"><h4>Conversations</h4><div id="w-conv"></div></div><div class="card"><h4>Top destination ports / DNS queries</h4><div id="w-ports"></div></div></div>`;
    t.panes["Suspicious Patterns"].innerHTML = `<div id="w-dets"></div>`;
    t.panes["Capture History"].innerHTML = `<div class="bar"><button class="btn sm" id="w-hr">&#8635; Refresh</button><button class="btn sm primary" id="w-ha">Analyze selected</button><button class="btn sm" id="w-hdl">Download selected PCAP</button></div><div id="w-hist"></div>`;
    this.pk = new Table($("#w-pk"), [{k: "no", t: "No."}, {k: "time", t: "Time"}, {k: "src", t: "Source"}, {k: "dst", t: "Destination"}, {k: "proto_disp", t: "Protocol"}, {k: "length", t: "Length"}, {k: "info", t: "Info"}], {height: 360, max: 10000, onSelect: (s, r) => this.detail(r), empty: "Start a capture or open a PCAP file"});
    this.dets = new Table($("#w-dets"), [{k: "time", t: "Time"}, {k: "severity", t: "Severity", f: sevBadge}, {k: "rule", t: "Pattern"}, {k: "src", t: "Source"}, {k: "dst", t: "Destination"}, {k: "description", t: "Description"}], {height: 440, empty: "No suspicious patterns"});
    this.conv = new Table($("#w-conv"), [{k: "pair", t: "Conversation"}, {k: "count", t: "Packets"}], {height: 220});
    this.ports = new Table($("#w-ports"), [{k: "item", t: "Item"}, {k: "count", t: "Count"}], {height: 220});
    this.hist = new Table($("#w-hist"), [{k: "id", t: "ID"}, {k: "started_at", t: "Started"}, {k: "ended_at", t: "Ended"}, {k: "interface", t: "Interface"}, {k: "packet_count", t: "Packets"}, {k: "status", t: "Status", f: stBadge}, {k: "file_path", t: "File"}], {height: 440, onDbl: (r) => this.analyze({source: "capture", id: r.id})});
    $("#w-q").oninput = (e) => this.pk.filter(e.target.value); $("#w-pf").onchange = () => this.renderPk();
    $("#w-open").onclick = () => $("#w-file").click();
    $("#w-file").onchange = async () => { const f = $("#w-file").files[0]; if (!f) return; const fd = new FormData(); fd.append("file", f); fd.append("filter", $("#w-df").value);
      try { this.follow((await api("/api/pcap/upload", {method: "POST", form: fd})).data); } catch (e) { fail(e); } $("#w-file").value = ""; };
    $("#w-apply").onclick = () => this.analyze({source: "last"});
    $("#w-start").onclick = () => this.start(); $("#w-stop").onclick = () => post("/api/tshark/stop").catch(fail);
    $("#w-hr").onclick = () => this.loadHist();
    $("#w-ha").onclick = () => { const s = this.hist.selected(); if (s.length) this.analyze({source: "capture", id: s[0].id}); };
    $("#w-hdl").onclick = () => { const s = this.hist.selected(); if (s.length) location.href = `/api/captures/${s[0].id}/download`; };
  },
  async start() {
    try { await post("/api/tshark/start", {interface: $("#w-if").value, filter: $("#w-cf").value, duration: $("#w-dur").value, max_packets: $("#w-max").value});
      this.capturing = true; this.next = 0; this.pkts = []; this.pk.setRows([]); this.dets.setRows([]); this.t.show("Packets"); toast("Capture started", "ok"); } catch (e) { fail(e); } },
  async refresh() {
    if (!this.capturing) return;
    const s = (await api(`/api/tshark/status?since=${this.next}`)).data;
    if (s.packets.length) { this.next = s.next; this.pkts = this.pkts.concat(s.packets).slice(-10000); this.pk.append(s.packets.filter((p) => this.match(p))); }
    $("#w-cnt").textContent = `${s.count} packets captured`; $("#w-start").disabled = s.running || !this.o.available; $("#w-stop").disabled = !s.running;
    $("#w-st").innerHTML = dot(s.message, s.running ? "#22c55e" : s.message.startsWith("Capture failed") ? "#ef4444" : "#06b6d4");
    if (s.detections.length !== this.dets.rows.length) this.dets.setRows(s.detections);
    if (s.stats) this.stats(s.stats);
    if (!s.running) { this.capturing = false; toast(s.message, s.message.startsWith("Capture failed") ? "error" : "ok", 8000); this.loadHist(); }
  },
  async analyze(b) { b.filter = $("#w-df").value; try { this.follow((await post("/api/pcap/analyze", b)).data); } catch (e) { fail(e); } },
  follow(job) {
    $("#w-st").innerHTML = dot(`Analyzing ${job.target} ...`, "#06b6d4");
    trackJob(job, {prog: $("#w-prog"), onDone: (r) => { this.pkts = r.packets; this.renderPk(); this.dets.setRows(r.detections); this.stats(r.summary);
      $("#w-st").innerHTML = dot(`${r.name}: ${r.total} packets (${r.engine}), ${r.detections.length} suspicious pattern(s) ${r.filter_note}`, r.detections.length ? "#f97316" : "#22c55e");
      if (r.detections.length) toast(`${r.detections.length} suspicious traffic pattern(s) found in ${r.name}`, "warn"); this.t.show("Packets"); }});
  },
  match(p) { const pf = $("#w-pf").value; return pf === "All protocols" || p.proto_disp === pf || (p.proto || "").toUpperCase() === pf; },
  renderPk() { const rows = this.pkts.filter((p) => this.match(p)); this.pk.setRows(rows); $("#w-cnt").textContent = `${rows.length} of ${this.pkts.length} packets`; },
  stats(s) { donut($("#w-c1"), Object.fromEntries(Object.entries(s.protocols).slice(0, 8))); barChart($("#w-c2"), Object.fromEntries(s.top_talkers.slice(0, 8)), null, true);
    this.conv.setRows(s.top_conversations.map(([a, b]) => ({pair: a, count: b, id: a})));
    this.ports.setRows(s.top_dst_ports.map(([a, b]) => ({item: `port ${a}`, count: b, id: "p" + a})).concat(s.top_dns_queries.map(([a, b]) => ({item: `DNS ${a}`, count: b, id: "d" + a})))); },
  detail(p) {
    const f = (p.tcp_flags != null) ? ["SYN", "ACK", "FIN", "RST", "PSH", "URG"].filter((n, i) => p.tcp_flags & [2, 16, 1, 4, 8, 32][i]).join(",") : "";
    $("#w-det").textContent = [`Frame ${p.no}  time ${p.time}  length ${p.length} bytes`, `Source      : ${p.src}  port ${p.sport ?? "-"}`, `Destination : ${p.dst}  port ${p.dport ?? "-"}`,
      `Transport   : ${p.proto}   Application: ${p.app || "-"}`, p.protocols ? `Protocols   : ${p.protocols}` : "", `Info        : ${p.info}`, f ? `TCP flags   : ${f}` : "",
      p.dns_query ? `DNS query   : ${p.dns_query}` : "", p.arp_mac ? `ARP         : ${p.arp_ip} is-at ${p.arp_mac}` : "", p.http ? `HTTP        :\n${p.http.slice(0, 800)}` : ""].filter(Boolean).join("\n");
  },
  async loadHist() { this.hist.setRows(await get("/api/captures")); }};

// -------------------------------------------------------------------- IOC
const ST_TEXT = {malicious: "MALICIOUS", suspicious: "Suspicious", clean: "Clean / no detections", not_found: "Not found in source", not_configured: "Not configured", error: "Error / unavailable", not_applicable: "Info"};
const ST_SEV = {malicious: "Critical", suspicious: "Medium", clean: "Low", not_found: "Info", not_configured: "Unknown", error: "Unknown", not_applicable: "Info"};
PAGES.ioc = {title: "IOC Analyzer", sub: "Investigate IPs, domains, URLs and file hashes", icon: "\u2691",
  async mount(root) {
    const src = await get("/api/ioc/sources"); const on = Object.keys(src).filter((k) => !k.startsWith("_") && src[k]); const fe = src._feeds || [];
    root.innerHTML = `<div class="card bar"><label class="lbl">Indicator</label><input id="i-v" size="54" placeholder="IP, domain, URL, MD5/SHA1/SHA256 (defanged OK: hxxp://evil[.]com)">
      <label class="cb"><input type="checkbox" id="i-w" checked> WHOIS</label><button class="btn success" id="i-go">Analyze</button><button class="btn" id="i-bulk">Bulk analyze...</button><div class="prog" id="i-prog"><i></i></div></div>
      <div class="muted small">Free feeds active: ${esc(fe.join(", ") || "downloading...")} + Shodan InternetDB (live)${on.length ? ` | API sources: ${esc(on.join(", "))}` : " | Optional API keys (VirusTotal, AbuseIPDB, OTX, abuse.ch): Settings \u2192 API Keys"}</div>
      <div class="card verdict"><div class="lvl" id="i-lvl" style="color:#94a3b8">--</div><div class="grow"><b id="i-val">Submit an indicator to start the investigation</b><div id="i-ver" class="muted"></div></div><b id="i-score" style="color:var(--accent);font-size:18px"></b></div>
      <div class="grid g32"><div><div id="i-tabs"></div></div><div class="card"><div class="bar"><h4 class="grow">Investigation history</h4><input id="i-hq" placeholder="Search..." size="14"></div><div id="i-hist"></div></div></div>`;
    const t = tabs($("#i-tabs"), ["Investigation", "Threat Intelligence", "Raw WHOIS"]); this.t = t;
    t.panes.Investigation.innerHTML = `<div class="detail" id="i-det" style="min-height:380px">No investigation yet.</div>`;
    t.panes["Threat Intelligence"].innerHTML = `<div class="muted small" style="margin-bottom:6px">Only external threat-intelligence sources can confirm an indicator as malicious. "Not configured" means no API key is set - this is NOT a clean result.</div><div id="i-src"></div>`;
    t.panes["Raw WHOIS"].innerHTML = `<div class="detail mono" id="i-raw" style="min-height:380px"></div>`;
    this.src = new Table($("#i-src"), [{k: "source", t: "Source"}, {k: "status", t: "Result", f: (v) => pill(ST_SEV[v] || "Info", ST_TEXT[v] || v)}, {k: "score", t: "Score"}, {k: "detail", t: "Details"}, {k: "link", t: "Link", f: (v) => v ? `<a href="${esc(v)}" target="_blank" rel="noopener noreferrer">open</a>` : ""}], {height: 380});
    this.hist = new Table($("#i-hist"), [{k: "timestamp", t: "Time"}, {k: "ioc_value", t: "Indicator"}, {k: "ioc_type", t: "Type"}, {k: "risk_level", t: "Risk", f: sevBadge}], {height: 460, onSelect: async (s, r) => this.show(await get(`/api/ioc/${r.id}`))});
    $("#i-go").onclick = () => this.run([$("#i-v").value]); $("#i-v").onkeydown = (e) => { if (e.key === "Enter") this.run([$("#i-v").value]); };
    $("#i-bulk").onclick = async () => { const r = await modal("Bulk IOC analysis", [{k: "v", label: "IOCs (one per line, max 50)", type: "textarea"}], "Analyze"); if (r && r.v.trim()) this.run(r.v.split("\n")); };
    $("#i-hq").oninput = () => this.refresh();
  },
  async run(values) {
    values = values.map((v) => v.trim()).filter(Boolean); if (!values.length) return toast("Enter an indicator", "warn");
    try { const j = await post("/api/ioc/analyze", {values, whois: $("#i-w").checked}); $("#i-go").disabled = true; setStatus(`Investigating ${values.length} indicator(s) ...`);
      trackJob(j.data, {prog: $("#i-prog"), onDone: (res) => { $("#i-go").disabled = false; const best = res.reduce((a, b) => b.risk_score > a.risk_score ? b : a, res[0]); this.show(best); this.refresh();
        const mal = res.filter((r) => r.confirmed_malicious).length; toast(`${res.length} IOC(s) analysed, ${mal} confirmed malicious`, mal ? "error" : "ok"); }, onError: () => { $("#i-go").disabled = false; }}); } catch (e) { fail(e); }
  },
  show(r) {
    const c = SEVC[r.risk_level] || "#94a3b8"; $("#i-lvl").textContent = r.risk_level.toUpperCase(); $("#i-lvl").style.color = c;
    $("#i-val").textContent = `${r.type.toUpperCase()}  ${r.value}`; $("#i-ver").textContent = r.verdict; $("#i-ver").style.color = r.confirmed_malicious ? c : ""; $("#i-score").textContent = `Risk score ${r.risk_score}/100`;
    const en = r.enrichment || {}, s = [], H = (t) => s.push([`${t}\n`, "h"]), K = (k, v) => { s.push([`  ${k}`, "k"]); s.push([` ${v}\n`, null]); };
    H("VALIDATION"); K("Indicator", r.value); K("Type", r.type.toUpperCase()); ["version", "scope", "reverse_dns", "host", "hash_algorithm", "note"].forEach((k) => en[k] && K(k.replace("_", " "), en[k]));
    if (en.resolved_ips) K("Resolves to", en.resolved_ips.join(", ") || "(does not resolve)");
    if (en.dns) { H(`DNS RECORDS (engine: ${en.dns.engine})`); const rec = Object.entries(en.dns.records || {}); if (!rec.length) s.push(["  No records returned\n", "k"]); rec.forEach(([t, v]) => K(t, v.join(", ").slice(0, 400))); Object.entries(en.dns.errors || {}).forEach(([k, v]) => K(`note (${k})`, v)); }
    const w = en.whois; if (w) { H(`WHOIS (source: ${w.source || "-"})`); if (w.error) s.push([`  Unavailable: ${w.error}\n`, "warn"]);
      ["registrar", "org", "country", "creation_date", "expiration_date", "updated_date", "netname", "netrange", "asn", "abuse_email"].forEach((k) => w[k] && K(k.replace(/_/g, " "), w[k]));
      if (w.name_servers) K("name servers", w.name_servers.slice(0, 6).join(", ")); if (en.domain_age_days != null) K("domain age", `${en.domain_age_days} days`); }
    H("HEURISTIC INDICATORS (unconfirmed - require analyst validation)"); if (r.heuristics.length) r.heuristics.forEach((x) => s.push([`  [+${x.points}] ${x.reason}\n`, "warn"])); else s.push(["  No heuristic red flags\n", "good"]);
    H("THREAT INTELLIGENCE"); r.sources.forEach((x) => { s.push([`  ${x.source.padEnd(16)} ${(ST_TEXT[x.status] || x.status).padEnd(24)}`, x.status === "malicious" ? "bad" : x.status === "suspicious" ? "warn" : x.status === "clean" ? "good" : "k"]); s.push([` ${x.detail}\n`, null]); });
    H("VERDICT"); s.push([`  ${r.verdict}\n`, r.confirmed_malicious ? "bad" : null]);
    $("#i-det").innerHTML = detailHTML(s); this.src.setRows(r.sources.map((x, i) => ({...x, id: i}))); $("#i-raw").textContent = w ? (w.raw || "No raw WHOIS data.") : "No WHOIS lookup performed."; this.t.show("Investigation");
  },
  async refresh() { this.hist.setRows((await api(`/api/ioc/history?q=${encodeURIComponent($("#i-hq").value)}`)).data); }};

// ----------------------------------------------------------- vuln scanner
PAGES.vuln = {title: "Web Vulnerability Scanner", sub: "Nikto, Gobuster, WhatWeb & Nuclei - authorized targets only", icon: "\u26A0",
  async mount(root) {
    const o = await get("/api/webscan/options"); this.scanIds = [];
    const info = {nikto: "Nikto - web server vulnerabilities", gobuster: "Gobuster - directory enumeration", nuclei: "Nuclei - CVE/misconfig templates"};
    root.innerHTML = `<div class="card"><div class="bar"><label class="lbl">Target URL</label><input id="v-u" size="46" placeholder="http://testphp.vulnweb.com or http://192.168.56.20:8080">
        <button class="btn success" id="v-go">&#9654; Start Scan</button><button class="btn danger" id="v-cancel" disabled>&#9632; Cancel</button><div class="prog" id="v-prog"><i></i></div><span id="v-st"></span></div>
      <div class="grid g4" style="margin-bottom:8px">${Object.keys(info).map((t) => { const x = o.tools[t] || {}; return `<div class="card" style="margin:0;background:var(--panel2)"><label class="cb"><input type="checkbox" id="v-t-${t}" ${t === "nikto" ? "checked" : ""}> ${info[t]}</label><div class="small" style="color:${x.available ? "#4ade80" : "#f87171"}">${x.available ? "\u2714 installed " + esc(x.version) : "\u2716 not installed - " + esc(x.hint)}</div></div>`; }).join("")}</div>
      <div class="bar" style="margin:0"><label class="lbl">Wordlist</label><input id="v-wl" size="30" value="${esc(o.wordlist)}"><label class="lbl">Ext</label><input id="v-ext" size="8" placeholder="php,txt"><label class="lbl">Threads</label><input id="v-th" size="3" value="${esc(o.threads)}">
        <label class="lbl">Nuclei severity</label><select id="v-ns"><option>low,medium,high,critical</option><option>medium,high,critical</option><option>high,critical</option><option>info,low,medium,high,critical</option></select>
        <label class="lbl">Nuclei tags</label><input id="v-ntag" size="12" placeholder="cve,misconfig"></div></div>
      <div id="v-tabs"></div>`;
    const t = tabs($("#v-tabs"), ["Findings", "Console Output", "Scan History"], (n) => n === "Scan History" && this.loadHist()); this.t = t;
    t.panes.Findings.innerHTML = `<div class="bar"><select id="v-fs"><option>All</option>${SEV.map((s) => `<option>${s}</option>`).join("")}</select><select id="v-ft"><option value="">All tools</option><option>nikto</option><option>gobuster</option><option>nuclei</option></select>
      <input id="v-fq" placeholder="Search findings..." size="24"><select id="v-scope"><option value="cur">Current scan</option><option value="all">All scans</option></select><span id="v-fc" class="muted small"></span></div>
      <div class="grid g31"><div id="v-f"></div><div><div class="card"><h4>Findings by severity</h4><div class="chart" id="v-ch"></div></div><div class="detail" id="v-fd" style="min-height:200px">Select a finding.</div></div></div>`;
    t.panes["Console Output"].innerHTML = `<pre class="console" id="v-con"></pre>`;
    t.panes["Scan History"].innerHTML = `<div class="muted small">Double-click a scan to show its findings.</div><div id="v-hist"></div>`;
    this.f = new Table($("#v-f"), [{k: "severity", t: "Severity", f: sevBadge}, {k: "tool", t: "Tool"}, {k: "title", t: "Finding"}, {k: "target", t: "Target"}, {k: "reference", t: "Reference"}], {height: 470, onSelect: (s, r) => this.detail(r), empty: "No findings"});
    this.hist = new Table($("#v-hist"), [{k: "id", t: "ID"}, {k: "started_at", t: "Started"}, {k: "tool", t: "Tool"}, {k: "target", t: "Target"}, {k: "status", t: "Status", f: stBadge}, {k: "summary", t: "Summary"}], {height: 470, onDbl: (r) => { this.scanIds = [r.id]; $("#v-scope").value = "cur"; this.refresh(); this.t.show("Findings"); }});
    ["v-fs", "v-ft", "v-scope"].forEach((id) => $("#" + id).onchange = () => this.refresh()); $("#v-fq").oninput = () => this.refresh();
    $("#v-go").onclick = () => this.start(); $("#v-cancel").onclick = () => this.job && this.job.cancel();
  },
  async start() {
    const url = $("#v-u").value.trim(); const tools = ["nikto", "gobuster", "nuclei"].filter((x) => $(`#v-t-${x}`).checked);
    if (!url) return toast("Enter a target URL", "warn"); if (!tools.length) return toast("Select at least one scanner", "warn");
    if (!await authorize(url, tools.join(", "))) return;
    try { const j = await post("/api/webscan", {url, tools, authorized: true, wordlist: $("#v-wl").value, threads: $("#v-th").value, extensions: $("#v-ext").value, nuclei_severity: $("#v-ns").value, nuclei_tags: $("#v-ntag").value});
      $("#v-con").innerHTML = ""; this.t.show("Console Output"); $("#v-go").disabled = true; $("#v-cancel").disabled = false;
      const end = () => { $("#v-go").disabled = false; $("#v-cancel").disabled = true; };
      this.job = trackJob(j.data, {cons: $("#v-con"), prog: $("#v-prog"), onTick: (v) => v.progress && ($("#v-st").innerHTML = dot(`Running ${v.progress}`, "#06b6d4")),
        onDone: (r) => { end(); this.scanIds = r.filter((x) => x.scan_id).map((x) => x.scan_id); const n = r.reduce((a, x) => a + (x.findings || 0), 0);
          $("#v-st").innerHTML = dot(`Done - ${n} finding(s): ${r.map((x) => `${x.tool}: ${x.status}`).join(", ")}`, "#22c55e"); toast(`Web scan complete: ${n} findings`, "ok"); $("#v-scope").value = "cur"; this.refresh(); this.t.show("Findings"); },
        onError: end}); } catch (e) { fail(e); }
  },
  detail(f) { $("#v-fd").innerHTML = detailHTML([[f.title + "\n", "h"], ["Severity: ", "k"], [f.severity + "\n", null], ["Tool: ", "k"], [f.tool + "\n", null], ["Target: ", "k"], [f.target + "\n", null], ["Description\n", "h"], [(f.description || "-") + "\n", null], ["Evidence\n", "h"], [(f.evidence || "-") + "\n", null], ["Reference\n", "h"], [(f.reference || "-") + "\n", null]]); },
  async refresh() {
    const p = new URLSearchParams({severity: $("#v-fs").value, q: $("#v-fq").value, tools: $("#v-ft").value || "nikto,gobuster,nuclei"});
    if ($("#v-scope").value === "cur" && this.scanIds.length) p.set("scans", this.scanIds.join(","));
    const rows = await get("/api/findings?" + p); this.f.setRows(rows); $("#v-fc").textContent = `${rows.length} finding(s)`;
    const c = {}; SEV.forEach((s) => c[s] = rows.filter((r) => r.severity === s).length); barChart($("#v-ch"), c, SEVC);
  },
  async loadHist() { this.hist.setRows(await get("/api/scans?tools=nikto,gobuster,nuclei")); }};

// ------------------------------------------------------------------ OSINT
PAGES.osint = {title: "OSINT & Information Gathering", sub: "Domain, DNS, WHOIS, email & subdomain intelligence", icon: "\u2609",
  async mount(root) {
    const s = await get("/api/osint/status"); const ok = (v) => v ? "OK" : "missing";
    root.innerHTML = `<div class="card"><div class="bar"><label class="lbl">Domain</label><input id="o-d" size="30" placeholder="example.com"><button class="btn success" id="o-go">&#9654; Gather Intelligence</button><button class="btn danger" id="o-cancel" disabled>&#9632; Cancel</button><div class="prog" id="o-prog"><i></i></div></div>
      <div class="bar" style="margin:0"><label class="cb"><input type="checkbox" id="o-whois" checked> WHOIS</label><label class="cb"><input type="checkbox" id="o-dns" checked> DNS records</label><label class="cb"><input type="checkbox" id="o-crt" checked> Subdomains (crt.sh)</label>
        <label class="cb"><input type="checkbox" id="o-harv" checked> theHarvester (emails/hosts)</label><label class="cb"><input type="checkbox" id="o-ww"> WhatWeb technology (active)</label><label class="lbl">Harvester sources</label><input id="o-src" size="24" value="${esc(s.sources)}"></div></div>
      <div class="muted small">Tool status - theHarvester: ${ok(s.theHarvester)} | WhatWeb: ${ok(s.whatweb)} | whois: ${ok(s.whois)} | dig: ${ok(s.dig)} | dnspython: ${ok(s.dnspython)} | python-whois: ${s["python-whois"] ? "OK" : "missing (RDAP fallback)"}</div>
      <div id="o-tabs"></div>`;
    const t = tabs($("#o-tabs"), ["Summary", "WHOIS", "DNS Records", "Emails", "Hosts & Subdomains", "Technology", "Console", "History"], (n) => n === "History" && this.loadHist()); this.t = t;
    t.panes.Summary.innerHTML = `<div class="detail" id="o-sum" style="min-height:360px">Enter a domain and click Gather Intelligence.</div>`;
    t.panes.WHOIS.innerHTML = `<div class="detail mono" id="o-whv" style="min-height:360px"></div>`;
    t.panes.Console.innerHTML = `<pre class="console" id="o-con"></pre>`;
    ["DNS Records", "Emails", "Hosts & Subdomains", "Technology", "History"].forEach((n) => t.panes[n].innerHTML = `<div id="o-${n.split(" ")[0].toLowerCase()}"></div>`);
    this.dns = new Table($("#o-dns"), [{k: "type", t: "Type"}, {k: "value", t: "Value"}], {height: 440}); this.em = new Table($("#o-emails"), [{k: "email", t: "Email address"}, {k: "source", t: "Source"}], {height: 440});
    this.hosts = new Table($("#o-hosts"), [{k: "host", t: "Host / subdomain"}, {k: "ip", t: "IP"}, {k: "source", t: "Source"}], {height: 440});
    this.tech = new Table($("#o-technology"), [{k: "plugin", t: "Technology"}, {k: "details", t: "Version / details"}, {k: "target", t: "Target"}, {k: "status", t: "HTTP"}], {height: 440});
    this.hist = new Table($("#o-history"), [{k: "id", t: "ID"}, {k: "started_at", t: "Date"}, {k: "target", t: "Domain"}, {k: "status", t: "Status", f: stBadge}, {k: "summary", t: "Summary"}], {height: 440, onDbl: async (r) => { const s = await get(`/api/scans/${r.id}`); this.show({...(s.result || {}), summary: s.summary}); this.t.show("Summary"); }});
    $("#o-go").onclick = () => this.start(); $("#o-d").onkeydown = (e) => { if (e.key === "Enter") this.start(); }; $("#o-cancel").onclick = () => this.job && this.job.cancel();
  },
  async start() {
    const domain = $("#o-d").value.trim(); if (!domain) return toast("Enter a domain", "warn");
    const ww = $("#o-ww").checked; if (ww && !await authorize(domain, "WhatWeb (active fingerprinting)")) return;
    try { const j = await post("/api/osint", {domain, whois: $("#o-whois").checked, dns: $("#o-dns").checked, crtsh: $("#o-crt").checked, harvester: $("#o-harv").checked, whatweb: ww, sources: $("#o-src").value, authorized: ww});
      $("#o-con").innerHTML = ""; this.t.show("Console"); $("#o-go").disabled = true; $("#o-cancel").disabled = false; const end = () => { $("#o-go").disabled = false; $("#o-cancel").disabled = true; };
      this.job = trackJob(j.data, {cons: $("#o-con"), prog: $("#o-prog"), onDone: (r) => { end(); this.show(r); this.t.show("Summary"); toast(`OSINT complete: ${r.summary}`, "ok"); }, onError: end}); } catch (e) { fail(e); }
  },
  show(o) {
    const w = o.whois || {}, rec = (o.dns || {}).records || {}, s = []; s.push([`OSINT report for ${o.domain}\n`, "h"], [`${o.summary || ""}\n`, "k"], ["\nRegistration\n", "h"]);
    ["registrar", "org", "country", "creation_date", "expiration_date"].forEach((k) => w[k] && s.push([`  ${k.replace("_", " ").padEnd(18)}${w[k]}\n`, null]));
    if (w.error) s.push([`  WHOIS unavailable: ${w.error}\n`, "warn"]); if (!Object.keys(w).length) s.push(["  (not requested)\n", "k"]);
    s.push(["\nInfrastructure\n", "h"]); ["A", "AAAA", "MX", "NS"].forEach((t) => rec[t] && s.push([`  ${t.padEnd(6)}${rec[t].join(", ").slice(0, 300)}\n`, null]));
    if (Object.keys(rec).length) { const spf = (rec.TXT || []).find((x) => x.toLowerCase().startsWith("v=spf1")); s.push([`  SPF   ${spf ? "present: " + spf.slice(0, 120) : "NOT FOUND (email spoofing risk)"}\n`, spf ? null : "warn"]); }
    const hosts = [...new Set([...(o.hosts || []), ...(o.subdomains || [])])].sort();
    s.push(["\nPublic exposure\n", "h"], [`  Emails discovered     ${(o.emails || []).length}\n  Hosts / subdomains    ${hosts.length}\n  IP addresses          ${(o.ips || []).length}\n  Technologies          ${(o.technologies || []).length}\n`, null]);
    if ((o.errors || []).length) { s.push(["\nUnavailable / errors\n", "h"]); o.errors.forEach((e) => s.push([`  - ${e}\n`, "warn"])); }
    $("#o-sum").innerHTML = detailHTML(s); $("#o-whv").textContent = w.raw || JSON.stringify(w, null, 2);
    this.dns.setRows(Object.entries(rec).flatMap(([t, vs]) => vs.map((v, i) => ({id: t + i, type: t, value: v}))));
    this.em.setRows((o.emails || []).map((e) => ({id: e, email: e, source: "theHarvester"})));
    const sub = new Set(o.subdomains || []); this.hosts.setRows(hosts.map((x) => { const [n, ip] = x.split(":"); return {id: x, host: n, ip: ip || "", source: sub.has(x) ? "crt.sh" : "theHarvester"}; }));
    this.tech.setRows((o.technologies || []).map((x, i) => ({...x, id: i})));
  },
  async loadHist() { this.hist.setRows(await get("/api/scans?tools=osint")); },
  refresh() {}};

// ------------------------------------------------------------------- logs
PAGES.logs = {title: "Log Monitoring & Analysis", sub: "Watchdog real-time monitoring, brute force & attack pattern detection", icon: "\u2630", interval: 2500,
  mount(root) {
    root.innerHTML = `<div class="card bar"><span id="l-st"></span>
      <button class="btn primary" id="l-add">+ Add file / folder path</button><button class="btn" id="l-sys">Add system logs</button>
      <input type="file" id="l-file" class="hidden"><button class="btn" id="l-an">Analyze file now...</button></div>
      <div><div class="card"><div class="bar"><h4 class="grow">Monitored paths</h4><button class="btn sm" id="l-reset">Reset position</button><button class="btn sm" id="l-tog">Enable/Disable</button><button class="btn sm danger" id="l-rm">Remove</button></div><div id="l-paths"></div></div>
      </div>
      <div><div class="card"><div class="bar"><h4 class="grow">Event history</h4><select id="l-sev"><option>All</option>${SEV.map((s) => `<option>${s}</option>`).join("")}</select><input id="l-q" placeholder="Search IP, user, rule..." size="24"><button class="btn sm danger" id="l-clear">Clear history</button></div><div id="l-ev"></div></div></div>`;
    this.paths = new Table($("#l-paths"), [{k: "path", t: "Path"}, {k: "enabled", t: "Enabled", f: (v) => v ? "yes" : "no"}, {k: "events_found", t: "Events"}, {k: "last_checked", t: "Last checked"}, {k: "status", t: "Status"}], {height: 170, empty: "MiniSOC sign-ins are recorded automatically. Add a log file/folder to watch it too."});
    this.ev = new Table($("#l-ev"), [{k: "timestamp", t: "Detected"}, {k: "severity", t: "Severity", f: sevBadge}, {k: "rule", t: "Rule"}, {k: "src_ip", t: "Source IP"}, {k: "username", t: "User"}, {k: "message", t: "Log line"}, {k: "file", t: "File"}], {height: 380, empty: "No log events yet"});
    const act = (fn) => async () => { try { await fn(); this.refresh(); } catch (e) { fail(e); } };
    const sel = () => { const s = this.paths.selected(); if (!s.length) throw new Error("Select a path first"); return s[0]; };
    $("#l-add").onclick = act(async () => { const r = await modal("Add log path", [{k: "p", label: "Full path to a log file or folder on this computer (e.g. C:\\logs\\access.log or /var/log/auth.log)"}], "Add"); if (r && r.p) await post("/api/logs/paths", {path: r.p}); });
    $("#l-sys").onclick = act(async () => { const j = await post("/api/logs/system"); toast(j.data.length ? `Added: ${j.data.join(", ")}` : "No common Linux system logs found (on Windows export Security events to a text file and add it)", j.data.length ? "ok" : "warn", 8000); });
    $("#l-reset").onclick = act(() => post(`/api/logs/paths/${sel().id}/reset`)); $("#l-tog").onclick = act(() => post(`/api/logs/paths/${sel().id}/toggle`)); $("#l-rm").onclick = act(async () => { const r = sel(); if (!await confirmBox(`Stop watching ${r.path} and delete its events, alerts and the incidents they opened?`)) return;
      const j = await post(`/api/logs/paths/${r.id}/remove`); toast(`Removed: ${j.data.events} event(s), ${j.data.alerts} alert(s), ${j.data.incidents} incident(s) deleted`, "ok"); });
    $("#l-an").onclick = () => $("#l-file").click();
    $("#l-file").onchange = act(async () => { const f = $("#l-file").files[0]; if (!f) return; const fd = new FormData(); fd.append("file", f); const r = (await api("/api/logs/analyze", {method: "POST", form: fd})).data;
      toast(`${f.name}: ${r.findings} event(s) detected ${Object.entries(r.by_severity).map(([k, v]) => `${k}: ${v}`).join(", ")}`, r.findings ? "warn" : "ok", 8000); $("#l-file").value = ""; });
    $("#l-clear").onclick = act(async () => { if (await confirmBox("Delete all stored log events? This cannot be undone.")) await post("/api/logs/clear"); });
    $("#l-sev").onchange = () => this.refresh(); $("#l-q").oninput = () => this.refresh();
  },
  async refresh() {
    const s = await get("/api/logs/state");
    $("#l-st").innerHTML = s.running ? dot(`Live - recording automatically (${s.lines} log lines processed)`, "#22c55e") : dot("Not running - restart MiniSOC", "#ef4444");
    this.paths.setRows(s.paths);
    this.ev.setRows(await get(`/api/logs/events?severity=${$("#l-sev").value}&q=${encodeURIComponent($("#l-q").value)}`));
  }};

// --------------------------------------------------------- alerts/incidents
PAGES.alerts = {title: "Alerts & Incidents", sub: "Triage alerts, manage incident lifecycle and analyst notes", icon: "\u26A1", interval: 5000,
  mount(root) {
    root.innerHTML = `<div id="a-tabs"></div>`; const t = tabs($("#a-tabs"), ["Alerts", "Incidents"]); this.t = t;
    t.panes.Alerts.innerHTML = `<div class="kpis" id="a-kpi"></div><div class="bar"><select id="a-sev"><option>All</option>${SEV.map((s) => `<option>${s}</option>`).join("")}</select><select id="a-st"><option>All</option><option>New</option><option>Acknowledged</option><option>Closed</option></select>
      <input id="a-q" placeholder="Search description / IP / category..." size="28"><button class="btn sm" data-s="Acknowledged">Acknowledge</button><button class="btn sm" data-s="Closed">Close</button><button class="btn sm" data-s="New">Reopen</button>
      <button class="btn sm primary" id="a-esc">\u2191 Escalate to incident</button><button class="btn sm danger" id="a-del">Delete</button><span class="muted small">Ctrl+click to select several</span></div>
      <div class="grid g31"><div id="a-tbl"></div><div class="detail" id="a-det" style="min-height:300px">Select an alert.</div></div>`;
    t.panes.Incidents.innerHTML = `<div class="bar"><select id="i2-st"><option>All</option><option>Open</option><option>Investigating</option><option>Resolved</option></select><select id="i2-sev"><option>All</option>${SEV.slice(0, 4).map((s) => `<option>${s}</option>`).join("")}</select>
      <input id="i2-q" placeholder="Search incidents..." size="24"><button class="btn sm primary" id="i2-new">+ New incident</button><button class="btn sm danger" id="i2-del">Delete</button><span id="i2-cnt" class="muted small"></span></div>
      <div class="grid g32"><div id="i2-tbl"></div><div class="card"><h3 id="i2-title">Select an incident</h3><div id="i2-edit" class="hidden">
        <div class="bar" style="margin-top:8px"><label class="lbl">Status</label><select id="i2-s"><option>Open</option><option>Investigating</option><option>Resolved</option></select><label class="lbl">Severity</label><select id="i2-v">${SEV.slice(0, 4).map((s) => `<option>${s}</option>`).join("")}</select>
          <label class="lbl">Assigned</label><input id="i2-a" size="12"><button class="btn sm success" id="i2-save">Save</button></div>
        <div class="detail" id="i2-info" style="max-height:220px"></div><h4 style="margin:10px 0 4px">Analyst notes / timeline</h4><div class="detail" id="i2-notes" style="max-height:220px"></div>
        <div class="bar" style="margin-top:6px"><input id="i2-note" class="grow" placeholder="Add an investigation note..."><button class="btn sm primary" id="i2-add">Add note</button></div></div></div></div>`;
    this.at = new Table($("#a-tbl"), [{k: "id", t: "ID"}, {k: "timestamp", t: "First seen"}, {k: "last_seen", t: "Last seen"}, {k: "severity", t: "Severity", f: sevBadge}, {k: "category", t: "Category"}, {k: "source_module", t: "Module"}, {k: "src_ip", t: "Source IP"}, {k: "count", t: "Count"}, {k: "status", t: "Status", f: stBadge}, {k: "incident_id", t: "Incident", f: (v) => v ? "INC-" + String(v).padStart(4, "0") : ""}, {k: "description", t: "Description"}],
      {height: 470, multi: true, onSelect: (s, r) => { $("#a-det").innerHTML = detailHTML([[`Alert #${r.id}\n`, "h"], [r.description + "\n\n", null], ...["severity", "category", "source_module", "src_ip", "dst_ip", "timestamp", "last_seen", "count", "status"].flatMap((k) => [[k.replace("_", " ").padEnd(14), "k"], [(r[k] ?? "-") + "\n", null]])]); }});
    this.it = new Table($("#i2-tbl"), [{k: "id", t: "ID", f: (v) => "INC-" + String(v).padStart(4, "0")}, {k: "severity", t: "Severity", f: sevBadge}, {k: "status", t: "Status", f: stBadge}, {k: "title", t: "Title"}, {k: "assigned_to", t: "Assigned"}, {k: "alert_count", t: "Alerts"}, {k: "note_count", t: "Notes"}, {k: "updated_at", t: "Updated"}], {height: 520, onSelect: (s, r) => this.openInc(r.id)});
    const ids = () => { const s = this.at.selected(); if (!s.length) throw new Error("Select one or more alerts first"); return s; };
    t.panes.Alerts.querySelectorAll("[data-s]").forEach((b) => b.onclick = async () => { try { await post("/api/alerts/status", {ids: ids().map((r) => r.id), status: b.dataset.s}); this.refresh(); } catch (e) { fail(e); } });
    $("#a-del").onclick = async () => { try { const s = ids(); if (await confirmBox(`Permanently delete ${s.length} alert(s)? This cannot be undone.`)) { await post("/api/alerts/delete", {ids: s.map((r) => r.id)}); this.refresh(); } } catch (e) { fail(e); } };
    $("#a-esc").onclick = async () => { try { const s = ids(); const top = s.slice().sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity))[0];
      const r = await modal("Create incident from alerts", [{k: "title", label: "Title", value: `${top.category} - ${top.src_ip || "multiple sources"}`}, {k: "severity", label: "Severity", type: "select", options: SEV.slice(0, 4), value: SEV.slice(0, 4).includes(top.severity) ? top.severity : "Low"}, {k: "description", label: "Description", type: "textarea", value: s.slice(0, 20).map((x) => "- " + x.description).join("\n")}], "Create incident");
      if (!r) return; const j = await post("/api/alerts/escalate", {ids: s.map((x) => x.id), ...r}); toast(`Incident INC-${String(j.data.incident_id).padStart(4, "0")} created`, "ok"); this.t.show("Incidents"); await this.refresh(); this.openInc(j.data.incident_id); } catch (e) { fail(e); } };
    ["a-sev", "a-st", "i2-st", "i2-sev"].forEach((id) => $("#" + id).onchange = () => this.refresh()); ["a-q", "i2-q"].forEach((id) => $("#" + id).oninput = () => this.refresh());
    $("#i2-new").onclick = async () => { const r = await modal("New incident", [{k: "title", label: "Title"}, {k: "severity", label: "Severity", type: "select", options: SEV.slice(0, 4), value: "Medium"}, {k: "assigned_to", label: "Assigned to", value: ME.username}, {k: "src_ip", label: "Source IP / host"}, {k: "description", label: "Description", type: "textarea"}], "Create");
      if (r) try { const j = await post("/api/incidents", r); await this.refresh(); this.openInc(j.data.id); } catch (e) { fail(e); } };
    $("#i2-del").onclick = async () => { if (this.cur && await confirmBox(`Permanently delete INC-${String(this.cur).padStart(4, "0")} and its notes?`)) { await api(`/api/incidents/${this.cur}`, {method: "DELETE"}); this.cur = null; $("#i2-edit").classList.add("hidden"); $("#i2-title").textContent = "Select an incident"; this.refresh(); } };
    $("#i2-save").onclick = async () => { try { await api(`/api/incidents/${this.cur}`, {method: "PUT", body: {status: $("#i2-s").value, severity: $("#i2-v").value, assigned_to: $("#i2-a").value}}); toast("Incident updated", "ok"); this.openInc(this.cur); this.refresh(); } catch (e) { fail(e); } };
    const addNote = async () => { const n = $("#i2-note").value.trim(); if (!n || !this.cur) return; try { await post(`/api/incidents/${this.cur}/notes`, {note: n}); $("#i2-note").value = ""; this.openInc(this.cur); this.refresh(); } catch (e) { fail(e); } };
    $("#i2-add").onclick = addNote; $("#i2-note").onkeydown = (e) => { if (e.key === "Enter") addNote(); };
  },
  async openInc(id) {
    const i = await get(`/api/incidents/${id}`); this.cur = id; $("#i2-edit").classList.remove("hidden");
    $("#i2-title").textContent = `INC-${String(id).padStart(4, "0")}  ${i.title}`; $("#i2-s").value = i.status; $("#i2-v").value = SEV.slice(0, 4).includes(i.severity) ? i.severity : "Low"; $("#i2-a").value = i.assigned_to || "";
    $("#i2-info").innerHTML = detailHTML([["Created  ", "k"], [i.created_at + "\n", null], ["Updated  ", "k"], [i.updated_at + "\n", null], ...(i.resolved_at ? [["Resolved ", "k"], [i.resolved_at + "\n", "good"]] : []), ...(i.src_ip ? [["Source   ", "k"], [i.src_ip + "\n", null]] : []),
      ["\nDescription\n", "h"], [(i.description || "-") + "\n", null], [`\nLinked alerts (${i.alerts.length})\n`, "h"], ...i.alerts.slice(0, 30).map((a) => [`  #${a.id} [${a.severity}] x${a.count} ${a.description.slice(0, 150)}\n`, null])]);
    $("#i2-notes").innerHTML = i.notes.length ? detailHTML(i.notes.flatMap((n) => [[`${n.timestamp}  ${n.author}\n`, "h"], [`  ${n.note}\n`, null]])) : `<span class="k">No notes yet.</span>`;
  },
  async refresh() {
    const p = new URLSearchParams({severity: $("#a-sev").value, status: $("#a-st").value, q: $("#a-q").value}); const j = await api("/api/alerts?" + p);
    this.at.setRows(j.data); const c = j.counts, k = (t, v, col) => `<div class="kpi" style="--c:${col}"><small>${t}</small><b>${v}</b></div>`;
    $("#a-kpi").innerHTML = k("New (unreviewed)", j.new, "#06b6d4") + SEV.slice(0, 4).map((s) => k(s, c[s] || 0, SEVC[s])).join("") + k("Total", Object.values(c).reduce((a, b) => a + b, 0), "#94a3b8");
    const q = new URLSearchParams({status: $("#i2-st").value, severity: $("#i2-sev").value, q: $("#i2-q").value}); const inc = await get("/api/incidents?" + q);
    this.it.setRows(inc); $("#i2-cnt").textContent = `${inc.length} incident(s), ${inc.filter((x) => x.status !== "Resolved").length} open`;
  }};

// ---------------------------------------------------------------- reports
PAGES.reports = {title: "Security Reports", sub: "Generate PDF reports and export data", icon: "\u2399",
  async mount(root) {
    const j = await api("/api/reports");
    root.innerHTML = `<div class="grid g32"><div class="card"><h4>New PDF report</h4><div class="bar"><label class="lbl">Title</label><input id="r-t" size="40" value="MiniSOC Security Assessment Report"><label class="lbl">Period</label><select id="r-p">${j.periods.map((p) => `<option ${p === "Last 7 days" ? "selected" : ""}>${p}</option>`).join("")}</select></div>
        <div class="bar">${j.sections.map((s, i) => `<label class="cb" style="min-width:200px"><input type="checkbox" class="r-s" value="${esc(s)}" checked> ${esc(s)}</label>`).join("")}</div>
        <div class="bar"><button class="btn success" id="r-go">Generate PDF</button><div class="prog" id="r-prog"><i></i></div><span id="r-st"></span></div></div>
      <div class="card"><h4>Export data (CSV)</h4><div class="bar"><select id="r-ds">${j.exports.map((e) => `<option>${esc(e)}</option>`).join("")}</select><button class="btn primary" id="r-csv">Download CSV</button></div><div class="muted small">Reports are saved in the project's <b>reports</b> folder.</div></div></div>
      <div class="card"><div class="bar"><h4 class="grow">Previous reports</h4><button class="btn sm primary" id="r-open">Open</button><button class="btn sm" id="r-dl">Download</button><button class="btn sm danger" id="r-del">Delete</button></div><div id="r-tbl"></div></div>`;
    this.tbl = new Table($("#r-tbl"), [{k: "id", t: "ID"}, {k: "created_at", t: "Created"}, {k: "title", t: "Title"}, {k: "period", t: "Period"}, {k: "generated_by", t: "Analyst"}, {k: "summary", t: "Summary"}, {k: "file", t: "File", f: (v, r) => esc(v) + (r.exists ? "" : " (missing)")}], {height: 360, onDbl: (r) => window.open(`/api/reports/${r.id}/file`, "_blank"), empty: "No reports yet"});
    const sel = () => { const s = this.tbl.selected(); if (!s.length) { toast("Select a report first", "warn"); return null; } return s[0]; };
    $("#r-open").onclick = () => { const s = sel(); if (s) window.open(`/api/reports/${s.id}/file`, "_blank"); };
    $("#r-dl").onclick = () => { const s = sel(); if (s) location.href = `/api/reports/${s.id}/file?download=1`; };
    $("#r-del").onclick = async () => { const s = sel(); if (s && await confirmBox("Delete this report and its PDF file? This cannot be undone.")) { await api(`/api/reports/${s.id}`, {method: "DELETE"}); this.refresh(); } };
    $("#r-csv").onclick = () => location.href = `/api/export/${encodeURIComponent($("#r-ds").value)}`;
    $("#r-go").onclick = async () => {
      const sections = [...document.querySelectorAll(".r-s:checked")].map((x) => x.value); if (!sections.length) return toast("Select at least one section", "warn");
      try { const jb = await post("/api/reports", {title: $("#r-t").value, period: $("#r-p").value, sections}); $("#r-go").disabled = true; $("#r-st").innerHTML = dot("Generating report ...", "#06b6d4");
        trackJob(jb.data, {prog: $("#r-prog"), onDone: async (r) => { $("#r-go").disabled = false; $("#r-st").innerHTML = dot(`Saved: ${r.summary}`, "#22c55e"); toast("Report generated", "ok"); await this.refresh(); const top = this.tbl.rows[0]; if (top) window.open(`/api/reports/${top.id}/file`, "_blank"); }, onError: () => { $("#r-go").disabled = false; }}); } catch (e) { fail(e); }
    };
  },
  async refresh() { this.tbl.setRows(await get("/api/reports")); }};

// --------------------------------------------------------------- settings
const THRESH = [["bruteforce_threshold", "Failed logins before brute-force alert"], ["bruteforce_window_seconds", "Brute-force window (seconds)"], ["portscan_threshold", "Distinct ports for port-scan alert"], ["portscan_window_seconds", "Port-scan window (seconds)"],
  ["synflood_threshold", "SYN packets / 10s for SYN-flood alert"], ["icmpflood_threshold", "ICMP packets / 10s for ICMP-flood alert"], ["dns_query_length_threshold", "DNS query length for tunneling alert"], ["http_404_threshold", "HTTP 404s / 60s for directory brute force"], ["exfil_bytes_threshold", "Bytes / 60s for large-transfer alert"],
  ["nmap_timeout", "Nmap timeout (s)"], ["nikto_timeout", "Nikto timeout (s)"], ["gobuster_timeout", "Gobuster timeout (s)"], ["whatweb_timeout", "WhatWeb timeout (s)"], ["nuclei_timeout", "Nuclei timeout (s)"], ["harvester_timeout", "theHarvester timeout (s)"], ["tshark_max_duration", "TShark max capture (s)"]];
const GENERAL = [["analyst_name", "Analyst name (used in reports)"], ["dashboard_refresh_seconds", "Dashboard refresh (seconds)"], ["event_retention_days", "Delete events older than (days, 0 = keep)"], ["harvester_sources", "Default theHarvester sources"], ["gobuster_wordlist", "Default Gobuster wordlist"], ["gobuster_threads", "Default Gobuster threads"], ["default_interface", "Default monitoring interface"]];
const KEYS = [["api_virustotal", "VirusTotal API key", "https://www.virustotal.com/gui/my-apikey"], ["api_abuseipdb", "AbuseIPDB API key", "https://www.abuseipdb.com/account/api"], ["api_otx", "AlienVault OTX API key", "https://otx.alienvault.com/api"], ["api_abusech", "abuse.ch Auth-Key (URLhaus/MalwareBazaar)", "https://auth.abuse.ch/"], ["geoip_db_path", "GeoLite2 .mmdb path (optional)", ""]];
PAGES.settings = {title: "Settings", sub: "Configuration, integrations and tool status", icon: "\u2699",
  async mount(root) {
    root.innerHTML = `<div id="s-tabs"></div>`; const t = tabs($("#s-tabs"), ["General", "Detection", "API Keys", "Notifications", "Tools", "Authorized Scope", "Users", "Account", "Database"], (n) => { if (!can("admin")) return; if (n === "Tools") this.loadTools(); if (n === "API Keys") this.loadFeeds(); if (n === "Users") this.loadUsers(); }); this.t = t;
    const form = (rows, id) => `<div class="card">${rows.map(([k, l, hint]) => `<div class="bar"><label style="min-width:330px">${esc(l)}${hint ? ` <a class="small" href="${hint}" target="_blank" rel="noopener noreferrer">get key</a>` : ""}</label><input data-k="${k}" size="46" ${k.startsWith("api_") ? 'type="password"' : ""}></div>`).join("")}</div><button class="btn success" data-save="${id}">Save</button>`;
    t.panes.General.innerHTML = form(GENERAL, "g") + `<div class="card" style="margin-top:10px"><div class="bar"><label style="min-width:330px">Auto-create incidents for High alerts</label><select data-k="auto_incident_high"><option value="1">Yes</option><option value="0">No (Critical only)</option></select></div></div>`;
    t.panes.Detection.innerHTML = form(THRESH, "d") + ` <button class="btn" id="s-def">Restore defaults</button>`;
    t.panes["API Keys"].innerHTML = `<div class="card"><div class="bar"><h4 class="grow">Free threat-intelligence feeds (no API key needed)</h4><button class="btn sm primary" id="s-fu">&#8635; Update feeds now</button><div class="prog" id="s-fprog"><i></i></div></div>
      <div class="muted small" style="margin-bottom:6px">Used automatically by the IOC Analyzer and the network monitors. Refreshed every 6-12 hours. Shodan InternetDB is queried live for IP addresses.</div><div id="s-feeds"></div></div>
      <div class="muted small" style="margin:6px 0">Optional API keys add more sources. Each key is personal: create a free account on the linked site, copy your key, paste it here and save. Keys are stored only in your local database and are never shown in full again.</div>` + form(KEYS, "k");
    t.panes.Tools.innerHTML = `<div class="bar"><button class="btn success" id="s-inst">&#11015; Install missing tools</button><button class="btn primary" id="s-rc">&#8635; Re-check tools</button><div class="prog" id="s-iprog"><i></i></div><span class="muted small">Downloads official Windows builds into MiniSOC\\tools (no admin rights needed). Select a tool for details.</span></div>
      <pre class="console hidden" id="s-icon" style="height:220px;margin-bottom:8px"></pre>
      <div class="grid g32"><div><div id="s-tools"></div><h4 style="margin:10px 0 6px">Python libraries</h4><div id="s-libs"></div></div><div class="card"><div class="detail mono" id="s-help" style="min-height:260px"></div>
      <div class="bar" style="margin-top:8px"><input id="s-cp" class="grow" placeholder="C:\\Program Files\\Nmap\\nmap.exe"><button class="btn sm" id="s-setp">Set path</button><button class="btn sm" id="s-clrp">Clear</button></div></div></div>`;
    t.panes.Notifications.innerHTML = `<div class="card"><h4>Phone alert on sign-in brute force</h4>
      <div class="muted small" style="margin-bottom:8px">When someone enters a wrong MiniSOC password 3 times within 5 minutes, MiniSOC sends a message to your phone (Telegram or WhatsApp; at most one message per IP every 5 minutes).</div>
      <div class="bar"><label style="min-width:260px">Send phone alerts</label><select data-k="notify_whatsapp"><option value="0">Off</option><option value="1">On</option></select></div>
      <div class="bar"><label style="min-width:260px">Service</label><select data-k="notify_provider" id="s-np"><option value="telegram">Telegram bot (free)</option><option value="callmebot">WhatsApp - CallMeBot (free, personal use)</option><option value="twilio">WhatsApp - Twilio</option></select></div>
      <div id="s-tg"><div class="bar"><label style="min-width:260px">Telegram bot token <a class="small" href="https://t.me/BotFather" target="_blank" rel="noopener noreferrer">@BotFather</a></label><input data-k="notify_telegram_token" type="password" size="46" placeholder="123456789:ABC..."></div>
        <div class="bar"><label style="min-width:260px">Telegram chat ID</label><input data-k="notify_telegram_chat_id" size="24" placeholder="filled in automatically"></div>
        <div class="muted small">Setup: in Telegram, message <b>@BotFather</b>, send <b>/newbot</b>, pick a name and paste the token it gives you above. Then open your new bot, press <b>Start</b>, and click Send test message - MiniSOC links your chat automatically.</div></div>
      <div id="s-wa"><div class="bar"><label style="min-width:260px">Your WhatsApp number (with country code)</label><input data-k="notify_phone" size="24" placeholder="+919876543210"></div></div>
      <div id="s-cmb"><div class="bar"><label style="min-width:260px">CallMeBot API key <a class="small" href="https://www.callmebot.com/blog/free-api-whatsapp-messages/" target="_blank" rel="noopener noreferrer">get key</a></label><input data-k="notify_callmebot_key" type="password" size="24"></div>
        <div class="muted small">Setup: save CallMeBot's number (shown on its page) in your contacts, send it the WhatsApp message <b>I allow callmebot to send me messages</b>, and paste the API key it replies with. If its page says the bot is full, try again later or use Twilio.</div></div>
      <div id="s-twl"><div class="bar"><label style="min-width:260px">Twilio Account SID <a class="small" href="https://console.twilio.com/" target="_blank" rel="noopener noreferrer">console</a></label><input data-k="notify_twilio_sid" size="40"></div>
        <div class="bar"><label style="min-width:260px">Twilio Auth Token</label><input data-k="notify_twilio_token" type="password" size="40"></div>
        <div class="bar"><label style="min-width:260px">From (sandbox number)</label><input data-k="notify_twilio_from" size="30"></div>
        <div class="bar"><label style="min-width:260px">Template Content SID (trial accounts)</label><input data-k="notify_twilio_content_sid" size="40" placeholder="HX... (filled in automatically)"></div>
        <div class="muted small">Setup: create a free Twilio account, open Messaging &rarr; Try it out &rarr; Send a WhatsApp message, and send the <b>join &lt;code&gt;</b> message it shows from your WhatsApp. The sandbox only delivers alerts within 24 hours of your last message to it, and you must re-join every 3 days. New trial accounts ("Try out WhatsApp", join twilio-trial) only send templates: leave the Template field empty and MiniSOC creates its own template on the first test message.</div></div></div>
      <button class="btn success" data-save="n">Save</button> <button class="btn primary" id="s-ntest">Send test message</button> <span id="s-nres" class="small"></span>`;
    t.panes["Authorized Scope"].innerHTML = `<div class="card"><div class="muted small">Authorized targets - one per line (IP, CIDR, domain or *.domain). When the list has active entries, scans of targets outside it are BLOCKED. Every scan also needs explicit confirmation, which is written to the audit log. Lines starting with # are ignored.</div><textarea data-k="authorized_scope" rows="12" style="margin-top:8px"></textarea></div><button class="btn success" data-save="s">Save scope</button>`;
    t.panes.Account.innerHTML = `<div class="card"><div id="s-me" class="muted"></div><h4 style="margin-top:10px">Change password</h4><div class="bar"><input type="password" id="s-po" placeholder="Current password"><input type="password" id="s-pn" placeholder="New password (min 8)"><input type="password" id="s-pn2" placeholder="Confirm new password"><button class="btn success" id="s-pw">Change password</button></div>
      <h4 style="margin-top:14px">What your role can do</h4><div id="s-myperms"></div></div>`;
    t.panes.Users.innerHTML = `<div class="card"><h4>Create user</h4><div class="bar"><input id="s-nu" placeholder="username (min 3)"><input type="password" id="s-npw" placeholder="password (min 8)" autocomplete="new-password"><select id="s-nr"><option value="analyst">SOC Analyst</option><option value="viewer">Viewer (read-only)</option><option value="admin">Administrator</option></select><button class="btn primary" id="s-cu">Create user</button></div></div>
      <div class="card"><h4>Users</h4><div id="s-ulist"></div></div>
      <div class="card"><h4>Role permissions</h4><div id="s-matrix"></div><div class="muted small" style="margin-top:6px">The server checks these permissions on every request; buttons a role cannot use are hidden. Denied attempts are recorded in Log Monitoring as "MiniSOC Access Denied". You cannot change, disable or delete your own account, and the last active administrator is protected.</div></div>`;
    t.panes.Database.innerHTML = `<div class="card"><div class="detail mono" id="s-db"></div><div class="bar" style="margin-top:8px"><button class="btn primary" id="s-bk">Backup database</button><button class="btn" id="s-pg">Purge old events now</button><button class="btn danger" data-clr="network_events">Clear network events</button><button class="btn danger" data-clr="ioc_analysis">Clear IOC history</button></div></div>`;
    root.querySelectorAll("[data-save]").forEach((b) => b.onclick = () => this.save(b.closest(".pane")));
    const np = () => { const v = $("#s-np").value; $("#s-tg").style.display = v === "telegram" ? "" : "none"; $("#s-wa").style.display = v === "telegram" ? "none" : ""; $("#s-cmb").style.display = v === "callmebot" ? "" : "none"; $("#s-twl").style.display = v === "twilio" ? "" : "none"; };
    $("#s-np").onchange = np; np();
    $("#s-ntest").onclick = async () => { const r = $("#s-nres"); r.textContent = "Saving and sending..."; r.style.color = "";
      try { await this.save(t.panes.Notifications); const j = await post("/api/notify/test"); r.textContent = j.data.result + " - check your phone"; r.style.color = "#22c55e"; }
      catch (e) { r.textContent = e.message || String(e); r.style.color = "#ef4444"; } };
    $("#s-def").onclick = () => { THRESH.forEach(([k]) => root.querySelector(`[data-k="${k}"]`).value = this.defaults[k]); this.save(t.panes.Detection); };
    $("#s-inst").onclick = async () => {
      if (!await confirmBox("Download and install the missing security tools into the MiniSOC\\tools folder? This downloads several hundred MB (portable Perl for Nikto, Ruby for WhatWeb, Nuclei templates) and can take 10-20 minutes. MiniSOC keeps working meanwhile.", "Install")) return;
      try { const j = await post("/api/tools/install"); $("#s-icon").classList.remove("hidden"); $("#s-icon").innerHTML = ""; $("#s-inst").disabled = true;
        trackJob(j.data, {cons: $("#s-icon"), prog: $("#s-iprog"), onDone: async () => { $("#s-inst").disabled = false; await this.loadTools(); toast("Tool installation finished - see the log above", "ok", 8000); }, onError: () => { $("#s-inst").disabled = false; this.loadTools(); }}); } catch (e) { fail(e); } };
    $("#s-rc").onclick = async () => { toast("Detecting security tools ..."); await post("/api/tools/recheck"); this.loadTools(); toast("Tool detection complete", "ok"); };
    $("#s-setp").onclick = () => this.setPath($("#s-cp").value); $("#s-clrp").onclick = () => this.setPath("");
    $("#s-pw").onclick = async () => { try { await post("/api/account/password", {old: $("#s-po").value, new: $("#s-pn").value, new2: $("#s-pn2").value}); ["s-po", "s-pn", "s-pn2"].forEach((i) => $("#" + i).value = ""); toast("Password changed", "ok"); } catch (e) { fail(e); } };
    $("#s-cu").onclick = async () => { try { await post("/api/users", {username: $("#s-nu").value, password: $("#s-npw").value, role: $("#s-nr").value}); toast("User created", "ok"); $("#s-nu").value = $("#s-npw").value = ""; this.loadUsers(); } catch (e) { fail(e); } };
    $("#s-ulist").onclick = async (e) => { const b = e.target.closest("button[data-ua]"); if (!b) return; const id = b.dataset.id, name = b.dataset.name;
      try {
        if (b.dataset.ua === "toggle") { await api(`/api/users/${id}`, {method: "PUT", body: {disabled: b.dataset.dis !== "1"}}); toast(`${name} ${b.dataset.dis === "1" ? "enabled" : "disabled"}`, "ok"); }
        if (b.dataset.ua === "pw") { const r = await modal(`Reset password for ${name}`, [{k: "password", label: "New password (min 8)", type: "password"}], "Reset password"); if (!r) return; await api(`/api/users/${id}`, {method: "PUT", body: {password: r.password}}); toast("Password reset", "ok"); }
        if (b.dataset.ua === "del") { if (!await confirmBox(`Delete user ${name}? They will be signed out immediately. This cannot be undone.`, "Delete user")) return; await api(`/api/users/${id}`, {method: "DELETE"}); toast("User deleted", "ok"); }
        this.loadUsers();
      } catch (err) { fail(err); this.loadUsers(); } };
    $("#s-ulist").onchange = async (e) => { const sel = e.target.closest("select[data-role]"); if (!sel) return;
      try { await api(`/api/users/${sel.dataset.id}`, {method: "PUT", body: {role: sel.value}}); toast(`Role changed to ${sel.options[sel.selectedIndex].text}`, "ok"); } catch (err) { fail(err); } this.loadUsers(); };
    if (!can("admin")) { $("#s-tabs .tabs").querySelectorAll("button").forEach((b) => b.classList.toggle("hidden", b.dataset.n !== "Account")); t.show("Account"); }
    $("#s-bk").onclick = async () => { try { const j = await post("/api/database/backup"); toast(`Backup saved: ${j.data.path}`, "ok", 8000); } catch (e) { fail(e); } };
    $("#s-pg").onclick = async () => { const j = await post("/api/database/purge"); toast(`Removed ${j.data.removed} old event(s)`, "ok"); this.refresh(); };
    root.querySelectorAll("[data-clr]").forEach((b) => b.onclick = async () => { if (await confirmBox(`Permanently delete all rows from ${b.dataset.clr}? This cannot be undone.`)) { await post("/api/database/clear", {table: b.dataset.clr}); this.refresh(); } });
    this.feedsT = new Table($("#s-feeds"), [{k: "name", t: "Feed"}, {k: "type", t: "Type"}, {k: "entries", t: "Entries"}, {k: "updated", t: "Last update"}, {k: "error", t: "Status", f: (v, r) => v ? pill("High", "Error") + " " + esc(v) : r.entries ? pill("Low", "OK") : pill("Medium", "Not downloaded")}], {height: 260});
    $("#s-fu").onclick = async () => { try { const j = await post("/api/feeds/update"); trackJob(j.data, {prog: $("#s-fprog"), onDone: () => { this.loadFeeds(); toast("Threat feeds updated", "ok"); }}); } catch (e) { fail(e); } };
    this.toolsT = new Table($("#s-tools"), [{k: "name", t: "Tool"}, {k: "available", t: "Status", f: (v, r) => v ? pill("Low", "Installed") : r.builtin ? pill("Info", "Built-in") : pill("High", "Missing")}, {k: "version", t: "Version"}, {k: "module", t: "Used by"}, {k: "path", t: "Path", f: (v, r) => esc(v || r.builtin || "")}], {height: 330, onSelect: (s, r) => this.toolHelp(r)});
    this.libsT = new Table($("#s-libs"), [{k: "name", t: "Library"}, {k: "available", t: "Status", f: (v) => v ? pill("Low", "Installed") : pill("Medium", "Missing")}, {k: "purpose", t: "Purpose"}], {height: 260});
  },
  async loadUsers() {
    const d = await get("/api/users"); const roles = Object.entries(d.roles);
    $("#s-ulist").innerHTML = `<table><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Created</th><th>Last login</th><th>Actions</th></tr></thead><tbody>${d.users.map((u) => { const self = ME && u.id === ME.id;
      return `<tr><td>${esc(u.username)}${self ? ' <span class="muted small">(you)</span>' : ""}</td>
        <td><select data-role data-id="${u.id}" ${self ? "disabled" : ""}>${roles.map(([k, v]) => `<option value="${k}" ${k === u.role ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></td>
        <td>${u.disabled ? pill("High", "Disabled") : pill("Low", "Active")}</td><td>${esc(u.created_at || "")}</td><td>${esc(u.last_login || "never")}</td>
        <td>${self ? '<span class="muted small">use Account tab</span>' : `<button class="btn sm" data-ua="toggle" data-id="${u.id}" data-name="${esc(u.username)}" data-dis="${u.disabled ? 1 : 0}">${u.disabled ? "Enable" : "Disable"}</button> <button class="btn sm" data-ua="pw" data-id="${u.id}" data-name="${esc(u.username)}">Reset password</button> <button class="btn sm danger" data-ua="del" data-id="${u.id}" data-name="${esc(u.username)}">Delete</button>`}</td></tr>`; }).join("")}</tbody></table>`;
    $("#s-matrix").innerHTML = `<table><thead><tr><th>Permission</th>${roles.map(([, v]) => `<th>${esc(v)}</th>`).join("")}</tr></thead><tbody>${Object.entries(d.permissions).map(([p, desc]) => `<tr><td>${esc(desc)}</td>${roles.map(([r]) => `<td class="center">${d.matrix[r].includes(p) ? "&#10004;" : "&mdash;"}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  },
  async refresh() {
    const d = await get("/api/settings"); this.defaults = d.defaults;
    document.querySelectorAll("#page [data-k]").forEach((el) => { if (document.activeElement !== el) el.value = d.settings[el.dataset.k] ?? ""; }); if ($("#s-np")) $("#s-np").onchange();
    $("#s-me").textContent = `Signed in as ${d.me.username} - role: ${d.me.role_label || d.me.role}. Last login: ${d.me.last_login || "first login"}`;
    const PN = {view: "View dashboards, alerts, incidents, results and reports", scan: "Run scans, captures, IOC lookups and OSINT", logs: "Manage monitored log files", respond: "Triage alerts and work incidents", report: "Generate PDF reports", delete: "Delete stored data", admin: "Settings, tools and user accounts"};
    $("#s-myperms").innerHTML = Object.entries(PN).map(([k, v]) => `<div>${can(k) ? "&#10004;" : "&#10006;"} ${esc(v)}</div>`).join("");
    $("#s-db").textContent = `Database: ${d.db_path}\nSize: ${fmtBytes(d.db_size)}\n\n` + Object.entries(d.counts).map(([k, v]) => `${k.padEnd(26)}${v}`).join("\n");
  },
  async save(pane) {
    const b = {}; pane.querySelectorAll("[data-k]").forEach((el) => b[el.dataset.k] = el.value);
    try { await post("/api/settings", b); toast("Settings saved - detection thresholds apply the next time monitoring starts", "ok"); this.refresh(); } catch (e) { fail(e); }
  },
  async loadFeeds() { this.feedsT.setRows((await get("/api/feeds")).map((x) => ({...x, id: x.key}))); },
  async loadTools() { const d = await get("/api/tools"); this.tools = d.tools; this.toolsT.setRows(d.tools.map((x) => ({...x, id: x.name}))); this.libsT.setRows(d.libs.map((x) => ({...x, id: x.name})));
    if (!this.sel) { const miss = d.tools.filter((x) => !x.available && !x.builtin).map((x) => x.name);
      $("#s-help").textContent = (miss.length ? `Missing tools: ${miss.join(", ")}\n\nSelect a tool to see installation instructions.` : "All external tools detected.") +
        `\n\nRunning as ${d.admin ? "Administrator/root" : "a standard user"}.\n\nOn Kali Linux:\n  sudo apt install -y nmap tshark nikto gobuster whatweb nuclei theharvester whois dnsutils\n\nOn Windows: click "Install missing tools" above. Nuclei, Gobuster, Nikto (portable Perl), WhatWeb (Ruby) and theHarvester are downloaded into MiniSOC\\tools. Nmap and Wireshark/TShark use their own installers (already detected in Program Files). whois and dig are replaced by built-in Python libraries.`; } },
  toolHelp(r) { this.sel = r.name; $("#s-cp").value = r.custom_path || "";
    $("#s-help").textContent = `${r.name} - ${r.description}\nUsed by: ${r.module}\n\nStatus : ${r.available ? "INSTALLED" : r.builtin ? "BUILT-IN: " + r.builtin : "NOT INSTALLED"}\nPath   : ${r.path || "-"}\nVersion: ${r.version || "-"}\n\nInstallation:\n` + Object.entries(r.install).map(([o, c]) => `  [${o}]\n    ${c}`).join("\n") + `\n\nCustom path: ${r.custom_path || "(none)"}`; },
  async setPath(p) { if (!this.sel) return toast("Select a tool first", "warn"); try { await post("/api/settings", {[`tool_path_${this.sel}`]: p}); await post("/api/tools/recheck"); await this.loadTools(); this.toolHelp(this.tools.find((x) => x.name === this.sel)); toast("Tool path updated", "ok"); } catch (e) { fail(e); } }};

// ================================================================== shell
const ORDER = ["dashboard", "network", "nmap", "wireshark", "ioc", "vuln", "osint", "logs", "alerts", "reports", "settings"];
const NAMES = {dashboard: "Dashboard", network: "Network Monitoring", nmap: "Nmap Scanner", wireshark: "Wireshark Analyzer", ioc: "IOC Analyzer", vuln: "Vulnerability Scanner", osint: "OSINT Tools", logs: "Log Monitoring", alerts: "Alerts & Incidents", reports: "Reports", settings: "Settings"};
let ME = null, current = null, timer = null, mounted = {}, lastNew = -1;

async function go(key) {
  if (!PAGES[key]) key = "dashboard";
  if (location.hash !== "#" + key) history.replaceState(null, "", "#" + key);
  current = key; clearInterval(timer);
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.k === key));
  const P = PAGES[key]; $("#page-title").textContent = P.title; $("#page-sub").textContent = P.sub;
  const page = $("#page");
  Object.values(mounted).forEach((el) => el.classList.add("hidden"));
  if (!mounted[key]) { const el = document.createElement("div"); page.appendChild(el); mounted[key] = el;
    try { await P.mount(el); } catch (e) { el.innerHTML = `<div class="notice">Could not load this page: ${esc(e.message)}</div>`; delete mounted[key]; fail(e); return; } }
  mounted[key].classList.remove("hidden");
  const run = async () => { if (current !== key || typeof P.refresh !== "function") return; try { await P.refresh(); } catch (e) { setStatus(e.message, "error"); } };
  run(); if (P.interval) timer = setInterval(run, P.interval);
}

async function heartbeat() {
  if (!ME) return;
  try {
    const [a, n, l] = await Promise.all([api("/api/alerts?status=New"), get("/api/network/status?since=999999999"), get("/api/logs/state")]);
    $("#badge").textContent = a.new ? `\u25CF ${a.new} new alert(s)` : "";
    if (lastNew >= 0 && a.new > lastNew && a.data[0] && ["Critical", "High"].includes(a.data[0].severity)) toast(`[${a.data[0].severity.toUpperCase()} ALERT] ${a.data[0].category}: ${a.data[0].description}`, "error", 8000);
    lastNew = a.new;
    $("#ind-net").textContent = `\u25CF Network: ${n.running ? n.engine : "off"}`; $("#ind-net").classList.toggle("on", n.running);
    $("#ind-logs").textContent = `\u25CF Logs: ${l.running ? l.mode : "off"}`; $("#ind-logs").classList.toggle("on", l.running);
    const t = (await get("/api/tools")).tools; const okN = t.filter((x) => x.available || x.builtin).length; $("#ind-tools").textContent = `Tools: ${okN}/${t.length} available`;
  } catch (e) { /* ignore */ }
}

function showLogin(first) {
  ME = null; clearInterval(timer); $("#shell").classList.add("hidden"); $("#login").classList.remove("hidden");
  $("#login-sub").textContent = first ? "Create the administrator account" : "Analyst sign-in";
  $("#l-pass2").classList.toggle("hidden", !first); $("#l-pass2").required = !!first; $("#login-btn").textContent = first ? "Create account & sign in" : "Sign in";
  $("#login-form").dataset.first = first ? "1" : ""; $("#l-user").focus();
}

// ---- role-based access control (the server enforces it; this only hides what the role cannot use)
const PERM_UI = {
  scan: ["#m-go", "#m-cancel", "#n-start", "#n-stop", "#w-start", "#w-stop", "#w-open", "#w-ha", "#w-apply", "#i-go", "#i-bulk", "#v-go", "#v-cancel", "#o-go", "#o-cancel"],
  logs: ["#l-add", "#l-an", "#l-reset", "#l-tog", "#l-sys", "#l-rm"],
  respond: ["#a-esc", "[data-s]", "#i2-new", "#i2-save", "#i2-add", "#i2-note"],
  report: ["#r-go"],
  delete: ["#a-del", "#i2-del", "#l-clear", "#m-hd", "#r-del"],
};
const can = (p) => !!(ME && (ME.permissions || []).includes(p));
function applyPerms() {
  if (!ME) return;
  for (const [p, sels] of Object.entries(PERM_UI)) {
    if (can(p)) continue;
    document.querySelectorAll(sels.join(",")).forEach((el) => { if (!el.classList.contains("noperm")) { el.classList.add("noperm", "hidden"); el.disabled = true; } });
  }
}
new MutationObserver(() => { clearTimeout(applyPerms.t); applyPerms.t = setTimeout(applyPerms, 30); }).observe(document.body, {childList: true, subtree: true});

async function enter(user) {
  ME = user; $("#login").classList.add("hidden"); $("#shell").classList.remove("hidden");
  $("#who").innerHTML = `Signed in as ${esc(user.username)} ${pill({admin: "Critical", analyst: "Low", viewer: "Info"}[user.role] || "Info", user.role_label || user.role)}`;
  go((location.hash || "#dashboard").slice(1));
}

async function boot() {
  $("#nav").innerHTML = ORDER.map((k) => `<a data-k="${k}"><span class="ic">${PAGES[k].icon}</span>${NAMES[k]}</a>`).join("");
  $("#nav").onclick = (e) => { const a = e.target.closest("a"); if (a) go(a.dataset.k); };
  window.onhashchange = () => ME && current !== location.hash.slice(1) && go(location.hash.slice(1));
  $("#logout").onclick = async () => { if (await confirmBox("Sign out of MiniSOC? Running monitors keep running on the server until you stop them or close the MiniSOC console window.", "Sign out")) { await post("/api/logout"); location.hash = ""; location.reload(); } };
  $("#login-form").onsubmit = async (e) => { e.preventDefault(); $("#login-msg").textContent = "";
    const first = $("#login-form").dataset.first === "1", b = {username: $("#l-user").value, password: $("#l-pass").value, password2: $("#l-pass2").value};
    try { await post(first ? "/api/setup" : "/api/login", b); enter((await api("/api/me")).data.user); } catch (err) { $("#login-msg").textContent = err.message; } };
  setInterval(() => $("#clock").textContent = new Date().toLocaleString(), 1000);
  setInterval(heartbeat, 5000);
  try { const me = (await api("/api/me")).data; $("#ver").textContent = `v${me.version}`; if (me.user) { enter(me.user); heartbeat(); } else showLogin(me.first_run); }
  catch (e) { document.body.innerHTML = `<div class="notice" style="margin:40px">${esc(e.message)}</div>`; }
}
boot();
