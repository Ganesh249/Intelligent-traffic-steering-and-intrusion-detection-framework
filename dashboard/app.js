/* Dashboard for the policy-based traffic steering / IDS simulation.
   Plain JS + Chart.js (vendored). Talks to the FastAPI backend under /api. */
"use strict";

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n, d = 0) => (n == null || Number.isNaN(n) ? "–" : Number(n).toLocaleString(undefined, { minimumFractionDigits: d, maximumFractionDigits: d }));
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!res.ok) {
    let detail = res.statusText;
    try { const j = await res.json(); detail = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (_) { /* ignore */ }
    throw new Error(`${res.status}: ${detail}`);
  }
  return res.json();
}

const STRATEGY_SHORT = { single_node: "Single node", type_static: "Static type map", round_robin: "Round-robin", least_loaded: "Least-loaded", policy: "Policy engine" };
const THREAT_NAMES = { port_scan: "Port scan", syn_flood: "SYN flood", dns_tunnel: "DNS tunnel", web_attack: "Web attack", ssh_bruteforce: "SSH brute force", dns_flood: "DNS flood" };

let CONFIG = null;
let PALETTE = {};
const charts = {};

function readPalette() {
  PALETTE = {
    ink: cssVar("--c-ink"), muted: cssVar("--c-muted"), line: cssVar("--c-line"), accent: cssVar("--c-accent"),
    low: cssVar("--c-low"), med: cssVar("--c-med"), high: cssVar("--c-high"),
    ids: cssVar("--c-ids"), web: cssVar("--c-web"), dns: cssVar("--c-dns"),
  };
  Chart.defaults.color = PALETTE.muted;
  Chart.defaults.borderColor = PALETTE.line;
  Chart.defaults.font.family = cssVar("--font") || "system-ui";
  Chart.defaults.font.size = 11;
  Chart.defaults.animation = false;   // static results + 0.6 s live updates: animation only causes half-drawn frames
  Chart.defaults.plugins.legend.labels.boxWidth = 10;
  Chart.defaults.plugins.legend.labels.boxHeight = 10;
}
const kindColor = (kind) => PALETTE[kind] || PALETTE.muted;
const bandColor = (b) => ({ LOW: PALETTE.low, MEDIUM: PALETTE.med, HIGH: PALETTE.high }[b]);
const STRAT_COLORS = () => ({ single_node: "#9aa5b1", type_static: PALETTE.dns, round_robin: "#d9822b", least_loaded: PALETTE.web, policy: PALETTE.accent });

function mkChart(id, config) {
  if (charts[id]) charts[id].destroy();
  const canvas = document.getElementById(id);
  if (!canvas) return null;
  config.options = Object.assign({ responsive: true, maintainAspectRatio: false }, config.options || {});
  charts[id] = new Chart(canvas, config);
  return charts[id];
}

/* ------------------------------------------------------------------ tabs */
function initTabs() {
  const tabs = $$(".tab");
  tabs.forEach((t) => t.addEventListener("click", () => {
    tabs.forEach((x) => { x.classList.toggle("active", x === t); x.setAttribute("aria-selected", x === t); });
    $$(".view").forEach((v) => { v.hidden = v.id !== t.getAttribute("aria-controls"); });
    if (t.id === "tab-eval") loadEvaluation();
    // charts created while hidden need a resize pass
    Object.values(charts).forEach((c) => c.resize());
  }));
}

/* ================================================================== LIVE MONITOR */
let pollTimer = null;
let lastStatus = "idle";
let epBuilt = false;

function initLive() {
  const sel = $("#strategy");
  sel.innerHTML = CONFIG.strategies.map((s) => `<option value="${esc(s.id)}"${s.id === "policy" ? " selected" : ""}>${esc(s.label)}</option>`).join("");
  $("#speed").value = String(CONFIG.live_speed);
  if (![...$("#speed").options].some((o) => o.value === String(CONFIG.live_speed))) {
    $("#speed").add(new Option(`${CONFIG.live_speed}x`, CONFIG.live_speed, true, true));
  }

  $("#btn-start").addEventListener("click", async () => {
    try {
      const body = { strategy: sel.value, speed: Number($("#speed").value) };
      const seed = $("#seed").value;
      if (seed !== "") body.seed = Number(seed);
      $("#btn-start").disabled = true;
      const st = await api("/api/session/start", { method: "POST", body: JSON.stringify(body) });
      resetLiveCharts();
      renderState(await api("/api/state").catch(() => st));
      schedulePoll(true);
    } catch (e) { console.error(e); alert(`Could not start: ${e.message}`); }
  });
  $("#btn-stop").addEventListener("click", async () => { await api("/api/session/stop", { method: "POST" }); poll(); });
  $("#btn-reset").addEventListener("click", async () => { await api("/api/session/reset", { method: "POST" }); resetLiveCharts(); poll(); });

  buildLiveCharts();
  poll();
}

function buildLiveCharts() {
  const ids = CONFIG.endpoints.map((e) => e.id);
  const thr = CONFIG.policy.overload_threshold * 100;
  mkChart("ch-load", {
    type: "line",
    data: { labels: [], datasets: CONFIG.endpoints.map((e, i) => ({
      label: e.id, data: [], borderColor: kindColor(e.kind), backgroundColor: kindColor(e.kind), borderWidth: 1.8,
      borderDash: i % 2 ? [5, 3] : [], pointRadius: 0, tension: 0.25,
    })) },
    options: {
      interaction: { mode: "index", intersect: false },
      scales: { x: { title: { display: true, text: "simulated time (s)" }, ticks: { maxTicksLimit: 8 } },
                y: { min: 0, max: 100, title: { display: true, text: "queue occupancy (%)" } } },
      plugins: { legend: { position: "bottom" }, thresholdLine: { value: thr } },
    },
    plugins: [thresholdPlugin()],
  });
  mkChart("ch-bands", {
    type: "bar",
    data: { labels: [], datasets: ["LOW", "MEDIUM", "HIGH"].map((b) => ({ label: b, data: [], backgroundColor: bandColor(b), stack: "s" })) },
    options: {
      scales: { x: { stacked: true, ticks: { maxTicksLimit: 8 }, title: { display: true, text: "simulated time (s)" } },
                y: { stacked: true, title: { display: true, text: "flows per window" } } },
      plugins: { legend: { position: "bottom" } },
    },
  });
  mkChart("ch-types", {
    type: "doughnut",
    data: { labels: ["Web", "DNS", "Other"], datasets: [{ data: [0, 0, 0], backgroundColor: [PALETTE.web, PALETTE.dns, PALETTE.ids], borderWidth: 0 }] },
    options: { cutout: "62%", plugins: { legend: { position: "right" } } },
  });
  mkChart("ch-threats", {
    type: "bar",
    data: { labels: [], datasets: [{ data: [], backgroundColor: PALETTE.high, borderRadius: 3 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true } } },
  });
  mkChart("ch-epband", {
    type: "bar",
    data: { labels: ids, datasets: ["LOW", "MEDIUM", "HIGH"].map((b) => ({ label: b, data: ids.map(() => 0), backgroundColor: bandColor(b), stack: "s" })) },
    options: { scales: { x: { stacked: true }, y: { stacked: true, title: { display: true, text: "flows" } } }, plugins: { legend: { position: "bottom" } } },
  });
}

function thresholdPlugin() {
  return {
    id: "thresholdLine",
    afterDraw(chart, _args, opts) {
      if (opts?.value == null) return;
      const { ctx, chartArea, scales } = chart;
      const y = scales.y.getPixelForValue(opts.value);
      ctx.save();
      ctx.strokeStyle = PALETTE.muted; ctx.setLineDash([6, 4]); ctx.globalAlpha = 0.7;
      ctx.beginPath(); ctx.moveTo(chartArea.left, y); ctx.lineTo(chartArea.right, y); ctx.stroke();
      ctx.restore();
    },
  };
}

function resetLiveCharts() { epBuilt = false; buildLiveCharts(); $("#log-body").innerHTML = `<tr><td colspan="9" class="empty">Waiting for traffic…</td></tr>`; }

function schedulePoll(fast) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(poll, fast ? 600 : 2500);
}

async function poll() {
  try {
    renderState(await api("/api/state"));
  } catch (e) {
    $("#status-pill").textContent = "offline"; $("#status-pill").className = "pill pill-stopped";
  }
  schedulePoll(lastStatus === "running");
}

function renderState(st) {
  lastStatus = st.status;
  const pill = $("#status-pill");
  pill.textContent = st.status; pill.className = `pill pill-${st.status}`;
  $("#clock").textContent = `${fmt(st.sim_time, 1)} / ${fmt(st.duration)} s`;
  $("#progress-bar").style.width = `${(st.progress * 100).toFixed(1)}%`;
  $("#btn-start").disabled = st.status === "running";
  $("#btn-stop").disabled = st.status !== "running";
  const t = st.totals;

  $("#k-flows").textContent = fmt(t.flows);
  $("#k-flows-sub").textContent = st.status === "idle" ? "start a replay" : st.strategy_label;
  $("#k-threats").textContent = fmt(t.threats_flagged);
  $("#k-high").textContent = fmt(t.high_risk);
  const highOnIds = sumHighOnIds(st);
  $("#k-high-sub").textContent = t.high_risk ? `${fmt(100 * highOnIds / t.high_risk, 1)}% sent to IDS nodes` : "none yet";
  $("#k-drop").textContent = `${fmt(t.drop_rate_pct, 2)}%`;
  $("#k-drop-sub").textContent = `${fmt(t.dropped)} flows lost`;
  $("#k-lat").textContent = `${fmt(t.avg_latency_ms, 0)} ms`;
  $("#k-det").textContent = t.recall_pct == null ? "–" : `${fmt(t.recall_pct, 1)}% / ${t.precision_pct == null ? "–" : fmt(t.precision_pct, 1) + "%"}`;
  $("#k-det-sub").textContent = `${fmt(t.attacks_flagged)} of ${fmt(t.attacks_true)} attacks · ${fmt(t.false_alarms)} false alarms`;

  renderEndpoints(st.endpoints);
  updateLiveCharts(st);
  renderLog(st.recent);
}

function sumHighOnIds(st) {
  return st.endpoints.filter((e) => e.kind === "ids").reduce((a, e) => a + (e.bands?.HIGH || 0), 0);
}

function renderEndpoints(eps) {
  const host = $("#endpoints");
  if (!epBuilt || host.children.length !== eps.length) {
    host.innerHTML = eps.map((e) => `
      <div class="ep" data-id="${esc(e.id)}">
        <div class="ep-head"><span class="ep-name"><i class="dot" style="background:${kindColor(e.kind)}"></i>${esc(e.id)}</span><span class="ep-kind">${esc(e.kind)}</span></div>
        <div class="meter" role="meter" aria-label="${esc(e.id)} queue occupancy" aria-valuemin="0" aria-valuemax="100"><div class="meter-fill"></div><div class="meter-mark" title="overload threshold"></div></div>
        <div class="ep-load"><span class="v">0</span><small> % queue</small></div>
        <div class="ep-stats"><span class="p">0 done</span><span class="d">0 dropped</span></div>
        <div class="ep-bands"></div>
      </div>`).join("");
    epBuilt = true;
  }
  const thr = CONFIG.policy.overload_threshold;
  eps.forEach((e) => {
    const card = host.querySelector(`[data-id="${CSS.escape(e.id)}"]`);
    if (!card) return;
    const fill = $(".meter-fill", card);
    fill.style.width = `${Math.min(100, e.load * 100)}%`;
    fill.style.background = e.load >= thr ? PALETTE.high : e.load >= 0.5 ? PALETTE.med : PALETTE.low;
    $(".meter", card).setAttribute("aria-valuenow", Math.round(e.load * 100));
    $(".v", card).textContent = fmt(e.load * 100, 0);
    $(".p", card).textContent = `${fmt(e.processed)} done`;
    $(".d", card).textContent = `${fmt(e.dropped)} dropped`;
    const b = e.bands || {}; const tot = (b.LOW || 0) + (b.MEDIUM || 0) + (b.HIGH || 0) || 1;
    $(".ep-bands", card).innerHTML = ["LOW", "MEDIUM", "HIGH"].map((k) => `<span title="${k}: ${b[k] || 0}" style="width:${100 * (b[k] || 0) / tot}%;background:${bandColor(k)}"></span>`).join("");
  });
}

function updateLiveCharts(st) {
  const tl = st.timeline || [];
  const labels = tl.map((b) => b.t);
  const load = charts["ch-load"];
  if (load) {
    load.data.labels = labels;
    load.data.datasets.forEach((ds) => { ds.data = tl.map((b) => (b.occ[ds.label] ?? 0) * 100); });
    load.update("none");
  }
  const bands = charts["ch-bands"];
  if (bands) {
    bands.data.labels = labels;
    bands.data.datasets.forEach((ds) => { ds.data = tl.map((b) => b.bands?.[ds.label] ?? 0); });
    bands.update("none");
  }
  const types = charts["ch-types"];
  if (types) { types.data.datasets[0].data = [st.by_type.web, st.by_type.dns, st.by_type.other]; types.update("none"); }
  const th = charts["ch-threats"];
  if (th) {
    const entries = Object.entries(st.by_label).sort((a, b) => b[1] - a[1]);
    th.data.labels = entries.map(([k]) => THREAT_NAMES[k] || k);
    th.data.datasets[0].data = entries.map(([, v]) => v);
    th.update("none");
  }
  const eb = charts["ch-epband"];
  if (eb) {
    eb.data.labels = st.endpoints.map((e) => e.id);
    eb.data.datasets.forEach((ds) => { ds.data = st.endpoints.map((e) => e.bands?.[ds.label] || 0); });
    eb.update("none");
  }
}

function renderLog(rows) {
  const body = $("#log-body");
  if (!rows || !rows.length) return;
  body.innerHTML = rows.map((r) => {
    const detected = r.pred_label === "benign" ? `<span style="color:var(--c-muted)">benign</span>` : esc(THREAT_NAMES[r.pred_label] || r.pred_label);
    const kind = (r.endpoint || "").split("-")[0];
    const lat = r.dropped ? `<b style="color:var(--c-high)">DROPPED</b>` : `${fmt(r.latency_ms, 0)} ms`;
    return `<tr class="${r.dropped ? "dropped" : ""}">
      <td class="mono">${fmt(r.ts, 1)}</td><td class="mono">#${esc(r.flow_id)}</td><td>${esc(r.traffic_type)}</td><td>${detected}</td>
      <td><span class="riskbar"><i><b style="width:${Math.min(100, r.risk)}%;background:${bandColor(r.band)}"></b></i>${fmt(r.risk, 0)}</span></td>
      <td><span class="chip ${esc(r.band)}">${esc(r.band)}</span></td>
      <td><span class="chip kind-${esc(kind)}">${esc(r.endpoint)}</span></td>
      <td class="why">${esc(r.reason)}</td><td class="num">${lat}</td></tr>`;
  }).join("");
}

/* ================================================================== EVALUATION */
let evalLoaded = false;

async function loadEvaluation(force = false) {
  if (evalLoaded && !force) return;
  const res = await api("/api/evaluation");
  if (!res.available) {
    $("#eval-empty").hidden = false; $("#eval-body").hidden = true;
    return;
  }
  evalLoaded = true;
  $("#eval-empty").hidden = true; $("#eval-body").hidden = false;
  renderEvaluation(res);
}

async function runEvaluation(btn) {
  btn.disabled = true; const label = btn.textContent; btn.textContent = "Running… (~30–60 s)";
  $("#eval-running").hidden = false;
  try {
    const res = await api("/api/evaluation/run", { method: "POST" });
    evalLoaded = true;
    $("#eval-empty").hidden = true; $("#eval-body").hidden = false;
    renderEvaluation(res);
  } catch (e) { console.error(e); alert(`Evaluation failed: ${e.message}`); }
  finally { btn.disabled = false; btn.textContent = label; $("#eval-running").hidden = true; }
}

const CMP_ROWS = [
  ["drop_rate_pct", "Dropped flows (%)", 2, "min"], ["attack_dropped_pct", "Attack flows dropped (%)", 2, "min"],
  ["high_risk_inspected_pct", "HIGH-risk inspected by IDS (%)", 1, "max"], ["mean_latency_ms", "Mean latency (ms)", 0, "min"],
  ["p95_latency_ms", "p95 latency (ms)", 0, "min"], ["overload_time_pct", "Time overloaded (%)", 1, "min"],
  ["peak_occupancy_pct", "Peak queue occupancy (%)", 0, "min"], ["jain_index", "Load balance (Jain)", 2, "max"],
  ["max_util_pct", "Busiest node utilisation (%)", 0, "min"],
];

function renderEvaluation(res) {
  const strats = Object.keys(res.strategies);
  $("#eval-meta").textContent = `${res.seeds.length} scenarios × ${strats.length} strategies · ${fmt(res.scenario_flows)} flows each · generated ${res.generated_at}`;

  // comparison table
  const head = `<thead><tr><th>Metric</th>${strats.map((s) => `<th>${esc(STRATEGY_SHORT[s] || s)}</th>`).join("")}</tr></thead>`;
  const rows = CMP_ROWS.map(([key, label, d, best]) => {
    const vals = strats.map((s) => res.strategies[s].metrics[key].mean);
    const target = best === "min" ? Math.min(...vals) : Math.max(...vals);
    return `<tr><td>${esc(label)}</td>${vals.map((v) => `<td class="${Math.abs(v - target) < 1e-9 ? "best" : ""}">${fmt(v, d)}</td>`).join("")}</tr>`;
  }).join("");
  $("#cmp-table").innerHTML = head + `<tbody>${rows}</tbody>`;
  $$("#cmp-table thead th").forEach((th, i) => { if (i && strats[i - 1] === "policy") th.innerHTML += ` <span class="chip kind-ids" style="font-size:.6rem">proposed</span>`; });

  const colors = STRAT_COLORS();
  const bar = (id, key, dec) => mkChart(id, {
    type: "bar",
    data: { labels: strats.map((s) => STRATEGY_SHORT[s]), datasets: [{ data: strats.map((s) => res.strategies[s].metrics[key].mean), backgroundColor: strats.map((s) => colors[s]), borderRadius: 3 }] },
    options: { plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => fmt(c.parsed.y, dec) } } }, scales: { x: { ticks: { maxRotation: 40, minRotation: 0, font: { size: 10 } } }, y: { beginAtZero: true } } },
  });
  bar("ev-drop", "drop_rate_pct", 1); bar("ev-p95", "p95_latency_ms", 0); bar("ev-high", "high_risk_inspected_pct", 1);

  // sweep
  const sw = res.load_sweep;
  const sweepBlock = [$("#sw-drop"), $("#sw-high"), $("#sw-p95")].map((c) => c.closest(".grid-3"))[0];
  if (sw) {
    sweepBlock.hidden = false;
    const line = (id, key) => mkChart(id, {
      type: "line",
      data: { labels: sw.multipliers.map((m) => `${m}×`), datasets: Object.keys(sw.strategies).map((s) => ({
        label: STRATEGY_SHORT[s], data: sw.strategies[s].map((pt) => pt[key].mean),
        borderColor: colors[s], backgroundColor: colors[s], borderWidth: s === "policy" ? 3 : 1.6, pointRadius: s === "policy" ? 4 : 2.5, tension: 0.2,
      })) },
      options: { interaction: { mode: "index", intersect: false }, plugins: { legend: { display: key === "drop_rate_pct", position: "bottom" } },
                 scales: { x: { title: { display: true, text: "offered load" } }, y: { beginAtZero: true } } },
    });
    line("sw-drop", "drop_rate_pct"); line("sw-high", "high_risk_inspected_pct"); line("sw-p95", "p95_latency_ms");
  } else { sweepBlock.hidden = true; }

  // detection
  const det = res.detection;
  const names = { rules_only: "Rules only", ml_only: "ML only", hybrid_risk: "Hybrid (risk)" };
  $("#det-table").innerHTML = `<thead><tr><th>Detector</th><th>Precision</th><th>Recall</th><th>F1</th><th>False-alarm rate</th></tr></thead><tbody>` +
    Object.entries(det.scenario).map(([k, m]) => `<tr><td>${names[k]}</td><td>${fmt(100 * m.precision.mean, 1)}%</td><td>${fmt(100 * m.recall.mean, 1)}%</td><td>${fmt(100 * m.f1.mean, 1)}%</td><td>${fmt(100 * m.fpr.mean, 1)}%</td></tr>`).join("") + `</tbody>`;

  const pc = det.model_test.per_class;
  const labs = Object.keys(pc);
  mkChart("ev-f1", {
    type: "bar",
    data: { labels: labs.map((l) => THREAT_NAMES[l] || l), datasets: [{ data: labs.map((l) => pc[l].f1), backgroundColor: PALETTE.accent, borderRadius: 3 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { min: 0.8, max: 1, title: { display: true, text: "F1" } } } },
  });
  renderConfusion(det.model_test);

  const rb = [...det.risk_by_label].sort((a, b) => a.mean - b.mean);
  mkChart("ev-risk", {
    type: "bar",
    data: { labels: rb.map((r) => THREAT_NAMES[r.label] || r.label), datasets: [{ data: rb.map((r) => r.mean), backgroundColor: rb.map((r) => (r.label === "benign" ? PALETTE.low : PALETTE.high)), borderRadius: 3 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { x: { min: 0, max: 100, title: { display: true, text: "mean risk score" } } } },
  });
  const fi = Object.entries(det.feature_importance).slice(0, 8);
  mkChart("ev-feat", {
    type: "bar",
    data: { labels: fi.map(([k]) => k), datasets: [{ data: fi.map(([, v]) => v), backgroundColor: PALETTE.ids, borderRadius: 3 }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } } },
  });
}

function renderConfusion(m) {
  const labels = m.labels, cm = m.confusion_matrix, n = labels.length;
  const host = $("#cm");
  host.style.gridTemplateColumns = `auto repeat(${n}, minmax(2.6rem, 1fr))`;
  const accent = PALETTE.accent;
  let html = `<div></div>` + labels.map((l) => `<div class="lab col">${esc(THREAT_NAMES[l] || l)}</div>`).join("");
  cm.forEach((row, i) => {
    const sum = row.reduce((a, b) => a + b, 0) || 1;
    html += `<div class="lab">${esc(THREAT_NAMES[labels[i]] || labels[i])}</div>`;
    row.forEach((v, j) => {
      const p = v / sum;
      const pct = Math.round(p * 100);
      html += `<div class="cell" title="actual ${esc(labels[i])} → predicted ${esc(labels[j])}: ${v}" style="background:color-mix(in srgb, ${accent} ${Math.max(4, pct)}%, transparent);color:${pct > 55 ? "#fff" : "inherit"}">${p >= 0.005 ? p.toFixed(2) : ""}</div>`;
    });
  });
  host.innerHTML = html;
}

/* ================================================================== FLOW ANALYZER */
const FIELDS = [
  ["protocol", "Protocol", "select", ["TCP", "UDP"]], ["dst_port", "Dest. port", "number", { min: 0, max: 65535, step: 1 }],
  ["duration", "Duration (s)", "number", { min: 0, step: "any" }], ["fwd_pkts", "Fwd packets", "number", { min: 0, step: 1 }],
  ["bwd_pkts", "Bwd packets", "number", { min: 0, step: 1 }], ["fwd_bytes", "Fwd bytes", "number", { min: 0, step: "any" }],
  ["bwd_bytes", "Bwd bytes", "number", { min: 0, step: "any" }], ["syn_ratio", "SYN ratio (0–1)", "number", { min: 0, max: 1, step: "any" }],
  ["dns_qname_len", "DNS name length", "number", { min: 0, step: 1 }], ["failed_ratio", "Failed ratio (0–1)", "number", { min: 0, max: 1, step: "any" }],
  ["src_flow_count", "Flows from source", "number", { min: 0, step: 1 }], ["distinct_ports", "Distinct ports hit", "number", { min: 0, step: 1 }],
];

async function initAnalyzer() {
  const form = $("#flow-form");
  form.innerHTML = FIELDS.map(([key, label, type, opt]) => {
    if (type === "select") return `<label>${label}<select name="${key}">${opt.map((o) => `<option>${o}</option>`).join("")}</select></label>`;
    const attrs = Object.entries(opt).map(([k, v]) => `${k}="${v}"`).join(" ");
    return `<label>${label}<input type="number" name="${key}" ${attrs} required></label>`;
  }).join("");
  const presets = await api("/api/presets");
  $("#presets").innerHTML = presets.map((p, i) => `<button type="button" data-i="${i}">${esc(p.label)}</button>`).join("");
  const fill = (flow) => FIELDS.forEach(([k]) => { form.elements[k].value = flow[k]; });
  $("#presets").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    $$("#presets button").forEach((x) => x.classList.toggle("active", x === b));
    fill(presets[Number(b.dataset.i)].flow);
    form.requestSubmit();
  });
  fill(presets[0].flow);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {};
    FIELDS.forEach(([k, , type]) => { body[k] = type === "select" ? form.elements[k].value : Number(form.elements[k].value); });
    const err = $("#analyze-err"); err.hidden = true;
    try { renderAnalysis(await api("/api/analyze", { method: "POST", body: JSON.stringify(body) })); }
    catch (ex) { err.textContent = ex.message; err.hidden = false; }
  });
}

function renderAnalysis(r) {
  const col = bandColor(r.band);
  const circ = 2 * Math.PI * 52;
  const probs = Object.entries(r.probabilities).slice(0, 5);
  const kind = r.steering.endpoint_kind;
  $("#analysis").innerHTML = `
    <h3>Result</h3>
    <div class="result-top">
      <div class="gauge" role="img" aria-label="Risk score ${fmt(r.risk, 0)} of 100">
        <svg viewBox="0 0 120 120"><circle cx="60" cy="60" r="52" fill="none" stroke="var(--c-soft)" stroke-width="12"/>
          <circle cx="60" cy="60" r="52" fill="none" stroke="${col}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${(circ * r.risk / 100).toFixed(1)} ${circ.toFixed(1)}"/></svg>
        <div class="g-val">${fmt(r.risk, 0)}<small>RISK / 100</small></div>
      </div>
      <dl class="kv">
        <dt>Security priority</dt><dd><span class="chip ${esc(r.band)}">${esc(r.band)}</span></dd>
        <dt>Traffic type</dt><dd>${esc(r.traffic_type)}</dd>
        <dt>Detected as</dt><dd>${r.pred_label === "benign" ? "benign" : esc(THREAT_NAMES[r.pred_label] || r.pred_label)}</dd>
        <dt>Packet rate</dt><dd>${fmt(r.pps, 1)} pkt/s</dd>
      </dl>
    </div>
    <h3 style="font-size:.8rem;color:var(--c-muted);text-transform:uppercase;letter-spacing:.06em">Risk components</h3>
    <dl class="kv" style="margin-bottom:1rem">
      <dt>ML threat probability</dt><dd>${fmt(r.threat_prob, 3)} <span style="color:var(--c-muted);font-weight:400">× ${CONFIG.risk.weights.ml}</span></dd>
      <dt>Rule score</dt><dd>${fmt(r.rule_score, 3)} <span style="color:var(--c-muted);font-weight:400">× ${CONFIG.risk.weights.rule}</span></dd>
      <dt>Rate anomaly</dt><dd>${fmt(r.rate_anomaly, 3)} <span style="color:var(--c-muted);font-weight:400">× ${CONFIG.risk.weights.rate}</span></dd>
      <dt>Rules matched</dt><dd>${r.rule_hits.length ? r.rule_hits.map((h) => `<span class="rule-chip">${esc(h)}</span>`).join("") : '<span style="color:var(--c-muted);font-weight:400">none</span>'}</dd>
    </dl>
    <h3 style="font-size:.8rem;color:var(--c-muted);text-transform:uppercase;letter-spacing:.06em">Model class probabilities</h3>
    ${probs.map(([k, v], i) => `<div class="prob${i === 0 && k !== "benign" ? " lead" : ""}"><span>${esc(THREAT_NAMES[k] || k)}</span><span class="bar"><b style="width:${(v * 100).toFixed(1)}%"></b></span><span>${fmt(v * 100, 1)}%</span></div>`).join("")}
    <div class="steer-box"><b>Steering decision</b> (proposed policy, current live load):<br>
      → <span class="chip kind-${esc(kind)}">${esc(r.steering.endpoint)}</span> &nbsp;<span style="color:var(--c-muted)">${esc(r.steering.reason)}</span></div>`;
}

/* ================================================================== boot */
async function boot() {
  readPalette();
  initTabs();
  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
    readPalette(); buildLiveCharts(); epBuilt = false;
    if (evalLoaded) loadEvaluation(true);
  });
  try {
    CONFIG = await api("/api/config");
  } catch (e) {
    document.querySelector("main").innerHTML = `<div class="card empty-card"><h3>Backend not reachable</h3><p>${esc(e.message)}</p><p>Start it with <code>python scripts/serve.py</code>.</p></div>`;
    return;
  }
  initLive();
  initAnalyzer();
  $("#btn-eval-run").addEventListener("click", (e) => runEvaluation(e.currentTarget));
  $("#btn-eval-rerun").addEventListener("click", (e) => runEvaluation(e.currentTarget));
}
document.addEventListener("DOMContentLoaded", boot);
