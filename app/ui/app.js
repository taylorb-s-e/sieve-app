/* Sieve UI. Vanilla JS, no build step. Talks to Python through call(). */
"use strict";

const $ = (id) => document.getElementById(id);
const RANK = { low: 1, medium: 2, high: 3 };
const SEV_NAME = { high: "High", medium: "Medium", low: "Low" };
const TYPE_NAME = { ssh: "Logins (SSH)", apache_combined: "Website visits (Apache)" };
const REDUCE = matchMedia("(prefers-reduced-motion: reduce)").matches;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;

const ICON = {
  close: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 4l8 8M12 4l-8 8"/></svg>',
  check: '<svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 8.5l3 3 6-7"/></svg>',
  info: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#0a84ff" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 8h.01M11 12h1v4h1"/></svg>',
  warn: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#ff9f0a" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17h.01"/></svg>',
  next: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="#30d158" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/></svg>',
};

/* ------------------------------------------------------------------ bridge */
// The dev server injects window.SIEVE_DEV. In the app, wait for pywebview's
// ready event however long WebView2/WKWebView takes: never guess by timer.
const devMode = !!window.SIEVE_DEV;
const apiReady = new Promise((resolve) => {
  if (devMode) return resolve();
  const ready = () => window.pywebview && window.pywebview.api && typeof window.pywebview.api.analyze === "function";
  if (ready()) return resolve();
  window.addEventListener("pywebviewready", () => resolve());
});

async function call(method, ...args) {
  await apiReady;
  try {
    if (!devMode) return await window.pywebview.api[method](...args);
    const r = await fetch("/api/" + method, { method: "POST", body: JSON.stringify(args) });
    return await r.json();
  } catch (e) {
    return { error: "Something went wrong talking to Sieve. Try again." };
  }
}

/* ------------------------------------------------------------------- state */
const state = {
  payload: null,      // last successful analysis
  path: null, type: null, info: null,
  list: [],           // finding indexes shown in the current table/report context
  pos: 0,             // position in list for the report
  filter: "all",
  screen: "start",
  analyzedAt: null,
};
const findings = () => (state.payload ? state.payload.result.findings : []);

/* ------------------------------------------------------------------ screens */
function go(screen, opts = {}) {
  if (screen !== "start" && !state.payload) return;
  if (screen === "findings") state.filter = opts.filter || "all";
  state.screen = screen;
  document.querySelectorAll(".screen").forEach((s) => s.classList.toggle("on", s.id === "scr-" + screen));
  document.querySelectorAll("#nav button").forEach((b) => {
    const on = (b.dataset.go === screen && !(screen === "findings" && state.filter !== "all")) ||
      (screen === "findings" && b.dataset.filter === state.filter);
    b.classList.toggle("on", on);
  });
  if (screen === "findings") renderFindings();
  if (screen === "dashboard") requestAnimationFrame(() => { moveThumb(); onChartScroll(); });
  motes.running = screen === "start";
}

document.querySelectorAll("[data-go]").forEach((b) => b.addEventListener("click", () => {
  if (b.dataset.go === "start") showStep(1);
  go(b.dataset.go);
}));
document.querySelectorAll("[data-filter]").forEach((b) => b.addEventListener("click", () => go("findings", { filter: b.dataset.filter })));
document.querySelectorAll("[data-action=export]").forEach((b) => b.addEventListener("click", () => openSheet(false)));
document.querySelector("[data-action=export-one]").addEventListener("click", () => openSheet(true));

/* -------------------------------------------------------------------- toast */
function toast(msg, { error = false, action = null, ms = 4200 } = {}) {
  const t = document.createElement("div");
  t.className = "toast" + (error ? " err" : "");
  t.innerHTML = `<span>${esc(msg)}</span>`;
  if (action) {
    const b = document.createElement("button");
    b.className = "link"; b.textContent = action.label; b.onclick = action.run;
    t.appendChild(b);
  }
  $("toasts").appendChild(t);
  setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), 320); }, ms);
}

/* ============================================================ START FLOW */
function showStep(n) {
  ["s1", "s2", "s3", "s4"].forEach((s, i) => $(s).classList.toggle("hide", i !== n - 1));
  $("startover").hidden = n === 1 || n === 3;
  if (n === 1) document.querySelectorAll(".flyer").forEach((f) => f.remove());
}
$("startover").onclick = () => showStep(1);
$("f-change").onclick = () => showStep(1);

async function chooseFile() {
  const r = await call("pick_file");
  if (r && r.path) selectFile(r.path);
  else if (r && r.error && r.error !== "no window") toast(r.error, { error: true });
}
$("choose").addEventListener("click", (e) => { e.stopPropagation(); chooseFile(); });
$("drop").addEventListener("click", chooseFile);
$("drop").addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); chooseFile(); } });
["dragenter", "dragover"].forEach((ev) => $("drop").addEventListener(ev, (e) => { e.preventDefault(); $("drop").classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => $("drop").addEventListener(ev, (e) => {
  e.preventDefault(); $("drop").classList.remove("over");
  if (ev !== "drop") return;
  const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (f && f.pywebviewFullPath) selectFile(f.pywebviewFullPath);
  else if (devMode) chooseFile();
  // In the app, Python's drop handler calls window.sieveDrop with the full path.
}));
document.addEventListener("dragover", (e) => e.preventDefault());
document.addEventListener("drop", (e) => e.preventDefault());
window.sieveDrop = (path) => { if (state.screen !== "start") { go("start"); } selectFile(path); };

function fmtSize(b) {
  if (b < 1024) return b + " B";
  if (b < 1048576) return (b / 1024).toFixed(0) + " KB";
  return (b / 1048576).toFixed(1) + " MB";
}

async function selectFile(path) {
  const info = await call("file_info", path);
  if (info.error) { toast(info.error, { error: true }); return; }
  state.info = info; state.path = info.path;
  $("f-name").textContent = info.name;
  $("f-meta").textContent = `${info.folder} · ${info.line_count.toLocaleString()} lines · ${fmtSize(info.size_bytes)}`;
  setType(info.guess);
  const g = $("guess");
  if (info.guess) { g.innerHTML = ICON.check + " Detected from the first lines"; g.className = ""; $("s2-lede").textContent = "We picked the most likely match. Change it if it's wrong."; }
  else { g.textContent = "We couldn't tell. Pick one."; g.className = "warn"; $("s2-lede").textContent = "Choose the kind of log this is."; }
  showStep(2);
}

function setType(t) {
  state.type = t;
  document.querySelectorAll(".type").forEach((b) => b.classList.toggle("on", b.dataset.t === t));
  $("go").disabled = !t;
  if (state.info && t !== state.info.guess) $("guess").style.opacity = 0; else $("guess").style.opacity = 1;
}
document.querySelectorAll(".type").forEach((b) => b.addEventListener("click", () => setType(b.dataset.t)));
$("go").onclick = () => startAnalysis(state.path, state.type);

/* ---- analyzing: each step drifts into the basin ---- */
async function startAnalysis(path, type) {
  state.path = path; state.type = type;
  if (state.screen !== "start") go("start");
  const name = path.split(/[\\/]/).pop();
  $("s3-title").textContent = "Reading " + name;
  const lines = state.info && state.info.path === path ? state.info.line_count : null;
  $("s3-lines").textContent = lines != null ? `Sifting ${lines.toLocaleString()} lines` : "Sifting lines";
  $("c2t").textContent = type === "ssh" ? "Checking for password guessing" : "Checking for sensitive files";
  $("c3t").textContent = type === "ssh" ? "Checking for logins after failures" : "Checking for probing and odd paths";
  const ids = ["c1", "c2", "c3", "c4"];
  ids.forEach((c) => { $(c).className = "ck"; $(c).querySelector("i").innerHTML = ICON.check; });
  $("mem").innerHTML = ""; $("pmist").setAttribute("opacity", ".55"); $("pool").classList.remove("flare");
  showStep(3);

  const work = call("analyze", path, type);
  await wait(REDUCE ? 50 : 450);
  for (let k = 0; k < ids.length; k++) {
    const row = $(ids[k]);
    row.className = "ck run";
    await wait(REDUCE ? 50 : 650);
    if (k === ids.length - 1) await work;   // the report step finishes when Python does
    row.className = "ck done";
    await wait(REDUCE ? 20 : 220);
    await flyIn(row, k);
  }
  $("pool").classList.add("flare"); $("pmist").setAttribute("opacity", ".95");
  await wait(REDUCE ? 50 : 900);
  showResult(await work, path, type);
}

function flyIn(row, k) {
  return new Promise((res) => {
    const label = row.querySelector("span"), a = label.getBoundingClientRect(), b = $("pool").getBoundingClientRect();
    const tx = b.left + b.width / 2, ty = b.top + b.height * 0.41;
    const f = document.createElement("div");
    f.className = "flyer"; f.textContent = label.textContent;
    f.style.left = a.left + "px"; f.style.top = a.top + "px";
    document.body.appendChild(f);
    const dx = tx - (a.left + a.width / 2), dy = ty - (a.top + a.height / 2), side = k % 2 ? 1 : -1;
    row.classList.add("gone");
    const anim = f.animate([
      { transform: "translate(0,0) scale(1)", opacity: 1, filter: "blur(0)", letterSpacing: "0px" },
      { transform: `translate(${dx * 0.15 + side * 70}px,${dy * 0.35 - 26}px) scale(.95) rotate(${side * 4}deg)`, opacity: 1, filter: "blur(0)", letterSpacing: "1px", offset: 0.35 },
      { transform: `translate(${dx * 0.7 + side * 40}px,${dy * 0.8}px) scale(.55) rotate(${side * 10}deg)`, opacity: 0.85, filter: "blur(1.5px)", letterSpacing: "3px", offset: 0.75 },
      { transform: `translate(${dx}px,${dy}px) scale(.12) rotate(${side * 25}deg)`, opacity: 0, filter: "blur(6px)", letterSpacing: "6px" },
    ], { duration: REDUCE ? 1 : 1150, easing: "cubic-bezier(.45,0,.25,1)", fill: "forwards" });
    anim.onfinish = () => {
      f.remove();
      $("ripple").animate([{ transform: "scale(.3)", opacity: 0.9 }, { transform: "scale(4.2)", opacity: 0 }], { duration: REDUCE ? 1 : 900, easing: "cubic-bezier(.2,.8,.2,1)" });
      const NS = "http://www.w3.org/2000/svg";
      const t = document.createElementNS(NS, "text"); t.setAttribute("class", "memtext");
      const tp = document.createElementNS(NS, "textPath");
      tp.setAttribute("href", "#orbit"); tp.setAttribute("startOffset", k * 25 + "%");
      tp.textContent = label.textContent; t.appendChild(tp);
      t.style.opacity = 0; t.style.transition = "opacity 1.2s";
      $("mem").appendChild(t);
      requestAnimationFrame(() => { t.style.opacity = 0.55; });
      res();
    };
  });
}

function showResult(p, path, type) {
  const box = $("r-actions"), note = $("r-note"), pills = $("r-pills");
  box.innerHTML = ""; note.textContent = ""; pills.innerHTML = "";
  $("s4").querySelector(".strands").style.display = "";
  const button = (label, cls, fn) => { const b = document.createElement("button"); b.className = "btn " + cls; b.textContent = label; b.onclick = fn; box.appendChild(b); return b; };

  if (p.error) {
    $("count").textContent = "!"; $("r-title").textContent = p.error;
    $("s4").querySelector(".strands").style.display = "none";
    button("Choose another file", "pri big", () => showStep(1));
    showStep(4); return;
  }
  if (p.all_failed) {
    const other = type === "ssh" ? "apache_combined" : "ssh";
    $("count").textContent = "0";
    $("r-title").textContent = `Sieve couldn't read any lines as ${TYPE_NAME[type]}.`;
    note.textContent = "This file is probably a different kind of log.";
    $("s4").querySelector(".strands").style.display = "none";
    button(`Try as ${TYPE_NAME[other]}`, "pri big", () => startAnalysis(path, other));
    button("Choose another file", "", () => showStep(1));
    showStep(4); return;
  }

  loadPayload(p);
  const fs = p.result.findings;
  const counts = { high: 0, medium: 0, low: 0 };
  fs.forEach((f) => counts[f.severity]++);
  $("r-title").textContent = fs.length ? (fs.length === 1 ? "suspicious finding surfaced" : "suspicious findings surfaced") : "Nothing suspicious found";
  ["high", "medium", "low"].forEach((s) => { if (counts[s]) pills.insertAdjacentHTML("beforeend", `<span class="pill p-${s}">${counts[s]} ${SEV_NAME[s]}</span>`); });
  if (!fs.length) pills.innerHTML = `<span class="pill" style="background:rgba(48,209,88,.15);color:#30d158">All clear</span>`;
  button(fs.length ? "Open dashboard" : "Open summary", "pri big", () => go("dashboard"));
  const read = p.file.line_count - p.result.skipped_records;
  note.textContent = !p.file.line_count ? "This file is empty."
    : p.result.skipped_records
    ? `${plural(p.result.skipped_records, "line")} couldn't be read and ${p.result.skipped_records === 1 ? "was" : "were"} skipped. You'll find them at the bottom of the dashboard.`
    : `All ${read.toLocaleString()} lines were read.`;

  $("count").textContent = "0";
  const s4 = $("s4"); s4.classList.remove("play"); void s4.offsetWidth; s4.classList.add("play");
  showStep(4);
  let n = 0; const total = fs.length;
  if (!total || REDUCE) { $("count").textContent = total; return; }
  const step = Math.max(1, Math.ceil(total / 25));
  const t = setInterval(() => { n = Math.min(total, n + step); $("count").textContent = n; if (n >= total) clearInterval(t); }, 60);
}

/* =========================================================== PAYLOAD → UI */
function loadPayload(p) {
  state.payload = p; state.analyzedAt = Date.now();
  const fs = p.result.findings;
  document.querySelectorAll("#nav button").forEach((b) => { if (b.dataset.go !== "start" && !b.closest(".recent")) b.disabled = false; });
  $("n-all").textContent = fs.length;
  ["high", "medium", "low"].forEach((s) => {
    const n = fs.filter((f) => f.severity === s).length;
    $("n-" + s).textContent = n;
    document.querySelector(`[data-filter=${s}]`).disabled = n === 0;
  });
  const skipped = p.result.skipped_records;
  $("foot").innerHTML = `<b>${esc(p.file.name)}</b>${TYPE_NAME[p.result.log_type]} · ${p.file.line_count.toLocaleString()} lines · ${skipped} skipped`;
  renderDashboard();
  loadRecent();
}

/* ---------------------------------------------------------------- dashboard */
const fmtDay = (iso) => new Date(iso + (iso.length === 10 ? "T00:00:00" : "")).toLocaleDateString("en-US", { month: "short", day: "numeric" });
function fmtWhen(iso) {
  const d = parseLocal(iso);
  return d.toLocaleDateString("en-US", { month: "short", day: "numeric" }) + ", " + d.toTimeString().slice(0, 5);
}
// Show the log's own clock time: drop any UTC offset before parsing.
function parseLocal(iso) { return new Date(iso.replace(/([+-]\d\d:\d\d|Z)$/, "")); }

function renderDashboard() {
  const p = state.payload, st = p.stats, fs = p.result.findings;
  const counts = { high: 0, medium: 0, low: 0 };
  fs.forEach((f) => counts[f.severity]++);
  const people = st.people;
  const peopleText = people.length ? people.slice(0, 3).join(", ") + (people.length > 3 ? ` +${people.length - 3}` : "") : "None";
  let span = "—", spanSub = "No suspicious activity";
  if (st.span_start) {
    const a = parseLocal(st.span_start), b = parseLocal(st.span_end), hrs = (b - a) / 3600000;
    span = hrs < 1 ? `${Math.max(1, Math.round(hrs * 60))}<small> min</small>` : hrs < 48 ? `${Math.round(hrs)}<small> hrs</small>` : `${Math.ceil(hrs / 24)}<small> days</small>`;
    spanSub = a.toDateString() === b.toDateString() ? `${fmtWhen(st.span_start)} – ${b.toTimeString().slice(0, 5)}` : `${fmtWhen(st.span_start).split(",")[0]} – ${fmtWhen(st.span_end).split(",")[0]}`;
  }
  const hi = st.highest;
  $("tiles").innerHTML = `
    <div class="card kpi"><h4>Findings</h4><b>${fs.length}</b><span class="chg">across ${plural(st.addresses, "address", "addresses")}</span>
      <div class="seg3">${["high", "medium", "low"].map((s) => counts[s] ? `<i style="flex:${counts[s]};background:var(--${s === "medium" ? "med" : s})"></i>` : "").join("")}</div></div>
    <div class="card kpi"><h4>Highest severity</h4><b style="color:${hi ? `var(--${hi === "medium" ? "med" : hi})` : "var(--ok)"}">${hi ? SEV_NAME[hi] : "None"}</b>
      <span class="chg ${hi || ""}">${hi ? `${plural(st.highest_count, "finding")} ${st.highest_count === 1 ? "needs" : "need"} review` : "Nothing to review"}</span></div>
    <div class="card kpi"><h4>${esc(st.people_label)}</h4><b>${people.length}</b><span class="chg" title="${esc(people.join(", "))}">${esc(peopleText)}</span></div>
    <div class="card kpi"><h4>Time span</h4><b>${span}</b><span class="chg">${esc(spanSub)}</span></div>`;
  $("d-table").innerHTML = tableHTML(fs.map((_, i) => i));
  bindRows($("d-table"), fs.map((_, i) => i));
  renderSources();
  const w = p.result.warnings;
  $("d-skipped").innerHTML = w.length ? `<details class="skipped card"><summary>${plural(w.length, "line")} couldn't be read and ${w.length === 1 ? "was" : "were"} skipped</summary><div class="rows">${w.map((x) => `<div><span class="mono">line ${x.line_number}</span> · ${esc(x.message.replace(/^Line \d+: /, ""))}</div>`).join("")}</div></details>` : "";
  chart.mode = "days"; chart.day = busiestDay();
  setMode("days", false);
  updateAgo();
}
function updateAgo() {
  if (!state.analyzedAt) return;
  const m = Math.floor((Date.now() - state.analyzedAt) / 60000);
  $("d-ago").textContent = m < 1 ? "Analyzed just now" : `Analyzed ${plural(m, "minute")} ago`;
}
setInterval(updateAgo, 30000);

function tableHTML(idx) {
  const fs = findings();
  if (!idx.length) return `<div class="empty">${fs.length ? "No findings at this severity." : "Nothing suspicious was found in this log."}</div>`;
  return `<table class="tbl"><thead><tr><th>#</th><th>What happened</th><th>From</th><th>When</th><th>Severity</th><th></th></tr></thead><tbody>${idx.map((i) => {
    const f = fs[i];
    return `<tr class="r" data-i="${i}"><td class="n">${i + 1}</td><td class="what">${esc(f.title)}</td><td class="mono">${esc(f.source_ip)}</td><td>${fmtWhen(f.first_seen)}</td><td><span class="pill p-${f.severity}">${SEV_NAME[f.severity]}</span></td><td class="chev">›</td></tr>`;
  }).join("")}</tbody></table>`;
}
function bindRows(root, list) {
  root.querySelectorAll("tr.r").forEach((tr) => tr.addEventListener("click", () => openReport(+tr.dataset.i, list)));
}
function renderFindings() {
  const fs = findings();
  const idx = fs.map((_, i) => i).filter((i) => state.filter === "all" || fs[i].severity === state.filter);
  $("f-title").textContent = state.filter === "all" ? "All findings" : `${SEV_NAME[state.filter]} severity`;
  $("f-table").innerHTML = tableHTML(idx);
  bindRows($("f-table"), idx);
}

function renderSources() {
  const src = state.payload.top_sources;
  const max = Math.max(1, ...src.map((s) => s.lines));
  const col = ["var(--low)", "var(--low)", "var(--med)", "var(--high)"];
  $("sources").innerHTML = src.length ? src.map((s) => `<div class="hb"><div class="l"><span class="mono">${esc(s.ip)}</span><span>${s.lines}</span></div><div class="t"><i data-w="${(s.lines / max) * 100}" style="background:${col[s.worst]}"></i></div></div>`).join("") : `<div class="empty">No sources to show.</div>`;
  requestAnimationFrame(() => requestAnimationFrame(() => document.querySelectorAll("#sources .t i").forEach((i) => { i.style.width = i.dataset.w + "%"; })));
}

/* ------------------------------------------------------ activity chart */
const chart = { mode: "days", day: 0, unit: 58, pos: 0, target: 0, raf: null, hourFrom: 0 };
const vp = $("vp"), track = $("chart");
const days = () => state.payload.timeline.days;
function busiestDay() { const d = days(); let b = 0; d.forEach((x, i) => { if (x.total > d[b].total) b = i; }); return b; }

function series() {
  const d = days();
  if (chart.mode === "days") return d.map((x, i) => ({ v: x.total, lab: x.label, tip: fmtDay(x.date), day: i, start: false }));
  // Very long logs: keep the hourly view to a month around the chosen day.
  let from = 0, to = d.length - 1;
  if (d.length > 100) { from = Math.max(0, chart.day - 14); to = Math.min(d.length - 1, chart.day + 14); }
  chart.hourFrom = from;
  const out = [];
  for (let i = from; i <= to; i++) d[i].by_hour.forEach((v, h) => out.push({ v, lab: h === 0 ? fmtDay(d[i].date) : h % 3 === 0 ? String(h).padStart(2, "0") : "", tip: `${fmtDay(d[i].date)} ${String(h).padStart(2, "0")}:00`, day: i, start: h === 0 }));
  return out;
}

function renderChart() {
  const d = days();
  if (!d.length) {
    track.innerHTML = `<div class="empty" style="width:100%">No suspicious activity to chart.</div>`;
    $("hint").textContent = ""; $("heat").innerHTML = `<div class="empty" style="grid-column:1/-1">Nothing found.</div>`; $("hrange").textContent = "";
    $("stepper").classList.remove("on"); return;
  }
  const s = series(), w = chart.mode === "days" ? 48 : 22;
  chart.unit = w + 10;
  const max = Math.max(1, ...s.map((x) => x.v));
  let peak = 0; s.forEach((x, i) => { if (x.v > s[peak].v) peak = i; });
  const frag = document.createDocumentFragment(), fills = [];
  s.forEach((x, i) => {
    const c = document.createElement("div"); c.className = "cell" + (x.start ? " daystart" : "");
    const col = document.createElement("div");
    col.className = "col" + (i === peak && x.v > 0 ? " peak" : "") + (chart.mode === "days" ? " click" : "");
    col.style.setProperty("--w", w + "px");
    col.innerHTML = `<span class="tip">${esc(x.tip)} · ${plural(x.v, "event")}</span><div class="fill"></div>`;
    if (chart.mode === "days") col.addEventListener("click", () => { if (!drag.moved) { chart.day = x.day; setMode("hours"); } });
    c.appendChild(col);
    const l = document.createElement("span"); l.className = "lab"; l.textContent = x.lab; c.appendChild(l);
    frag.appendChild(c); fills.push([col.lastChild, x.v === 0 ? 0 : Math.max(4, (x.v / max) * 100)]);
  });
  track.innerHTML = ""; track.appendChild(frag);
  requestAnimationFrame(() => requestAnimationFrame(() => fills.forEach(([f, h]) => { f.style.height = h + "%"; })));
  const idx = chart.mode === "days" ? Math.max(0, chart.day - 3) : (chart.day - chart.hourFrom) * 24 + 6;
  chart.pos = chart.target = Math.max(0, Math.min(idx * chart.unit, maxScroll()));
  vp.scrollLeft = chart.pos;
  $("stepper").classList.toggle("on", chart.mode === "hours");
  $("hint").textContent = chart.mode === "days" ? "Scroll or swipe to move through days · click a day to see its hours" : "Scroll or swipe to move through hours · ‹ › jumps a day";
  heatKey = "";
  onChartScroll();
}

const seg = $("seg"), thumb = seg.querySelector(".thumb");
function moveThumb() { const b = seg.querySelector("button.on"); if (b && b.offsetWidth) { thumb.style.left = b.offsetLeft + "px"; thumb.style.width = b.offsetWidth + "px"; } }
function setMode(m, animate = true) {
  chart.mode = m;
  seg.querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.m === m));
  moveThumb(); renderChart();
}
seg.querySelectorAll("button").forEach((b) => b.addEventListener("click", () => setMode(b.dataset.m)));
$("prev").onclick = () => glideTo(((chart.day - 1 - chart.hourFrom) * 24 + 6) * chart.unit);
$("next").onclick = () => glideTo(((chart.day + 1 - chart.hourFrom) * 24 + 6) * chart.unit);

const maxScroll = () => Math.max(0, track.scrollWidth - vp.clientWidth);
function tick() {
  chart.pos += (chart.target - chart.pos) * (REDUCE ? 1 : 0.22);
  if (Math.abs(chart.target - chart.pos) < 0.5) chart.pos = chart.target;
  vp.scrollLeft = chart.pos;
  chart.raf = chart.pos === chart.target ? null : requestAnimationFrame(tick);
}
function glideTo(x) { if (!chart.raf) chart.pos = vp.scrollLeft; chart.target = Math.max(0, Math.min(maxScroll(), x)); if (!chart.raf) chart.raf = requestAnimationFrame(tick); }

// Sideways trackpad swipes stay native (with OS momentum).
// Up/down mouse wheels become an eased sideways glide.
vp.addEventListener("wheel", (e) => {
  if (Math.abs(e.deltaX) >= Math.abs(e.deltaY)) { if (chart.raf) { cancelAnimationFrame(chart.raf); chart.raf = null; } return; }
  if (maxScroll() === 0) return;
  e.preventDefault();
  if (!chart.raf) chart.target = chart.pos = vp.scrollLeft;
  chart.target = Math.max(0, Math.min(maxScroll(), chart.target + e.deltaY * (e.deltaMode === 1 ? 32 : 1)));
  if (!chart.raf) chart.raf = requestAnimationFrame(tick);
}, { passive: false });

// Click-and-drag fallback for a mouse.
const drag = { x: null, start: 0, moved: false };
vp.addEventListener("pointerdown", (e) => { if (e.pointerType !== "mouse" || e.button !== 0) return; drag.x = e.clientX; drag.start = vp.scrollLeft; drag.moved = false; if (chart.raf) { cancelAnimationFrame(chart.raf); chart.raf = null; } });
window.addEventListener("pointermove", (e) => { if (drag.x === null) return; const dx = e.clientX - drag.x; if (Math.abs(dx) > 5) { drag.moved = true; vp.style.cursor = "grabbing"; } if (drag.moved) vp.scrollLeft = drag.start - dx; });
window.addEventListener("pointerup", () => { drag.x = null; vp.style.cursor = ""; setTimeout(() => { drag.moved = false; }, 0); });
vp.addEventListener("scroll", () => { if (!chart.raf) chart.pos = chart.target = vp.scrollLeft; requestAnimationFrame(onChartScroll); });
window.addEventListener("resize", () => { moveThumb(); onChartScroll(); });

let heatKey = "";
function onChartScroll() {
  if (!state.payload || !days().length) return;
  const sl = vp.scrollLeft, mx = maxScroll();
  vp.style.setProperty("--fl", sl > 2 ? "48px" : "0px");
  vp.style.setProperty("--fr", sl < mx - 2 ? "48px" : "0px");
  const frac = track.scrollWidth ? Math.min(1, vp.clientWidth / track.scrollWidth) : 1;
  $("thumbbar").style.width = frac * 100 + "%";
  $("thumbbar").style.left = (mx ? (sl / mx) * (1 - frac) * 100 : 0) + "%";
  const a = Math.floor(sl / chart.unit), b = Math.floor((sl + vp.clientWidth - 1) / chart.unit);
  const n = days().length;
  let first, last;
  if (chart.mode === "days") { first = Math.min(n - 1, a); last = Math.min(n - 1, b); }
  else {
    first = Math.min(n - 1, chart.hourFrom + Math.floor(a / 24)); last = Math.min(n - 1, chart.hourFrom + Math.floor(b / 24));
    chart.day = Math.min(n - 1, chart.hourFrom + Math.floor((a + b) / 2 / 24));
    $("dayl").textContent = fmtDay(days()[chart.day].date);
  }
  const key = first + ":" + last;
  if (key !== heatKey) { heatKey = key; drawHeat(first, last); }
}

function drawHeat(first, last) {
  if (last - first > 9) first = last - 9;
  const d = days(), col = ["rgba(255,255,255,.05)", "#64d2ff", "#ff9f0a", "#ff453a"];
  $("hrange").textContent = "· " + (first === last ? fmtDay(d[first].date) : `${fmtDay(d[first].date)} – ${fmtDay(d[last].date)}`);
  let html = "";
  for (let i = first; i <= last; i++) {
    html += `<span class="dl">${esc(d[i].label)}</span><div class="heat">`;
    d[i].worst_by_hour.forEach((s, h) => {
      const v = d[i].by_hour[h];
      const style = s ? `background:${col[s]};opacity:${(0.55 + 0.45 * Math.min(1, v / 10)).toFixed(2)}${s === 3 ? ";box-shadow:0 0 12px rgba(255,69,58,.55)" : ""}` : "";
      html += `<i style="${style}" title="${esc(fmtDay(d[i].date))} ${String(h).padStart(2, "0")}:00 · ${plural(v, "event")}"></i>`;
    });
    html += "</div>";
  }
  html += `<div class="hx"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>23:00</span></div>`;
  $("heat").innerHTML = html;
}

/* ================================================================ REPORT */
const GLOSSARY = [
  ["IP address", /\bIP addresses?\b|\bIP\b/i, "The internet address of the computer that connected, like a return address on an envelope. Many people can share one (an office, a coffee shop)."],
  ["SSH", /\bSSH\b/, "Secure Shell: the usual way people sign in to a server remotely to run commands."],
  ["username", /\busernames?\b/i, "The account name someone typed when trying to sign in."],
  ["HTTP", /\bHTTP(?: \d{3})?\b/, "HTTP is how web browsers talk to websites. The 3-digit number is the server's answer: 200 means OK, 404 means not found."],
  ["404", /\b404s?\b/, "The web server's way of saying \"that page doesn't exist\". Lots of them in a row can mean someone is guessing addresses."],
  [".env", /\/\.env\b/, "A settings file that often holds passwords and secret keys. It should never be visible on a website."],
  [".git/config", /\/\.git\/config\b/, "A file from the website's source-code history. If it's public, attackers can learn how the site is built."],
  ["..", /'\.\.'/, "\"..\" means \"go up one folder\". Attackers use it to try to escape the website's folder and read other files on the server."],
  ["sensitive file", /\bsensitive files?\b/i, "A file that should never be public, because it can hold passwords, keys, or details about how the site is built."],
  ["directory traversal", /\bdirectory traversal\b|\bparent-directory step\b/i, "A trick where someone adds \"../\" to a web address to climb out of the website's folder and read other files on the server."],
  ["credentials", /\bcredentials\b/i, "The username and password (or key) used to sign in."],
  ["configuration", /\bprivate configuration\b/i, "Settings files that can include passwords, keys, and other secrets."],
];
function withGlossary(text, used) {
  // Mark terms with placeholders first so a later term can't match inside
  // an earlier term's definition.
  let html = esc(text);
  const spans = [];
  for (const [key, re, def] of GLOSSARY) {
    if (used.has(key)) continue;
    const m = html.match(new RegExp(re.source.replace(/'/g, "&#39;"), re.flags));
    if (!m || /\u0000/.test(m[0])) continue;
    used.add(key);
    spans.push(`<span class="term">${m[0]}<span class="def">${esc(def)}</span></span>`);
    html = html.slice(0, m.index) + `\u0000${spans.length - 1}\u0000` + html.slice(m.index + m[0].length);
  }
  return html.replace(/\u0000(\d+)\u0000/g, (_, i) => spans[+i]);
}

function openReport(i, list) {
  state.list = list && list.length ? list : findings().map((_, k) => k);
  state.pos = Math.max(0, state.list.indexOf(i));
  state.from = state.screen === "findings" ? "findings" : "dashboard";
  go("report");
  renderReport("surface");
}
async function renderReport(effect) {
  const i = state.list[state.pos], f = findings()[i], p = state.payload;
  const body = $("rbody");
  $("r-pos").textContent = `Finding ${i + 1} of ${findings().length}`;
  $("r-up").disabled = state.pos === 0; $("r-down").disabled = state.pos === state.list.length - 1;
  const a = parseLocal(f.first_seen), b = parseLocal(f.last_seen), mins = Math.round((b - a) / 60000);
  const lasted = mins < 1 ? "Under a minute" : mins < 120 ? plural(mins, "min", "min") : plural(Math.round(mins / 60), "hour");
  const apache = p.result.log_type !== "ssh";
  let who = f.usernames.join(", ") || "—";
  if (apache) {
    const pages = [...new Set(f.evidence.map((e) => (e.text.match(/"[A-Z]+ (\S+) HTTP/) || [])[1]).filter(Boolean).map((x) => x.split("?")[0]))];
    who = pages.slice(0, 2).join(", ") + (pages.length > 2 ? ` +${pages.length - 2}` : "") || "—";
  }
  const sevColor = { high: ["var(--high)", "var(--high-bg)"], medium: ["var(--med)", "var(--med-bg)"], low: ["var(--low)", "var(--low-bg)"] }[f.severity];
  const when = a.toDateString() === b.toDateString() ? `${fmtWhen(f.first_seen)} – ${b.toTimeString().slice(0, 5)}` : `${fmtWhen(f.first_seen)} – ${fmtWhen(f.last_seen)}`;
  body.innerHTML = `
    <span class="tag" style="color:${sevColor[0]};background:${sevColor[1]}"><i class="dot" style="background:${sevColor[0]}"></i>${SEV_NAME[f.severity]} severity</span>
    <h2>${esc(f.title)}</h2><div class="pmeta">${esc(when)}</div>
    <div class="facts">
      <div class="fact"><span>From</span><b class="mono">${esc(f.source_ip)}</b></div>
      <div class="fact"><span>${apache ? "Page(s)" : "Accounts"}</span><b title="${esc(who)}">${esc(who)}</b></div>
      <div class="fact"><span>Lasted</span><b>${lasted}</b></div>
      <div class="fact"><span>Log lines</span><b>${f.evidence.length}</b></div>
    </div>
    <div class="grp">
      <div>${ICON.info}<div><b>What happened</b>${withGlossary(f.explanation, new Set())}</div></div>
      <div>${ICON.warn}<div><b>Why it matters</b>${withGlossary(f.why_it_matters, new Set())}</div></div>
      <div>${ICON.next}<div><b>What to do next</b>${withGlossary(f.suggested_next_step, new Set())}</div></div>
    </div>
    <div class="evh">Evidence from the log<span>highlighted lines are part of this finding</span></div>
    <div class="ev mono" id="ev"></div>
    <div class="kbd"><kbd>↑</kbd><kbd>↓</kbd> previous / next finding · <kbd>Esc</kbd> close</div>`;
  body.classList.remove("surface", "swap"); void body.offsetWidth; body.classList.add(effect);
  body.parentElement.scrollTop = 0;
  await renderEvidence(f);
}

async function renderEvidence(f) {
  const ev = $("ev"), marked = new Set(f.evidence.map((e) => e.line_number));
  const nums = [...marked].sort((x, y) => x - y), lo = nums[0], hi = nums[nums.length - 1];
  let lines = null;
  if (hi - lo <= 400) { const r = await call("read_lines", lo, hi); if (r.lines) lines = r.lines; }
  else {
    // Long span: evidence lines plus one line of context either side.
    const want = new Set(); nums.forEach((n) => { want.add(n - 1); want.add(n); want.add(n + 1); });
    const r = await call("read_lines", lo - 1, hi + 1);
    if (r.lines) lines = r.lines.filter((l) => want.has(l.n));
  }
  if (!lines) lines = f.evidence.map((e) => ({ n: e.line_number, text: e.text }));
  const row = (l) => `<div class="${marked.has(l.n) ? "hl" : ""}"><span class="ln">${l.n}</span>${esc(l.text)}</div>`;
  let html = "", gap = [];
  const flush = () => {
    if (gap.length > 3) html += `<div class="gap" data-lines="${esc(JSON.stringify(gap))}"><span class="ln"></span>… ${plural(gap.length, "unrelated line")} hidden · click to show</div>`;
    else html += gap.map(row).join("");
    gap = [];
  };
  for (const l of lines) { if (marked.has(l.n)) { flush(); html += row(l); } else gap.push(l); }
  flush();
  ev.innerHTML = html;
  ev.querySelectorAll(".gap").forEach((g) => g.addEventListener("click", () => { g.outerHTML = JSON.parse(g.dataset.lines).map(row).join(""); }));
}

function step(d) {
  const n = state.pos + d;
  if (n < 0 || n >= state.list.length) return;
  state.pos = n; renderReport("swap");
}
$("r-up").onclick = () => step(-1);
$("r-down").onclick = () => step(1);
$("r-close").onclick = closeReport;
$("r-close").innerHTML = ICON.close;
function closeReport() { go(state.from || "dashboard", { filter: state.filter }); }
$("r-copy").onclick = async () => {
  const id = findings()[state.list[state.pos]].id;
  const r = await call("report_text", id);
  if (r.error) return toast(r.error, { error: true });
  try { await navigator.clipboard.writeText(r.text); }
  catch { const t = document.createElement("textarea"); t.value = r.text; document.body.appendChild(t); t.select(); document.execCommand("copy"); t.remove(); }
  toast("Copied the report to the clipboard.");
};

document.addEventListener("keydown", (e) => {
  if ($("sheet-back").classList.contains("on")) { if (e.key === "Escape") closeSheet(); return; }
  if (state.screen !== "report") return;
  if (e.key === "Escape") closeReport();
  else if (e.key === "ArrowUp") { e.preventDefault(); step(-1); }
  else if (e.key === "ArrowDown") { e.preventDefault(); step(1); }
});

/* ================================================================ EXPORT */
const sheet = { one: false, fmt: "txt", scope: "all" };
function pick(groupId, v) { $(groupId).querySelectorAll("button").forEach((b) => b.classList.toggle("on", b.dataset.v === v)); }
function openSheet(fromReport) {
  if (!state.payload) return;
  sheet.one = fromReport; sheet.scope = fromReport ? "one" : "all";
  $("scope-wrap").style.display = fromReport ? "" : "none";
  $("scope-all").textContent = plural(findings().length, "finding");
  if (fromReport) $("scope-one").textContent = "#" + (state.list[state.pos] + 1);
  pick("fmt", sheet.fmt); pick("scope", sheet.scope);
  $("sheet-back").classList.add("on");
}
function closeSheet() { $("sheet-back").classList.remove("on"); }
$("fmt").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { sheet.fmt = b.dataset.v; pick("fmt", sheet.fmt); }));
$("scope").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { sheet.scope = b.dataset.v; pick("scope", sheet.scope); }));
$("sheet-cancel").onclick = closeSheet;
$("sheet-back").addEventListener("click", (e) => { if (e.target === $("sheet-back")) closeSheet(); });
$("sheet-save").onclick = async () => {
  const id = sheet.scope === "one" ? findings()[state.list[state.pos]].id : null;
  const name = await call("default_export_name", sheet.fmt);
  if (name.error) return toast(name.error, { error: true });
  const dest = await call("save_file", name.name);
  if (dest.cancelled) return;
  if (dest.error) return toast(dest.error, { error: true });
  closeSheet();
  const r = await call("export", sheet.fmt, id, dest.path);
  if (r.error) return toast(r.error, { error: true });
  const mac = navigator.platform.toUpperCase().includes("MAC");
  toast(`Saved ${r.path.split(/[\\/]/).pop()}`, { action: { label: mac ? "Show in Finder" : "Show in Explorer", run: () => call("reveal", r.path) }, ms: 6000 });
};

/* ================================================================ RECENT */
async function loadRecent() {
  const items = await call("recent");
  const box = $("recent");
  if (!Array.isArray(items) || !items.length) { box.innerHTML = `<span class="none">Nothing yet</span>`; return; }
  box.innerHTML = "";
  items.forEach((it) => {
    const b = document.createElement("button");
    b.title = it.path;
    b.innerHTML = `<span>${esc(it.name)}</span><em>${esc(fmtDay(it.analyzed_at.slice(0, 10)))}</em>`;
    b.onclick = async () => {
      const info = await call("file_info", it.path);
      if (info.error) return toast("That file isn't there anymore.", { error: true });
      state.info = info;
      startAnalysis(info.path, it.log_type);
    };
    box.appendChild(b);
  });
}

/* ================================================================= MOTES */
const motes = (() => {
  const c = $("motes"), x = c.getContext("2d"), P = [];
  let W = 0, H = 0;
  const m = { running: true };
  function size() { const r = c.parentElement.getBoundingClientRect(); W = c.width = r.width * devicePixelRatio; H = c.height = r.height * devicePixelRatio; }
  size(); window.addEventListener("resize", size);
  for (let i = 0; i < 46; i++) P.push({ x: Math.random(), y: Math.random(), r: 0.6 + Math.random() * 1.6, v: 0.00015 + Math.random() * 0.0004, ph: Math.random() * 6.28, dr: (Math.random() - 0.5) * 0.0002 });
  function frame(t) {
    if (m.running && !REDUCE) {
      if (!W) size();
      x.clearRect(0, 0, W, H);
      for (const p of P) {
        p.y -= p.v; p.x += p.dr + Math.sin(t / 3000 + p.ph) * 0.00008;
        if (p.y < -0.02) { p.y = 1.02; p.x = Math.random(); }
        const a = 0.18 + 0.32 * (0.5 + 0.5 * Math.sin(t / 900 + p.ph));
        x.beginPath(); x.arc(p.x * W, p.y * H, p.r * devicePixelRatio, 0, 6.28);
        x.fillStyle = `rgba(230,236,245,${a.toFixed(3)})`; x.shadowColor = "rgba(230,236,245,.8)"; x.shadowBlur = 6 * devicePixelRatio; x.fill();
      }
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
  return m;
})();

/* ================================================================= BOOT */
(async () => {
  await apiReady;
  const sample = new URLSearchParams(location.search).get("sample");
  if (devMode && sample) await call("set_sample", sample);
  loadRecent();
})();
