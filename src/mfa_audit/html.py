"""Self-contained glass HTML template (no external fonts, scripts or images)."""

TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c; --steel: #8d8f93; --steel-2: #c9cbcf;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1a8a66; --good-bg: rgba(31, 154, 114, .14); --bad: #c8452c; --bad-bg: rgba(226, 88, 58, .14); --warn: #9a5e0c; --warn-bg: rgba(200, 130, 20, .15); --crit: #9e2a17; --crit-bg: rgba(158, 42, 23, .16);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; --f-num: ui-monospace, "Cascadia Mono", "SF Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --steel: #3a3c40; --steel-2: #55585e;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --crit: #ff9c86; --crit-bg: rgba(255, 110, 80, .24);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24; --steel: #3a3c40; --steel-2: #55585e;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .45);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15); --crit: #ff9c86; --crit-bg: rgba(255, 110, 80, .24);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
.room .window { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 4px; background: linear-gradient(160deg, var(--glow), var(--wall-2)); opacity: .9 }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .safe { right: 3%; bottom: 12%; width: 150px; height: 180px; border-radius: 12px; background: radial-gradient(circle at 50% 45%, var(--steel-2) 0 18px, var(--steel) 19px 24px, transparent 25px), linear-gradient(160deg, var(--steel-2), var(--steel)); box-shadow: inset 0 0 0 6px rgba(0,0,0,.12), 0 20px 40px -20px var(--shadow) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { font: inherit; font-size: 12px; font-weight: 600; color: var(--ink); background: var(--card-hi); border: 1px solid var(--glass-edge); padding: 6px 12px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .55 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .8 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap; text-transform: uppercase; letter-spacing: .03em }
.pill.good { background: var(--good-bg); color: var(--good) }
.pill.bad, .pill.high { background: var(--bad-bg); color: var(--bad) }
.pill.critical { background: var(--crit-bg); color: var(--crit) }
.pill.warn, .pill.medium { background: var(--warn-bg); color: var(--warn) }
.pill.flat, .pill.low, .pill.info { background: var(--card-hi); color: var(--ink-2) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 8px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 8px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.panel-card p:last-child { margin-bottom: 0 }
.row-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 8px; margin-bottom: 12px }
.row-head h2 { margin: 0 }

.donut { display: flex; gap: 22px; align-items: center; flex-wrap: wrap }
.donut svg { width: 190px; height: 190px; flex: none }
.donut .seg { fill: none; stroke-width: 22; transition: stroke-width .2s }
.donut .seg:hover { stroke-width: 28 }
.donut .mid-num { font: 600 30px var(--f-num); fill: var(--ink) }
.donut .mid-lbl { font: 12px var(--f-ui); fill: var(--ink-2) }
.legend { display: flex; flex-direction: column; gap: 8px; font-size: 13px }
.legend span { display: inline-flex; align-items: center; gap: 8px }
.legend .sw { width: 12px; height: 12px; border-radius: 4px; background: var(--c) }
.sevbars { display: flex; flex-direction: column; gap: 8px }
.sevrow { display: grid; grid-template-columns: 80px minmax(0, 1fr) 36px; gap: 10px; align-items: center; font-size: 13px }
.sevtrack { height: 12px; border-radius: 6px; background: var(--card); overflow: hidden }
.sevtrack i { display: block; height: 100%; border-radius: 6px; background: var(--c) }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top; overflow-wrap: anywhere }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
.scroll { overflow-x: auto }
.scroll table { min-width: 420px }
.mono { font-family: var(--f-num); font-size: 12.5px }
.filters { display: flex; gap: 6px; flex-wrap: wrap }
.filters button { font: inherit; font-size: 12.5px; font-weight: 500; color: var(--ink-2); background: var(--card); border: 1px solid var(--glass-edge); padding: 6px 12px; border-radius: var(--r-pill); cursor: pointer }
.filters button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.fix { font-size: 12.5px; color: var(--ink-2); border-left: 3px solid var(--good); padding-left: 10px; margin: 6px 0 10px }
.empty { color: var(--ink-2); font-style: italic }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 12px }

[data-tip] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1; border: 1px solid currentColor; opacity: .7 }
.i:hover, .i:focus-visible { opacity: 1 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(320px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; transition: background .2s, color .2s; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card, .tip, .donut .seg, .dock button { transition: none } .card.lift:hover { transform: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) { .who span { display: none } .tile .big { font-size: 24px } .dock button { padding: 9px 11px; font-size: 12.5px } .donut svg { width: 150px; height: 150px } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="window"></i><i class="lamp"></i><i class="sofa"></i><i class="safe"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>MFA</b><span>mfa-audit</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="headline">Offline MFA and conditional-access audit</span></div>
    <span class="chip" data-tip="data" tabindex="0" id="asof"></span>
    <button type="button" class="theme" id="theme" aria-label="Switch light or dark theme">Dark</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="coverage">Coverage</button>
  <button type="button" data-view="checks">Checks</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script type="application/json" id="data">__DATA__</script>
<script>
const R = JSON.parse(document.getElementById("data").textContent);
const SEV = ["critical", "high", "medium", "low", "info"];
const TIPS = {
  who: `<span class="t">mfa-audit</span>Offline auditor for identity-provider exports. It reads files only and never connects to a tenant.`,
  data: `<span class="t">Input</span>Exported users, groups, roles, sign-in summary, registered methods and a simplified conditional-access policy file.`,
  cov: `<span class="t">MFA coverage</span>A user is covered when an <b>enabled</b> policy requires MFA for <b>all cloud apps</b> with no narrowing conditions, and the user is not excluded. Report-only policies do not count. Break-glass accounts are expected to be excluded.`,
  sev: `<span class="t">Severity</span>Critical and high are takeover paths for admins or the whole tenant. Medium weakens MFA for some users. Low is hygiene.`,
  ro: `<span class="t">Report-only</span>A report-only policy that would cover this user if it were enabled.`
};
const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const esc = s => String(s).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const info = k => `<span class="i" data-tip="${k}" tabindex="0" aria-label="What does this mean?">?</span>`;
const cov = R.coverage, tn = R.tenant;
document.getElementById("asof").textContent = `As of ${R.as_of} · ${tn.users} users · ${tn.policies} policies`;

function donut() {
  const parts = [["Covered", cov.covered, "var(--good)"], ["Not covered", cov.uncovered, "var(--me)"], ["Break-glass (expected)", cov.expected, "var(--warn)"]];
  const total = parts.reduce((a, p) => a + p[1], 0) || 1, r = 70, C = 2 * Math.PI * r;
  let off = 0;
  const segs = parts.map(([n, v, c]) => { const len = C * v / total; const s = `<circle class="seg" r="${r}" cx="95" cy="95" stroke="${c}" stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}" transform="rotate(-90 95 95)"><title>${n}: ${v}</title></circle>`; off += len; return s }).join("");
  return `<div class="donut"><svg viewBox="0 0 190 190" role="img" aria-label="MFA coverage ${cov.percent}%"><circle r="${r}" cx="95" cy="95" fill="none" stroke="var(--card)" stroke-width="22"></circle>${segs}
    <text class="mid-num" x="95" y="98" text-anchor="middle">${cov.percent}%</text><text class="mid-lbl" x="95" y="120" text-anchor="middle">covered</text></svg>
    <div class="legend">${parts.map(([n, v, c]) => `<span><i class="sw" style="--c:${c}"></i>${n} <b class="num">${v}</b></span>`).join("")}<span class="note">${cov.disabled} disabled accounts not counted</span></div></div>`;
}
function sevBars() {
  const max = Math.max(1, ...SEV.map(s => R.severity_counts[s]));
  const col = {critical: "var(--crit)", high: "var(--bad)", medium: "var(--warn)", low: "var(--ink-3)", info: "var(--ink-3)"};
  return `<div class="sevbars">${SEV.map(s => `<div class="sevrow"><span class="pill ${s}">${s}</span><div class="sevtrack"><i style="width:${100 * R.severity_counts[s] / max}%;--c:${col[s]}"></i></div><span class="num">${R.severity_counts[s]}</span></div>`).join("")}</div>`;
}
function overview() {
  const crit = R.severity_counts.critical + R.severity_counts.high;
  const failing = R.checks.filter(c => c.findings).length;
  return `<div class="head"><div><h1>MFA and conditional-access audit</h1>
    <p class="sub">${R.findings.length} findings across ${failing} of ${R.checks.length} checks. ${cov.uncovered} enabled users are not covered by an enforced MFA policy for all apps.</p></div><span class="tag">synthetic data · as of ${esc(R.as_of)}</span></div>
  <div class="tiles">
    <div class="card lift tile"><span class="lbl">MFA coverage ${info("cov")}</span><span class="big num">${cov.percent}<small>%</small></span><span class="pill ${cov.uncovered ? "bad" : "good"}">${cov.uncovered} not covered</span></div>
    <div class="card lift tile solid"><span class="lbl">Critical + high</span><span class="big num">${crit}</span><span class="note">takeover paths to fix first</span></div>
    <div class="card lift tile"><span class="lbl">Admins</span><span class="big num">${tn.admins}</span><span class="pill flat">${tn.guests} guests · ${tn.service_accounts} service</span></div>
    <div class="card lift tile"><span class="lbl">Break-glass accounts</span><span class="big num">${tn.break_glass}<small>/2</small></span><span class="pill ${tn.break_glass >= 2 ? "good" : "bad"}">${tn.break_glass >= 2 ? "enough" : "too few"}</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><div class="row-head"><h2>Conditional-access MFA coverage ${info("cov")}</h2></div>${donut()}</section>
    <section class="card panel-card"><div class="row-head"><h2>Findings by severity ${info("sev")}</h2></div>${sevBars()}
      <p class="hint">${tn.enforced_policies} of ${tn.policies} policies enforced. Open Findings for the fix list.</p></section>
  </div>`;
}
let sevFilter = "all";
function findings() {
  const fs = R.findings.filter(f => sevFilter === "all" || f.severity === sevFilter);
  const groups = R.checks.map(c => [c, fs.filter(f => f.check === c.id)]).filter(([, l]) => l.length)
    .sort((a, b) => SEV.indexOf(a[1][0].severity) - SEV.indexOf(b[1][0].severity));
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Grouped by check, worst first. Each check says why it matters and how to fix it.</p></div>
    <div class="filters" role="group" aria-label="Filter by severity">${["all", ...SEV].map(s => `<button type="button" data-sev="${s}" aria-pressed="${s === sevFilter}">${s} ${s === "all" ? R.findings.length : R.severity_counts[s]}</button>`).join("")}</div></div>
  ${groups.length ? groups.map(([c, l]) => `<section class="card panel-card solid-read"><h2><span class="pill ${l[0].severity}">${l[0].severity}</span> ${esc(c.id)} · ${esc(c.title)} <span class="note num">${l.length}</span></h2>
    <p>${esc(c.explanation)}</p><p class="fix"><b>Fix:</b> ${esc(c.fix)}</p>
    <div class="scroll"><table><thead><tr><th>Subject</th><th>Detail</th></tr></thead><tbody>${l.map(f => `<tr><td class="mono">${esc(f.subject)}</td><td>${esc(f.message)}</td></tr>`).join("")}</tbody></table></div></section>`).join("") : `<p class="empty">No findings at this severity.</p>`}`;
}
function coverage() {
  const un = cov.users.filter(u => u.status === "uncovered" || u.status === "expected");
  return `<div class="head"><div><h1>Coverage</h1><p class="sub">Per-user result of evaluating every MFA policy against includes and excludes (exclusion wins, nested groups expanded, roles from active assignments).</p></div><span class="tag">${cov.percent}% covered</span></div>
  <div class="grid2"><section class="card panel-card">${donut()}</section>
  <section class="card panel-card"><h2>How to read this</h2><p>Covered users have at least one enforced, all-apps MFA policy. Break-glass accounts are listed as expected exclusions. Disabled accounts are skipped.</p><p class="note">Policies with location, platform, client-app or risk conditions do not count as covering every sign-in.</p></section></div>
  <section class="card panel-card solid-read"><h2>Not covered or excluded (${un.length})</h2>${un.length ? `<div class="scroll"><table><thead><tr><th>User</th><th>Status</th><th>Why</th></tr></thead><tbody>
    ${un.map(u => `<tr><td class="mono">${esc(u.user)}${u.admin ? ` <span class="pill high">admin</span>` : ""}</td><td><span class="pill ${u.status === "expected" ? "warn" : "bad"}">${u.status === "expected" ? "break-glass" : "uncovered"}</span>${u.report_only_would_cover ? ` <span class="pill flat" data-tip="ro" tabindex="0">report-only</span>` : ""}</td><td>${u.reasons.map(esc).join("<br>")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">Every enabled user is covered.</p>`}</section>`;
}
function checksView() {
  return `<div class="head"><div><h1>Checks</h1><p class="sub">Every check that ran, with its default severity and how many findings it produced.</p></div></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>ID</th><th>Check</th><th>Severity</th><th class="n">Findings</th></tr></thead><tbody>
  ${R.checks.map(c => `<tr><td class="mono">${c.id}</td><td><b>${esc(c.title)}</b><br><span class="note">${esc(c.explanation)}</span></td><td><span class="pill ${c.severity}">${c.severity}</span></td><td class="n num">${c.findings ? c.findings : `<span class="pill good">pass</span>`}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}

const SEL = "[data-tip]";
let tipFor = null;
function showTip(el) {
  const html = TIPS[el.dataset.tip]; if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  const left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10; if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
document.addEventListener("pointerover", e => { if (e.pointerType !== "mouse") return; const el = e.target.closest(SEL); if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip() });
document.addEventListener("click", e => {
  const f = e.target.closest("[data-sev]"); if (f) { sevFilter = f.dataset.sev; show("findings", true); return }
  const el = e.target.closest(SEL); if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) } else hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
addEventListener("scroll", hideTip, {passive: true});

const root = document.documentElement, themeBtn = document.getElementById("theme");
const isDark = () => root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
function setTheme(th, save) {
  root.dataset.theme = th; themeBtn.textContent = th === "dark" ? "Light" : "Dark";
  if (save) { try { localStorage.setItem("mfa-audit-theme", th) } catch (_) {} }
}
let initTheme = new URLSearchParams(location.search).get("theme");
if (!initTheme) { try { initTheme = localStorage.getItem("mfa-audit-theme") } catch (_) {} }
if (initTheme === "dark" || initTheme === "light") setTheme(initTheme, false); else themeBtn.textContent = isDark() ? "Light" : "Dark";
themeBtn.addEventListener("click", () => setTheme(isDark() ? "light" : "dark", true));

const VIEWS = {overview, findings, coverage, checks: checksView};
let current = "overview";
function show(name, keepHash) {
  hideTip(); current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", location.search + "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
