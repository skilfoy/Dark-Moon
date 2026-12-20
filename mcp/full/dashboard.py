"""Command center. No external assets, so an air-gapped browser can load it."""

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Dark Moon Full</title>
<style>
  :root { --ink:#e8e4d9; --muted:#a39e90; --bg:#10141c; --panel:#191f2b; --line:#2c3444; --gold:#e4c27a; --bad:#e07a6a; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:15px/1.45 "Segoe UI", Helvetica, sans-serif; }
  header { display:flex; justify-content:space-between; gap:16px; align-items:end; padding:22px 28px 8px; }
  h1 { font-family: Georgia, "Iowan Old Style", serif; font-weight:500; font-size:30px; margin:0; }
  h2 { font-family: Georgia, serif; font-weight:500; font-size:18px; margin:0 0 8px; }
  .sub, .tag { color:var(--muted); }
  .tag { font-size:12px; letter-spacing:.08em; text-transform:uppercase; color:var(--gold); }
  nav { display:flex; flex-wrap:wrap; gap:6px; padding:8px 28px 0; }
  nav button { background:transparent; color:var(--ink); border:1px solid var(--line); }
  nav button.on { background:var(--gold); color:#1a1408; border:0; }
  main { padding:12px 28px 40px; display:grid; gap:14px; }
  section { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:14px 16px; }
  button, input, select, textarea { font:inherit; color:var(--ink); background:#0e131b; border:1px solid var(--line); border-radius:8px; padding:8px 10px; }
  button { background:var(--gold); color:#1a1408; border:0; cursor:pointer; font-weight:600; }
  button.ghost { background:transparent; color:var(--ink); border:1px solid var(--line); }
  form { display:grid; gap:8px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:6px 4px; border-bottom:1px solid var(--line); vertical-align:top; }
  canvas { width:100%; height:360px; background:#0c1018; border-radius:10px; }
  .err { color:var(--bad); }
  .hide { display:none; }
  a { color:var(--gold); }
</style>
</head>
<body>
<header>
  <div>
    <div class="tag">Independent fork · not Darkmoon Pro</div>
    <h1>Dark Moon Full</h1>
    <p class="sub">Local command center. No license server. Test only systems you are allowed to test.</p>
  </div>
  <button class="ghost" id="logout" hidden>Sign out</button>
</header>
<nav id="nav" hidden>
  <button data-tab="overview" class="on">Overview</button>
  <button data-tab="findings">Findings</button>
  <button data-tab="map">Map</button>
  <button data-tab="paths">Attack paths</button>
  <button data-tab="reports">Reports</button>
  <button data-tab="replay">Replay</button>
  <button data-tab="frameworks">Frameworks</button>
  <button data-tab="people">People</button>
  <button data-tab="schedule">Scheduler</button>
</nav>
<main>
  <section id="gate"></section>
  <section id="overview" class="hide"><h2>Campaigns</h2><div id="campaigns"></div><p id="posture" class="sub"></p></section>
  <section id="findings" class="hide"><h2>Findings</h2><div id="findingrows"></div></section>
  <section id="map" class="hide">
    <h2>Attack surface</h2>
    <p class="sub">Rings are exposure bands from the infrastructure file. WebXR starts only if this browser has a headset.</p>
    <canvas id="orbit" width="900" height="360"></canvas>
    <p><button type="button" id="xr">Enter WebXR</button> <span id="xrnote" class="sub"></span></p>
  </section>
  <section id="paths" class="hide"><h2>Fix first</h2><p class="sub">Simulation only. It does not change findings and it is not a retest.</p><div id="pathout"></div></section>
  <section id="reports" class="hide"><h2>Reports</h2><div id="reportlinks"></div>
    <form id="pdfpw"><input name="password" type="password" placeholder="PDF password (4+)" minlength="4" required><button>Download protected PDF</button></form></section>
  <section id="replay" class="hide"><h2>Replay</h2><p class="sub">Read-only. Nothing here runs a command again.</p><div id="timeline"></div></section>
  <section id="frameworks" class="hide"><h2>Frameworks</h2><pre id="fw"></pre></section>
  <section id="people" class="hide">
    <h2>Branding</h2>
    <form id="brand"><input name="org_name" placeholder="organisation"><input name="footer" placeholder="footer"><button>Save branding</button></form>
    <h2>Member email</h2>
    <form id="email"><input name="username" placeholder="username" required><input name="email" type="email" required><button>Save email</button></form>
    <h2>Engagements</h2>
    <form id="eng"><input name="target" placeholder="target" required><button>Queue engagement</button></form>
    <div id="engs"></div>
    <h2>Provider</h2>
    <form id="prov"><input name="OPENCODE_MODEL" placeholder="provider/model"><input name="OPENCODE_LOCAL_BASE_URL" placeholder="https://llm.internal/v1"><button>Apply on next launch</button></form>
    <p id="provout" class="sub"></p>
  </section>
  <section id="schedule" class="hide">
    <h2>Queue a launch</h2>
    <p class="sub">Writes the CLI line. It does not start the toolbox.</p>
    <form id="run"><input name="target" placeholder="target" required><input name="override_reason" placeholder="override reason if outside the window"><button>Queue</button></form>
    <p id="runout"></p>
    <h2>Scheduler</h2>
    <form id="sched"><input name="name" placeholder="name"><input name="target" required placeholder="target"><input name="run_at" required placeholder="2026-12-06T09:00:00+00:00"><select name="recurrence"><option>once</option><option>daily</option><option>weekly</option></select><button>Save</button></form>
    <div id="schedules"></div>
  </section>
</main>
<script>
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem("dm_token") || "";
let current = "";
let nodes = [];
function headers() { return { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) }; }
async function api(path, opt) {
  const res = await fetch(path, Object.assign({ headers: headers() }, opt || {}));
  const text = await res.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch (e) { body = { raw: text }; }
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}
function show(tab) {
  document.querySelectorAll("main section").forEach(s => { if (s.id !== "gate") s.classList.add("hide"); });
  $(tab).classList.remove("hide");
  document.querySelectorAll("nav button").forEach(b => b.classList.toggle("on", b.dataset.tab === tab));
  if (tab === "map") draw();
  if (tab === "findings") loadFindings();
  if (tab === "paths") loadPaths();
  if (tab === "replay") loadReplay();
  if (tab === "frameworks") loadFrameworks();
  if (tab === "reports") loadReports();
  if (tab === "people") loadPeople();
}
document.querySelectorAll("nav button").forEach(b => b.onclick = () => show(b.dataset.tab));
function gate(html) { $("gate").innerHTML = html; $("gate").classList.remove("hide"); }
async function boot() {
  const info = await api("/api/v1/system/info");
  if (token) { try { await api("/api/v1/auth/me"); return openApp(); } catch (e) { token = ""; sessionStorage.removeItem("dm_token"); } }
  const title = info.bootstrap_open ? "Create the owner" : "Sign in";
  const path = info.bootstrap_open ? "/api/v1/auth/bootstrap" : "/api/v1/auth/login";
  gate(`<h2>${title}</h2><form id="f"><input name="username" required><input name="password" type="password" placeholder="password (10+)" required><button>${info.bootstrap_open ? "Create owner" : "Sign in"}</button><p class="err" id="e"></p></form>`);
  $("f").onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const s = await api(path, { method:"POST", body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }) });
      if (info.bootstrap_open) { location.reload(); return; }
      token = s.token; sessionStorage.setItem("dm_token", token); openApp();
    } catch (err) { $("e").textContent = err.message; }
  };
}
async function openApp() {
  $("gate").classList.add("hide"); $("nav").hidden = false; $("logout").hidden = false;
  const camps = await api("/api/v1/campaigns");
  const rows = (camps.campaigns || []).map(c => `<tr><td><button class="ghost" data-id="${c.id}">${c.id||""}</button></td><td>${c.status||""}</td><td>${c.overall_risk||""}</td></tr>`).join("");
  $("campaigns").innerHTML = `<table><tr><th>Id</th><th>Status</th><th>Risk</th></tr>${rows || "<tr><td colspan=3>No campaigns yet.</td></tr>"}</table>`;
  $("campaigns").querySelectorAll("button").forEach(b => b.onclick = () => { current = b.dataset.id; show("findings"); });
  if ((camps.campaigns || [])[0]) current = camps.campaigns[0].id;
  const metrics = await api("/api/v1/metrics");
  let grade = "";
  if (current) {
    try {
      const posture = await api("/api/v1/campaigns/" + current + "/posture");
      const score = posture.cyber_score || {};
      if (score.score != null) grade = ` · Cyber Score ${score.score}${score.grade ? " (" + score.grade + ")" : ""}`;
    } catch (e) { grade = ""; }
  }
  $("posture").textContent = ((metrics.series || []).map(s => `${s.campaign_id}: C${s.critical} H${s.high}`).join(" · ") || "No posture data yet.") + grade;
  const sch = await api("/api/v1/scheduler");
  $("schedules").innerHTML = (sch.schedules || []).map(s => `<p>${s.name} · ${s.target} · ${s.run_at}</p>`).join("");
  show("overview");
}
async function loadFindings() {
  if (!current) { $("findingrows").textContent = "Pick a campaign from Overview."; return; }
  const data = await api("/api/v1/campaigns/" + current + "/findings");
  $("findingrows").innerHTML = `<p class="sub">${current}</p><table><tr><th>Title</th><th>Severity</th><th>Status</th></tr>` + (data.findings || []).map(f => `<tr><td>${f.title || f.name || f.id || ""}</td><td>${f.severity || ""}</td><td>${f.status || ""}</td></tr>`).join("") + "</table>";
}
async function loadPaths() {
  if (!current) return;
  const data = await api("/api/v1/campaigns/" + current + "/paths");
  const sim = await api("/api/v1/campaigns/" + current + "/fix-first");
  $("pathout").textContent = JSON.stringify({ paths: data.note, ledger_lines: data.ledger_lines, qualified: data.qualified, simulation: sim.note }, null, 2);
}
async function loadReplay() {
  if (!current) return;
  const data = await api("/api/v1/campaigns/" + current + "/replay");
  $("timeline").innerHTML = (data.events || []).map(e => `<p>${e.at || ""} · ${e.type} · ${e.tool || e.agent || ""} ${e.exit_code ?? ""}</p>`).join("") || "<p>No recorded events yet.</p>";
}
async function loadFrameworks() {
  if (!current) return;
  const data = await api("/api/v1/campaigns/" + current + "/frameworks");
  $("fw").textContent = JSON.stringify({ methodology: data.methodology, error: data.error, assessment: data.assessment ? "loaded" : null }, null, 2);
}
function loadReports() {
  if (!current) { $("reportlinks").textContent = "Pick a campaign."; return; }
  $("reportlinks").innerHTML = `<p><a href="/api/v1/campaigns/${current}/report.md">Markdown</a> · <a href="/api/v1/campaigns/${current}/report.html">HTML</a> · <a href="/api/v1/campaigns/${current}/report.pdf">PDF</a> · <a href="/api/v1/campaigns/${current}/template?kind=hackerone">HackerOne</a> · <a href="/api/v1/campaigns/${current}/template?kind=bugcrowd">Bugcrowd</a></p>`;
}
async function loadPeople() {
  const brand = await api("/api/v1/branding");
  document.querySelector("#brand [name=org_name]").value = brand.org_name || "";
  document.querySelector("#brand [name=footer]").value = brand.footer || "";
  const engs = await api("/api/v1/engagements");
  $("engs").innerHTML = (engs.engagements || []).map(e => `<p>${e.target} · ${e.status}</p>`).join("");
}
function draw() {
  const canvas = $("orbit");
  const ctx = canvas.getContext("2d");
  const w = canvas.width, h = canvas.height;
  ctx.clearRect(0, 0, w, h);
  const cx = w / 2, cy = h / 2;
  [70, 120, 170].forEach((r, i) => {
    ctx.strokeStyle = "rgba(228,194,122," + (0.35 - i * 0.08) + ")";
    ctx.beginPath(); ctx.ellipse(cx, cy, r * 1.6, r, 0, 0, Math.PI * 2); ctx.stroke();
  });
  const list = nodes.length ? nodes : [{label:"no nodes"}];
  list.forEach((n, i) => {
    const ring = 70 + (i % 3) * 50;
    const a = (i / list.length) * Math.PI * 2;
    const x = cx + Math.cos(a) * ring * 1.6;
    const y = cy + Math.sin(a) * ring;
    ctx.fillStyle = "#e4c27a";
    ctx.beginPath(); ctx.arc(x, y, 6, 0, Math.PI * 2); ctx.fill();
    ctx.fillStyle = "#e8e4d9";
    ctx.fillText(n.label || n.id || "node", x + 8, y);
  });
}
$("xr").onclick = async () => {
  if (!navigator.xr) { $("xrnote").textContent = "WebXR is not in this browser. The canvas map is the view."; return; }
  const ok = await navigator.xr.isSessionSupported("immersive-vr");
  if (!ok) { $("xrnote").textContent = "No immersive device. The orbital map stays on the canvas."; return; }
  const session = await navigator.xr.requestSession("immersive-vr");
  const gl = document.createElement("canvas").getContext("webgl", { xrCompatible: true });
  await gl.makeXRCompatible();
  const layer = new XRWebGLLayer(session, gl);
  await session.updateRenderState({ baseLayer: layer });
  const ref = await session.requestReferenceSpace("local");
  session.requestAnimationFrame(function frame(time, xrFrame) {
    const pose = xrFrame.getViewerPose(ref);
    const fb = session.renderState.baseLayer.framebuffer;
    gl.bindFramebuffer(gl.FRAMEBUFFER, fb);
    gl.clearColor(0.05, 0.06, 0.1, 1);
    gl.clear(gl.COLOR_BUFFER_BIT);
    if (pose) $("xrnote").textContent = "WebXR session running. Exit from the headset.";
    session.requestAnimationFrame(frame);
  });
};
$("logout").onclick = async () => { await api("/api/v1/auth/logout", { method:"POST" }); sessionStorage.removeItem("dm_token"); location.reload(); };
$("run").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); try { const row = await api("/api/v1/run", { method:"POST", body: JSON.stringify(Object.fromEntries(fd.entries())) }); $("runout").textContent = row.cli; } catch (err) { $("runout").textContent = err.message; } };
$("sched").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); await api("/api/v1/scheduler", { method:"POST", body: JSON.stringify(Object.fromEntries(fd.entries())) }); openApp(); };
$("brand").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); await api("/api/v1/branding", { method:"PUT", body: JSON.stringify(Object.fromEntries(fd.entries())) }); };
$("email").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); await api("/api/v1/members/" + fd.get("username") + "/email", { method:"POST", body: JSON.stringify({ email: fd.get("email") }) }); };
$("eng").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); await api("/api/v1/engagements", { method:"POST", body: JSON.stringify({ target: fd.get("target") }) }); loadPeople(); };
$("prov").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); const body = {}; for (const [k,v] of fd.entries()) if (v) body[k] = v; const row = await api("/api/v1/providers", { method:"PUT", body: JSON.stringify(body) }); $("provout").textContent = row.applied; };
$("pdfpw").onsubmit = (ev) => { ev.preventDefault(); if (!current) return; const pw = new FormData(ev.target).get("password"); location.href = "/api/v1/campaigns/" + current + "/report.pdf?password=" + encodeURIComponent(pw); };
async function loadNodes() {
  if (!current) return;
  try { const data = await api("/api/v1/campaigns/" + current + "/infrastructure"); nodes = data.nodes || []; } catch (e) { nodes = []; }
}
const _show = show;
show = async (tab) => { if (tab === "map") await loadNodes(); _show(tab); };
boot();
</script>
</body>
</html>
"""
