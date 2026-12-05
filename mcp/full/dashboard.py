"""Single-page command center. No external assets."""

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
  header { display:flex; justify-content:space-between; gap:16px; align-items:end; padding:28px 32px 12px; }
  h1 { font-family: Georgia, "Iowan Old Style", serif; font-weight:500; font-size:32px; margin:0; letter-spacing:-0.03em; }
  h2 { font-family: Georgia, serif; font-weight:500; font-size:20px; margin:0 0 10px; }
  .sub { color:var(--muted); max-width:640px; }
  main { padding:8px 32px 48px; display:grid; gap:16px; }
  .grid { display:grid; grid-template-columns: 1.3fr 0.7fr; gap:16px; }
  section { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:16px 18px; }
  button, input, select, textarea { font:inherit; color:var(--ink); background:#0e131b; border:1px solid var(--line); border-radius:8px; padding:8px 10px; }
  button { background:var(--gold); color:#1a1408; border:0; cursor:pointer; font-weight:600; }
  button.ghost { background:transparent; color:var(--ink); border:1px solid var(--line); }
  form { display:grid; gap:8px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:6px 4px; border-bottom:1px solid var(--line); vertical-align:top; }
  .tag { color:var(--gold); font-size:12px; letter-spacing:.08em; text-transform:uppercase; }
  .err { color:var(--bad); }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } header, main { padding-left:16px; padding-right:16px; } }
</style>
</head>
<body>
<header>
  <div>
    <div class="tag">Independent fork · not Darkmoon Pro</div>
    <h1>Dark Moon Full</h1>
    <p class="sub">Local command center for the AGPL engine. No license server. The model still never gets a shell. Test only systems you are allowed to test.</p>
  </div>
  <button class="ghost" id="logout" hidden>Sign out</button>
</header>
<main>
  <section id="gate"></section>
  <div class="grid" id="app" hidden>
    <section>
      <h2>Campaigns</h2>
      <div id="campaigns"></div>
    </section>
    <section>
      <h2>Queue a launch</h2>
      <p class="sub">Writes a run record and the CLI line. It does not start the toolbox.</p>
      <form id="run">
        <input name="target" placeholder="target host" required />
        <textarea name="prompt" rows="3" placeholder="scope notes"></textarea>
        <input name="override_reason" placeholder="override reason if outside the window" />
        <button>Queue</button>
      </form>
      <p id="runout"></p>
    </section>
    <section>
      <h2>Scheduler</h2>
      <form id="sched">
        <input name="name" placeholder="name" />
        <input name="target" placeholder="target" required />
        <input name="run_at" placeholder="2026-12-06T09:00:00+00:00" required />
        <select name="recurrence"><option>once</option><option>daily</option><option>weekly</option></select>
        <button>Save schedule</button>
      </form>
      <div id="schedules"></div>
    </section>
    <section>
      <h2>Posture</h2>
      <div id="metrics"></div>
      <h2>Report branding</h2>
      <form id="brand">
        <input name="org_name" placeholder="organisation" />
        <input name="footer" placeholder="footer" />
        <button>Save branding</button>
      </form>
    </section>
  </div>
</main>
<script>
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem("dm_token") || "";
function headers() { return { "Content-Type": "application/json", ...(token ? { Authorization: "Bearer " + token } : {}) }; }
async function api(path, opt) {
  const res = await fetch(path, Object.assign({ headers: headers() }, opt || {}));
  const text = await res.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch (e) { body = { raw: text }; }
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}
function gate(html) { $("gate").innerHTML = html; $("gate").hidden = false; }
async function boot() {
  const info = await api("/api/v1/system/info");
  if (token) { try { await api("/api/v1/auth/me"); return show(); } catch (e) { token = ""; sessionStorage.removeItem("dm_token"); } }
  if (info.bootstrap_open) {
    gate(`<h2>Create the owner</h2><form id="f"><input name="username" placeholder="username" required><input name="password" type="password" placeholder="password (10+)" required><button>Create owner</button><p class="err" id="e"></p></form>`);
    $("f").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); try { await api("/api/v1/auth/bootstrap", { method:"POST", body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }) }); location.reload(); } catch (err) { $("e").textContent = err.message; } };
  } else {
    gate(`<h2>Sign in</h2><form id="f"><input name="username" required><input name="password" type="password" required><button>Sign in</button><p class="err" id="e"></p></form>`);
    $("f").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); try { const s = await api("/api/v1/auth/login", { method:"POST", body: JSON.stringify({ username: fd.get("username"), password: fd.get("password") }) }); token = s.token; sessionStorage.setItem("dm_token", token); show(); } catch (err) { $("e").textContent = err.message; } };
  }
}
async function show() {
  $("gate").hidden = true; $("app").hidden = false; $("logout").hidden = false;
  const camps = await api("/api/v1/campaigns");
  const rows = camps.campaigns.map(c => `<tr><td>${c.id||""}</td><td>${c.status||""}</td><td>${c.overall_risk||""}</td><td><a href="/api/v1/campaigns/${c.id}/report.md">md</a> · <a href="/api/v1/campaigns/${c.id}/report.pdf">pdf</a></td></tr>`).join("");
  $("campaigns").innerHTML = `<table><tr><th>Id</th><th>Status</th><th>Risk</th><th>Report</th></tr>${rows || "<tr><td colspan=4>No campaigns in the data directory yet.</td></tr>"}</table>`;
  const metrics = await api("/api/v1/metrics");
  $("metrics").textContent = metrics.series.length ? metrics.series.map(s => `${s.campaign_id}: C${s.critical} H${s.high} M${s.medium}`).join(" · ") : "No posture data yet.";
  const brand = await api("/api/v1/branding");
  document.querySelector("#brand [name=org_name]").value = brand.org_name || "";
  document.querySelector("#brand [name=footer]").value = brand.footer || "";
  const sch = await api("/api/v1/scheduler");
  $("schedules").innerHTML = sch.schedules.map(s => `<p>${s.name} · ${s.target} · ${s.run_at} · ${s.enabled ? "on" : "off"}</p>`).join("");
}
$("logout").onclick = async () => { await api("/api/v1/auth/logout", { method:"POST" }); sessionStorage.removeItem("dm_token"); location.reload(); };
$("run").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); try { const row = await api("/api/v1/run", { method:"POST", body: JSON.stringify(Object.fromEntries(fd.entries())) }); $("runout").textContent = row.cli; } catch (err) { $("runout").textContent = err.message; } };
$("sched").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); await api("/api/v1/scheduler", { method:"POST", body: JSON.stringify(Object.fromEntries(fd.entries())) }); show(); };
$("brand").onsubmit = async (ev) => { ev.preventDefault(); const fd = new FormData(ev.target); await api("/api/v1/branding", { method:"PUT", body: JSON.stringify(Object.fromEntries(fd.entries())) }); };
boot();
</script>
</body>
</html>
"""
