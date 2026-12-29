"""The Botflow Companion window UI — a single self-contained HTML page served by
the engine at GET / on 127.0.0.1:17321 and rendered in a pywebview window (and
usable in any browser). Vanilla JS talks to the engine's existing loopback API:
  GET  /botflow/v1/health        GET /botflow/v1/devices
  POST /botflow/v1/auth/login    POST /botflow/v1/auth/2fa    POST /botflow/v1/auth/logout
  POST /botflow/v1/devmode/enable
"""

# Single source of truth for the page. Kept inline (no build step, no assets to
# bundle). Dark theme tuned to read as a sibling of the macOS companion.
_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Botflow Companion</title>
<style>
  /* Botflow sand palette (mirrors the web app's globals.css tokens). */
  :root{
    --bg:#fefefe; --surface:#fcfbf8; --elevated:#f8f4ed; --soft:#e7dfd2;
    --border:#eceae4; --fg:#2f2f31; --muted:#3f3f46; --accent:#1d52f1;
    --accent-fg:#ffffff; --green:#1f8f5f; --orange:#b06f17; --red:#c2402f;
  }
  @media (prefers-color-scheme: dark){
    :root{
      --bg:#1d1a16; --surface:#23201b; --elevated:#2b2722; --soft:#2a251f;
      --border:#3a342e; --fg:#ede6db; --muted:#b8ada1; --accent:#d8826a;
      --accent-fg:#1b1713; --green:#5fcf97; --orange:#e7a13d; --red:#ef8a78;
    }
  }
  *{box-sizing:border-box}
  html,body{margin:0;height:100%}
  body{
    background:var(--bg); color:var(--fg);
    font:14px/1.45 -apple-system,Segoe UI,Roboto,system-ui,sans-serif;
    -webkit-user-select:none; user-select:none;
  }
  .wrap{max-width:520px;margin:0 auto;padding:18px 18px 26px}
  header{display:flex;align-items:center;gap:11px;margin-bottom:6px}
  .logo{width:34px;height:34px;border-radius:9px;background:var(--elevated);
    display:grid;place-items:center;border:1px solid var(--soft);font-size:18px}
  h1{font-size:15px;margin:0;font-weight:650;letter-spacing:.2px}
  .sub{color:var(--muted);font-size:12px;margin-top:1px}
  .badge{margin-left:auto;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;
    border:1px solid var(--border);color:var(--muted)}
  .badge.free{color:var(--orange);border-color:color-mix(in srgb,var(--orange) 35%,transparent);background:color-mix(in srgb,var(--orange) 12%,transparent)}
  .badge.paid{color:var(--green);border-color:color-mix(in srgb,var(--green) 35%,transparent);background:color-mix(in srgb,var(--green) 12%,transparent)}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:13px;
    padding:14px;margin-top:13px}
  .card h2{font-size:12px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);
    margin:0 0 10px;font-weight:650}
  label{display:block;font-size:12px;color:var(--muted);margin:9px 0 4px}
  input{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:9px;
    color:var(--fg);padding:10px 11px;font-size:14px;outline:none}
  input:focus{border-color:var(--accent)}
  button{font:inherit;font-weight:600;border-radius:9px;border:1px solid var(--border);
    background:var(--elevated);color:var(--fg);padding:10px 14px;cursor:pointer;transition:.12s}
  button:hover{border-color:#3a3f4e}
  button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-fg);width:100%;margin-top:13px}
  button.primary:hover{filter:brightness(1.06)}
  button.ghost{background:transparent;padding:7px 11px;font-size:13px}
  button:disabled{opacity:.55;cursor:default}
  .row{display:flex;align-items:center;gap:10px}
  .dev{display:flex;align-items:center;gap:11px;padding:11px;border:1px solid var(--border);
    border-radius:11px;background:var(--elevated);margin-top:9px}
  .dev .ic{font-size:22px}
  .dev .nm{font-weight:600}
  .dev .meta{color:var(--muted);font-size:12px}
  .pill{margin-left:auto;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px}
  .pill.ok{color:var(--green);background:color-mix(in srgb,var(--green) 14%,transparent)}
  .pill.warn{color:var(--orange);background:color-mix(in srgb,var(--orange) 14%,transparent)}
  .pill.off{color:var(--muted);background:var(--soft)}
  .muted{color:var(--muted)}
  .err{color:var(--red);font-size:12.5px;margin-top:9px;min-height:1px}
  .hint{color:var(--muted);font-size:12px;margin-top:8px}
  .steps{margin:8px 0 0;padding-left:18px;color:var(--muted);font-size:12.5px}
  .steps li{margin:3px 0}
  .spin{display:inline-block;width:13px;height:13px;border:2px solid var(--border);
    border-top-color:var(--accent);border-radius:50%;animation:s .7s linear infinite;vertical-align:-2px}
  @keyframes s{to{transform:rotate(360deg)}}
  .hidden{display:none!important}
  .setup{font-size:12.5px;color:var(--orange);margin-top:8px}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="logo">📱</div>
    <div>
      <h1>Botflow Companion</h1>
      <div class="sub" id="sub">Connecting…</div>
    </div>
    <span class="badge hidden" id="acctBadge"></span>
  </header>

  <!-- setup warning (tooling missing) -->
  <div class="setup hidden" id="setup"></div>

  <!-- SIGNED-OUT: Apple ID sign-in -->
  <div class="card hidden" id="authCard">
    <h2>Sign in with Apple ID</h2>
    <div id="loginStep">
      <label>Apple ID</label>
      <input id="appleId" type="email" placeholder="you@icloud.com" autocomplete="username" />
      <label>Password</label>
      <input id="password" type="password" placeholder="••••••••" autocomplete="current-password" />
      <button class="primary" id="loginBtn">Sign in</button>
      <div class="hint">A free Apple ID works. Credentials go only to this app on your PC.</div>
    </div>
    <div id="twofaStep" class="hidden">
      <label>Two-factor code</label>
      <input id="code" inputmode="numeric" placeholder="123456" autocomplete="one-time-code" />
      <button class="primary" id="codeBtn">Verify</button>
      <button class="ghost" id="restartBtn" style="margin-top:8px">No code? Start over</button>
    </div>
    <div class="err" id="authErr"></div>
  </div>

  <!-- SIGNED-IN: account -->
  <div class="card hidden" id="acctCard">
    <h2>Apple account</h2>
    <div class="row">
      <div>
        <div id="acctEmail" style="font-weight:600"></div>
        <div class="meta muted" id="acctTeam"></div>
      </div>
      <button class="ghost" id="logoutBtn" style="margin-left:auto">Sign out</button>
    </div>
    <div class="hint" id="acctNote"></div>
  </div>

  <!-- Apple has no room for our certificate: the user picks one to replace -->
  <div class="card hidden" id="certCard">
    <h2>Choose a certificate to replace</h2>
    <div class="hint" style="margin-top:0">Your Apple account has reached its limit of development
      certificates. Replacing one can stop apps that were installed with it from opening until
      they are installed again. Apps on the App Store or TestFlight are not affected.</div>
    <div id="certList"></div>
    <div class="err" id="certErr"></div>
  </div>
  <div class="card hidden" id="certDone">Certificate removed. Go back to Botflow and install again.</div>

  <!-- Devices -->
  <div class="card" id="devCard">
    <h2>iPhone</h2>
    <div id="devList"><div class="muted">Looking for a device…</div></div>
  </div>
</div>

<script>
const API = "/botflow/v1";
const $ = s => document.querySelector(s);
async function api(path, opts){ const r = await fetch(API+path, opts); return r.json().catch(()=>({})); }
async function post(path, body){ return api(path, {method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(body||{})}); }

let state = { loggedIn:false, tooling:true };

function show(el, on){ el.classList.toggle("hidden", !on); }

async function refresh(){
  let h;
  try { h = await api("/health"); } catch(e){ $("#sub").textContent="Companion not running"; return; }
  state.loggedIn = !!h.loggedIn; state.tooling = !!h.toolingReady;
  $("#sub").textContent = h.platform ? ("Running on "+h.platform) : "Running";

  // setup hint (missing driver/tools)
  if(!h.toolingReady && h.setupHint){ $("#setup").textContent = "⚠ "+h.setupHint; show($("#setup"),true); }
  else show($("#setup"),false);

  // account badge
  const b = $("#acctBadge");
  if(h.accountType){ b.textContent = h.accountType==="free"?"Free account":"Paid account";
    b.className = "badge "+h.accountType; show(b,true); } else show(b,false);

  show($("#authCard"), !state.loggedIn);
  show($("#acctCard"), state.loggedIn);
  if(state.loggedIn){
    $("#acctEmail").textContent = h.appleId||"";
    $("#acctTeam").textContent = h.team ? ("Team · "+h.team) : "";
    $("#acctNote").textContent = h.accountType==="free"
      ? "Free account: apps open for 7 days, then you install them again from Botflow. You can keep up to 3 installed at once."
      : "";
  }
  renderCertificates(h.certificateLimit);
  refreshDevices();
}

let certKey = null;
function renderCertificates(limit){
  show($("#certCard"), !!limit);
  if(limit) show($("#certDone"), false);
  // Redraw only when the list changes, so a button is not replaced mid-click.
  const key = limit ? JSON.stringify(limit) : null;
  if(key===certKey) return;
  certKey = key;
  $("#certErr").textContent = "";
  const list = $("#certList"); list.textContent = "";
  for(const c of (limit ? limit.certificates : [])){
    const row = document.createElement("div"); row.className = "dev";
    const text = document.createElement("div");
    const name = document.createElement("div"); name.className = "nm"; name.textContent = c.name;
    const meta = document.createElement("div"); meta.className = "meta";
    meta.textContent = [c.machineName && "Made on: "+c.machineName, c.expires && "Expires "+c.expires, "Serial …"+c.serialNumber.slice(-6)].filter(Boolean).join(" · ");
    text.append(name, meta);
    const btn = document.createElement("button"); btn.className = "ghost"; btn.style.marginLeft = "auto";
    btn.textContent = "Replace";
    btn.onclick = async ()=>{
      if(btn.dataset.sure!=="1"){ btn.dataset.sure="1"; btn.textContent="Confirm replace"; return; }
      btn.disabled = true; btn.textContent = "Replacing…";
      let r; try { r = await post("/certificates/replace", {serialNumber:c.serialNumber}); } catch(e){ r = {}; }
      if(r.ok){ await refresh(); show($("#certDone"), true); }
      else { $("#certErr").textContent = r.error||"Could not replace it. Try again."; btn.disabled=false; btn.dataset.sure=""; btn.textContent="Replace"; }
    };
    row.append(text, btn); list.append(row);
  }
}

async function refreshDevices(){
  let d; try { d = await api("/devices"); } catch(e){ return; }
  const list = $("#devList");
  const devs = (d&&d.devices)||[];
  if(!devs.length){ list.innerHTML = '<div class="muted">Plug in your iPhone with a cable, unlock it, and tap “Trust”.</div>'; return; }
  // Names come from the device, so they are only ever set as text.
  list.textContent = "";
  for(const dev of devs){
    const row = el("div", "dev"), text = el("div");
    const transport = dev.transport==="localNetwork"?"Wi-Fi":dev.transport==="wired"?"USB":"";
    text.append(el("div", "nm", dev.name||"iPhone"),
      el("div", "meta", "iOS "+(dev.osVersion||"?")+(transport?" · "+transport:"")));
    const dm = dev.developerMode;
    row.append(el("div", "ic", "📱"), text,
      dm==="enabled" ? el("span", "pill ok", "Developer Mode on")
      : dm==="disabled" ? el("span", "pill warn", "Developer Mode off")
      : el("span", "pill off", dm||"checking"));
    list.append(row);
    if(dm==="disabled"){
      const steps = el("ol", "steps");
      steps.append(el("li", "", "Click Enable Developer Mode below."),
        el("li", "", "On your iPhone: Settings → Privacy & Security → Developer Mode → turn on."),
        el("li", "", "Restart iPhone, then confirm."));
      const btn = el("button", "ghost", "Enable Developer Mode");
      btn.style.marginTop = "8px"; btn.onclick = ()=>enableDevMode(dev.id, btn);
      list.append(steps, btn);
    }
  }
}

function el(tag, cls, text){
  const e = document.createElement(tag);
  if(cls) e.className = cls;
  if(text!==undefined) e.textContent = text;
  return e;
}

async function enableDevMode(id, btn){
  btn.disabled=true; btn.innerHTML='<span class="spin"></span> Enabling…';
  const r = await post("/devmode/enable", {deviceId:id});
  btn.disabled=false;
  btn.textContent = r.ok ? "Requested — confirm on iPhone & reboot" : ("Failed: "+(r.error||"unknown"));
  setTimeout(refreshDevices, 1500);
}

$("#loginBtn").onclick = async ()=>{
  const btn=$("#loginBtn"); $("#authErr").textContent="";
  const appleId=$("#appleId").value.trim(), password=$("#password").value;
  if(!appleId||!password){ $("#authErr").textContent="Enter your Apple ID and password."; return; }
  btn.disabled=true; btn.innerHTML='<span class="spin"></span> Signing in…';
  const r = await post("/auth/login", {appleId, password});
  btn.disabled=false; btn.textContent="Sign in";
  if(r.needs2fa){ show($("#loginStep"),false); show($("#twofaStep"),true);
    $("#authErr").textContent="Enter the code sent to your "+(r.type==="sms"?"phone":"trusted device")+"."; $("#code").focus(); }
  else if(r.ok){ refresh(); }
  else { $("#authErr").textContent = r.error || "Sign-in failed."; }
};

$("#codeBtn").onclick = async ()=>{
  const btn=$("#codeBtn"); $("#authErr").textContent="";
  const code=$("#code").value.trim();
  if(!code){ $("#authErr").textContent="Enter the code."; return; }
  btn.disabled=true; btn.innerHTML='<span class="spin"></span> Verifying…';
  const r = await post("/auth/2fa", {code});
  btn.disabled=false; btn.textContent="Verify";
  if(r.ok){ show($("#twofaStep"),false); show($("#loginStep"),true); refresh(); }
  else { $("#authErr").textContent = r.error || "Invalid code."; }
};

$("#restartBtn").onclick = ()=>{
  show($("#twofaStep"),false); show($("#loginStep"),true);
  $("#code").value=""; $("#authErr").textContent="Sign in again to get a new code.";
};

$("#logoutBtn").onclick = async ()=>{ await post("/auth/logout",{}); refresh(); };

refresh();
setInterval(refresh, 4000);
</script>
</body>
</html>"""


def get_html():
    return _HTML
