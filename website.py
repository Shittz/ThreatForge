import random, secrets
from datetime import datetime, timedelta
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from database import init_db, log_event, block_ip, unblock_ip, is_ip_blocked, fetch_all_events, classify_ip_origin

app = FastAPI(title="ThreatForge Login")
init_db()

USERS = {"admin": "AdminPass2026!", "student": "ThreatForge123!", "alex": "Welcome@2026"}
SESSIONS = {}
HUMAN_GRACE_TRIES = 5
BOT_BURST_THRESHOLD = 10
BOT_WINDOW_SECONDS = 15


def get_client_ip(request: Request) -> str:
    fwd = request.headers.get("X-Forwarded-For")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "127.0.0.1")


def get_consecutive_fails(ip: str) -> int:
    df = fetch_all_events()
    if df.empty:
        return 0
    fails = 0
    for status in df[df["ip_address"] == ip]["status"]:
        if status == "SUCCESS":
            break
        if status == "FAILED":
            fails += 1
    return fails


def evaluate_velocity_and_block(ip: str, ip_type: str) -> bool:
    df = fetch_all_events()
    if df.empty:
        return False
    ip_fails = df[(df["ip_address"] == ip) & (df["status"] == "FAILED")]
    if len(ip_fails) < BOT_BURST_THRESHOLD:
        return False
    elapsed = (ip_fails.iloc[0]["event_time"] - ip_fails.iloc[BOT_BURST_THRESHOLD - 1]["event_time"]).total_seconds()
    if elapsed <= BOT_WINDOW_SECONDS:
        block_ip(ip, ip_type=ip_type, reason=f"{BOT_BURST_THRESHOLD}+ fails in {int(elapsed)}s")
        return True
    return False


BASE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>__TITLE__</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600&family=Space+Grotesk:wght@600;700&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; }
        body { margin: 0; min-height: 100vh; color: #f8fafc; font-family: 'Inter', sans-serif; background: #060913 radial-gradient(circle at 50% 0%, rgba(14,165,233,0.14) 0%, transparent 50%); display: flex; flex-direction: column; justify-content: center; align-items: center; padding: 1.5rem; }
        @keyframes fadeSlideUp { from { opacity: 0; transform: translateY(16px); } to { opacity: 1; transform: translateY(0); } }
        @keyframes modalPop { from { opacity: 0; transform: scale(0.94) translateY(8px); } to { opacity: 1; transform: scale(1) translateY(0); } }
        @keyframes pulseDot { 0% { box-shadow: 0 0 0 0 rgba(244,63,94,0.7); } 70% { box-shadow: 0 0 0 7px transparent; } 100% { box-shadow: 0 0 0 0 transparent; } }
        @keyframes flashPrompt { 0%, 100% { box-shadow: 0 0 0 0 rgba(56,189,248,0.5); border-color: #38bdf8; } 50% { box-shadow: 0 0 18px 3px rgba(56,189,248,0.45); border-color: #f59e0b; } }

        .top-corner-bar { position: fixed; top: 20px; right: 24px; z-index: 50; }
        .sim-trigger-btn { display: inline-flex; align-items: center; gap: 9px; background: rgba(15,23,42,0.85); backdrop-filter: blur(10px); border: 1px solid rgba(244,63,94,0.45); color: #fda4af; padding: 9px 16px; border-radius: 999px; font-size: 0.82rem; font-weight: 600; cursor: pointer; box-shadow: 0 6px 20px rgba(0,0,0,0.4); transition: 0.22s; }
        .sim-trigger-btn:hover { background: rgba(244,63,94,0.18); border-color: #f43f5e; color: #fff; transform: translateY(-2px); }
        .sim-dot { width: 8px; height: 8px; border-radius: 50%; background: #f43f5e; animation: pulseDot 1.8s infinite; }

        .login-wrapper { width: 100%; max-width: 430px; animation: fadeSlideUp 0.5s ease-out; }
        .brand-header { text-align: center; margin-bottom: 1.4rem; }
        .brand-logo { display: inline-flex; align-items: center; justify-content: center; width: 48px; height: 48px; border-radius: 12px; background: linear-gradient(135deg, rgba(0,229,255,0.16), rgba(2,132,199,0.16)); border: 1px solid rgba(0,229,255,0.35); margin-bottom: 0.7rem; }
        .brand-name { font-family: 'Space Grotesk', sans-serif; font-size: 1.65rem; font-weight: 700; color: #fff; margin: 0; }
        .login-card { background: rgba(13,20,36,0.92); backdrop-filter: blur(16px); border: 1px solid rgba(148,163,184,0.14); border-radius: 16px; padding: 2.1rem 2rem; box-shadow: 0 24px 60px rgba(0,0,0,0.65); }
        .login-card h2 { margin: 0 0 0.3rem 0; font-family: 'Space Grotesk', sans-serif; font-size: 1.35rem; color: #f8fafc; }
        .login-subtitle { margin: 0 0 1.4rem 0; font-size: 0.88rem; color: #94a3b8; }

        .field { margin-bottom: 1.05rem; }
        .label-row { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.45rem; }
        .field label { display: block; font-size: 0.8rem; font-weight: 600; color: #cbd5e1; }
        .forgot-link { font-size: 0.78rem; font-weight: 600; color: #38bdf8; background: none; border: none; padding: 0; cursor: pointer; }
        .forgot-link:hover { color: #7dd3fc; text-decoration: underline; }
        .input-wrap { position: relative; }
        .field input[type="text"], .field input[type="password"], .field input[type="number"] { width: 100%; padding: 0.72rem 0.88rem; background: #070b14; border: 1px solid #1e293b; border-radius: 10px; color: #f8fafc; font-size: 0.9rem; transition: 0.2s; }
        .field input:focus { outline: none; border-color: #38bdf8; box-shadow: 0 0 0 3px rgba(56,189,248,0.15); }
        .field input:disabled { opacity: 0.45; cursor: not-allowed; }
        .toggle-eye { position: absolute; right: 12px; top: 50%; transform: translateY(-50%); background: none; border: none; color: #64748b; cursor: pointer; }
        .btn-signin { width: 100%; padding: 0.82rem; margin-top: 0.35rem; background: linear-gradient(135deg, #0ea5e9, #0284c7); color: #fff; border: none; border-radius: 10px; font-size: 0.95rem; font-weight: 600; cursor: pointer; transition: 0.2s; }
        .btn-signin:hover:not(:disabled) { transform: translateY(-1px); filter: brightness(1.06); }
        .btn-signin:disabled { background: #1e293b; color: #64748b; cursor: not-allowed; }

        .error-alert { background: rgba(244,63,94,0.14); border: 1px solid rgba(244,63,94,0.4); color: #fda4af; padding: 0.75rem 0.9rem; border-radius: 8px; font-size: 0.83rem; margin-bottom: 1.15rem; line-height: 1.45; }
        .success-alert { background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.45); color: #6ee7b7; padding: 0.75rem 0.9rem; border-radius: 8px; font-size: 0.83rem; margin-bottom: 1.15rem; line-height: 1.45; }
        .flash-forgot-box { background: rgba(56,189,248,0.14); border: 1.5px solid #38bdf8; color: #e0f2fe; padding: 0.85rem 0.95rem; border-radius: 10px; font-size: 0.84rem; margin-bottom: 1.15rem; line-height: 1.45; animation: flashPrompt 1.3s infinite; }
        .flash-btn { display: inline-block; margin-top: 7px; background: #0ea5e9; color: #fff; border: none; padding: 6px 12px; border-radius: 6px; font-size: 0.79rem; font-weight: 700; cursor: pointer; }

        .modal-backdrop { display: none; position: fixed; inset: 0; background: rgba(3,6,14,0.78); backdrop-filter: blur(8px); z-index: 100; justify-content: center; align-items: center; padding: 1rem; }
        .modal-backdrop.active { display: flex; }
        .modal-box { width: 100%; max-width: 460px; background: #0d1424; border: 1px solid rgba(244,63,94,0.35); border-radius: 16px; padding: 1.8rem; animation: modalPop 0.25s ease-out; }
        .modal-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.4rem; }
        .modal-head h3 { margin: 0; font-family: 'Space Grotesk', sans-serif; font-size: 1.2rem; color: #fff; }
        .close-modal { background: rgba(148,163,184,0.12); border: none; color: #94a3b8; width: 30px; height: 30px; border-radius: 8px; font-size: 1.1rem; cursor: pointer; }
        .modal-sub { font-size: 0.83rem; color: #94a3b8; margin: 0 0 1.15rem 0; line-height: 1.45; }
        .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
        .check-row { display: flex; align-items: center; gap: 9px; background: #070b14; border: 1px solid #1e293b; padding: 10px 12px; border-radius: 9px; margin-bottom: 1rem; font-size: 0.82rem; color: #cbd5e1; cursor: pointer; }
        .check-row input { width: 16px; height: 16px; accent-color: #f43f5e; cursor: pointer; }
        .summary-pill { background: #070b14; border: 1px solid #1e293b; border-radius: 8px; padding: 9px 12px; font-family: 'JetBrains Mono', monospace; font-size: 0.75rem; color: #38bdf8; margin-bottom: 1rem; text-align: center; }
        .btn-simulate { width: 100%; padding: 0.8rem; background: linear-gradient(135deg, #f43f5e, #e11d48); color: #fff; border: none; border-radius: 10px; font-size: 0.92rem; font-weight: 600; cursor: pointer; }
        .sim-feedback { margin-top: 0.9rem; font-family: 'JetBrains Mono', monospace; font-size: 0.75rem; color: #34d399; text-align: center; min-height: 18px; line-height: 1.4; }
    </style>
</head>
<body>__BODY__</body>
</html>"""


def render_page(title: str, body: str) -> str:
    return BASE_HTML.replace("__TITLE__", title).replace("__BODY__", body)


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return RedirectResponse(url="/dashboard" if SESSIONS.get(request.cookies.get("session_token")) else "/login", status_code=302)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = "", info: str = ""):
    ip = get_client_ip(request)
    blocked = is_ip_blocked(ip)
    fails = get_consecutive_fails(ip)

    if blocked:
        alert_html = f'<div class="error-alert"><strong>IP Blocked:</strong> Rapid brute-force velocity detected from <code>{ip}</code>. Further login attempts are blocked.<br/><button type="button" class="flash-btn" onclick="openModal(\'forgotModal\')">Use Forgot Password to Reset</button></div>'
        disabled = "disabled"
    elif info:
        alert_html = f'<div class="success-alert">{info}</div>'
        disabled = ""
    elif fails == HUMAN_GRACE_TRIES:
        alert_html = '<div class="flash-forgot-box"><strong>5 Failed Attempts Reached:</strong> Having trouble remembering your password? You can try <strong>Forgot Password</strong> now.<br/><button type="button" class="flash-btn" onclick="openModal(\'forgotModal\')">Forgot Password?</button></div>'
        disabled = ""
    elif error:
        alert_html = f'<div class="error-alert">{error}</div>'
        disabled = ""
    else:
        alert_html, disabled = "", ""

    body = """
    <div class="top-corner-bar">
        <button type="button" class="sim-trigger-btn" onclick="openModal('simModal'); updateSummary();">
            <span class="sim-dot"></span><span>Simulate Brute Force</span>
        </button>
    </div>

    <div class="login-wrapper">
        <div class="brand-header">
            <div class="brand-logo"><svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>
            <h1 class="brand-name">ThreatForge Login</h1>
        </div>
        <div class="login-card">
            <h2>Sign In</h2><p class="login-subtitle">Log in to your account</p>
            __ALERT__
            <form method="POST" action="/login">
                <div class="field"><label for="username">Username</label><input type="text" id="username" name="username" placeholder="Enter your username" required autocomplete="username" __DISABLED__ /></div>
                <div class="field">
                    <div class="label-row"><label for="password">Password</label><button type="button" class="forgot-link" onclick="openModal('forgotModal')">Forgot Password?</button></div>
                    <div class="input-wrap">
                        <input type="password" id="password" name="password" placeholder="Enter your password" required autocomplete="current-password" __DISABLED__ />
                        <button type="button" class="toggle-eye" onclick="togglePassword()"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>
                    </div>
                </div>
                <button type="submit" class="btn-signin" __DISABLED__>Sign In</button>
            </form>
        </div>
    </div>

    <div class="modal-backdrop" id="forgotModal" onclick="if(event.target.id==='forgotModal') closeModal('forgotModal')">
        <div class="modal-box" style="border-color: rgba(56,189,248,0.4);">
            <div class="modal-head"><h3>Forgot Password (Demo)</h3><button type="button" class="close-modal" onclick="closeModal('forgotModal')">&times;</button></div>
            <p class="modal-sub">Enter your username to simulate password recovery and reset your failed attempt counter.</p>
            <form id="forgotForm">
                <div class="field"><label>Username</label><input type="text" id="reset_user" value="admin" required /></div>
                <button type="submit" class="btn-signin">Send Recovery Link (Demo)</button>
                <div class="sim-feedback" id="forgotFeedback"></div>
            </form>
        </div>
    </div>

    <div class="modal-backdrop" id="simModal" onclick="if(event.target.id==='simModal') closeModal('simModal')">
        <div class="modal-box">
            <div class="modal-head"><h3>Simulate Brute-Force &amp; IP Rotation</h3><button type="button" class="close-modal" onclick="closeModal('simModal')">&times;</button></div>
            <p class="modal-sub">Simulates rapid attacks under 15s, successful logins, and automatic fake IP rotation if blocked.</p>
            <form id="simForm">
                <div class="grid-2">
                    <div class="field"><label>Target Username</label><input type="text" id="target_user" value="admin" required /></div>
                    <div class="field"><label>Starting Fake IP</label><input type="text" id="attacker_ip" value="198.51.100.14" required /></div>
                </div>
                <div class="grid-2">
                    <div class="field"><label>Brute-Force (Failed)</label><input type="number" id="failed_attempts" value="15" min="0" max="500" oninput="updateSummary()" required /></div>
                    <div class="field"><label>Successful Logins</label><input type="number" id="success_attempts" value="2" min="0" max="200" oninput="updateSummary()" required /></div>
                </div>
                <label class="check-row"><input type="checkbox" id="rotate_ips" checked /><span>Auto-switch to new fake IP whenever current IP gets blocked</span></label>
                <div class="summary-pill" id="attemptSummary">Total: 17 Attempts (15 Failed, 2 Successful)</div>
                <button type="submit" class="btn-simulate" id="simSubmitBtn">Launch Simulation</button>
                <div class="sim-feedback" id="simFeedback"></div>
            </form>
        </div>
    </div>

    <script>
        function togglePassword() { const inp = document.getElementById("password"); inp.type = inp.type === "password" ? "text" : "password"; }
        function openModal(id) { document.getElementById(id).classList.add("active"); }
        function closeModal(id) { document.getElementById(id).classList.remove("active"); }
        function updateSummary() {
            const f = parseInt(document.getElementById("failed_attempts").value || "0", 10);
            const s = parseInt(document.getElementById("success_attempts").value || "0", 10);
            document.getElementById("attemptSummary").textContent = `Total: ${f + s} Attempts (${f} Failed, ${s} Successful)`;
        }
        document.getElementById("forgotForm").addEventListener("submit", async function(e) {
            e.preventDefault();
            const res = await fetch("/api/forgot-password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: document.getElementById("reset_user").value }) });
            const data = await res.json();
            document.getElementById("forgotFeedback").textContent = data.message;
            setTimeout(() => window.location.href = "/login?info=Demo+Forgot+Password+completed.+You+may+try+signing+in+again.", 800);
        });
        document.getElementById("simForm").addEventListener("submit", async function(e) {
            e.preventDefault();
            const btn = document.getElementById("simSubmitBtn"), fb = document.getElementById("simFeedback");
            btn.disabled = true; btn.textContent = "Running Simulation...";
            try {
                const res = await fetch("/api/simulate-attack", {
                    method: "POST", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        target_user: document.getElementById("target_user").value,
                        attacker_ip: document.getElementById("attacker_ip").value,
                        failed_attempts: parseInt(document.getElementById("failed_attempts").value || "0", 10),
                        success_attempts: parseInt(document.getElementById("success_attempts").value || "0", 10),
                        rotate_ips: document.getElementById("rotate_ips").checked
                    })
                });
                const data = await res.json();
                fb.style.color = "#34d399"; fb.textContent = data.message;
            } catch { fb.style.color = "#fda4af"; fb.textContent = "Error running simulation."; }
            btn.disabled = false; btn.textContent = "Launch Simulation";
        });
    </script>""".replace("__ALERT__", alert_html).replace("__DISABLED__", disabled)
    return render_page("ThreatForge Login", body)


@app.post("/login")
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = get_client_ip(request)
    ip_type = classify_ip_origin(ip, is_simulated=False)

    if is_ip_blocked(ip):
        log_event(ip, username, "BLOCKED", ip_type=ip_type)
        return RedirectResponse(url="/login", status_code=302)

    if USERS.get(username) and secrets.compare_digest(password, USERS[username]):
        log_event(ip, username, "SUCCESS", ip_type=ip_type)
        token = secrets.token_hex(24)
        SESSIONS[token] = username
        res = RedirectResponse(url="/dashboard", status_code=302)
        res.set_cookie(key="session_token", value=token, httponly=True)
        return res

    log_event(ip, username, "FAILED", ip_type=ip_type)
    fails = get_consecutive_fails(ip)

    if evaluate_velocity_and_block(ip, ip_type):
        log_event(ip, username, "BLOCKED", ip_type=ip_type)
        return RedirectResponse(url="/login", status_code=302)

    if fails == HUMAN_GRACE_TRIES:
        return RedirectResponse(url="/login", status_code=302)

    return RedirectResponse(url=f"/login?error=Invalid+username+or+password+(Attempt+{fails})", status_code=302)


@app.post("/api/forgot-password")
async def api_forgot_password(request: Request):
    data = await request.json()
    user = str(data.get("username", "admin")).strip() or "admin"
    ip = get_client_ip(request)
    unblock_ip(ip)
    log_event(ip, user, "SUCCESS", ip_type=classify_ip_origin(ip, False))
    return JSONResponse({"status": "ok", "message": f"Password recovery simulated for '{user}'."})


@app.post("/api/simulate-attack")
async def api_simulate_attack(request: Request):
    data = await request.json()
    user = str(data.get("target_user", "admin")).strip() or "admin"
    current_ip = str(data.get("attacker_ip", "198.51.100.14")).strip() or "198.51.100.14"
    fails = max(0, int(data.get("failed_attempts", 15)))
    successes = max(0, int(data.get("success_attempts", 2)))
    rotate_ips = bool(data.get("rotate_ips", True))

    now = datetime.now()
    used_ips, blocked_ips_list = [], []
    fails_on_ip = 0

    for i in range(fails):
        if current_ip not in used_ips:
            used_ips.append(current_ip)
        ip_type = classify_ip_origin(current_ip, is_simulated=True)
        ev_time = now - timedelta(milliseconds=(fails - i) * 500)
        log_event(current_ip, user, "FAILED", ip_type=ip_type, event_time=ev_time)
        fails_on_ip += 1

        if fails_on_ip >= BOT_BURST_THRESHOLD:
            block_ip(current_ip, ip_type=ip_type, reason=f"{BOT_BURST_THRESHOLD} rapid fails in 5s")
            log_event(current_ip, user, "BLOCKED", ip_type=ip_type, event_time=ev_time)
            if current_ip not in blocked_ips_list:
                blocked_ips_list.append(current_ip)
            if rotate_ips and i < fails - 1:
                current_ip = f"10.0.{random.randint(10, 250)}.{random.randint(2, 254)}"
                fails_on_ip = 0

    # Log successful login attempts (use an active non-blocked fake IP)
    ok_ip = current_ip if not is_ip_blocked(current_ip) else f"172.16.{random.randint(1, 254)}.{random.randint(2, 254)}"
    if ok_ip not in used_ips:
        used_ips.append(ok_ip)
    for j in range(successes):
        log_event(ok_ip, user, "SUCCESS", ip_type="FAKE (SPOOFED)", event_time=now + timedelta(milliseconds=j * 300))

    return JSONResponse({
        "status": "ok",
        "message": f"Sent {fails} Failed & {successes} Passed across {len(used_ips)} Fake IP(s) ({len(blocked_ips_list)} blocked)."
    })


@app.get("/dashboard", response_class=HTMLResponse)
def member_dashboard(request: Request):
    username = SESSIONS.get(request.cookies.get("session_token"))
    if not username:
        return RedirectResponse(url="/login", status_code=302)
    body = f'<div class="login-wrapper"><div class="brand-header"><h1 class="brand-name">ThreatForge</h1></div><div class="login-card" style="text-align:center;"><h2>Welcome, {username}</h2><p class="login-subtitle">You are signed in to your account. Your login activity has been recorded.</p><form method="POST" action="/logout"><button type="submit" class="btn-signin">Sign Out</button></form></div></div>'
    return render_page("ThreatForge Account", body)


@app.post("/logout")
def logout(request: Request):
    SESSIONS.pop(request.cookies.get("session_token"), None)
    res = RedirectResponse(url="/login", status_code=302)
    res.delete_cookie("session_token")
    return res
