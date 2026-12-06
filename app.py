from datetime import datetime, timedelta
from pathlib import Path
import re
import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh
from database import init_db, fetch_all_events, clear_all_events, fetch_blocked_ips, unblock_ip, block_ip

try:
    import plotly.express as px
    HAS_PLOTLY = True
except ImportError:
    HAS_PLOTLY = False

st.set_page_config(page_title="ThreatForge // Security Operations", layout="wide", initial_sidebar_state="expanded")
@st.cache_resource
def initialize_database():
    init_db()
    return True

try:
    initialize_database()
except Exception:
    st.error("Database connection unavailable. Check the DATABASE_URL secret and Supabase project status.")
    if st.button("Retry connection"):
        st.rerun()
    st.stop()

st_autorefresh(interval=5000, key="threatforge_live_sync")


def inject_ui_styles():
    st.markdown("""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@500;600;700&family=Space+Grotesk:wght@600;700&display=swap');
        .stApp { background: #060913 radial-gradient(circle at 12% 0%, rgba(14,165,233,0.09) 0%, transparent 42%); color: #e2e8f0; font-family: 'Inter', sans-serif; }
        .block-container { padding-top: 1.2rem !important; padding-bottom: 1.5rem !important; max-width: 1480px; }
        h1, h2, h3, h4 { font-family: 'Space Grotesk', sans-serif !important; color: #f8fafc !important; }

        [data-testid="stSidebar"] { background-color: #070b16; border-right: 1px solid rgba(56,189,248,0.12); }
        [data-testid="stSidebar"] [role="radiogroup"] { gap: 4px; }
        [data-testid="stSidebar"] [role="radiogroup"] label > div:first-child { display: none !important; }
        [data-testid="stSidebar"] [role="radiogroup"] label { background: transparent !important; border: none !important; border-left: 3px solid transparent !important; border-radius: 0 8px 8px 0 !important; padding: 10px 14px !important; color: #94a3b8 !important; transition: 0.22s ease !important; }
        [data-testid="stSidebar"] [role="radiogroup"] label:hover { background: rgba(56,189,248,0.08) !important; color: #f8fafc !important; padding-left: 18px !important; }
        [data-testid="stSidebar"] [role="radiogroup"] label[data-checked="true"] { background: linear-gradient(90deg, rgba(14,165,233,0.18), transparent) !important; border-left: 3px solid #00e5ff !important; color: #ffffff !important; font-weight: 600 !important; }
        [data-testid="stSidebar"] .stButton > button { background: rgba(244,63,94,0.1) !important; color: #fda4af !important; border: 1px solid rgba(244,63,94,0.35) !important; border-radius: 8px !important; font-size: 0.8rem !important; }
        [data-testid="stSidebar"] .stButton > button:hover { background: #f43f5e !important; color: #fff !important; }

        @keyframes pulseLive { 0% { box-shadow: 0 0 0 0 rgba(16,185,129,0.65); } 70% { box-shadow: 0 0 0 8px transparent; } 100% { box-shadow: 0 0 0 0 transparent; } }
        @keyframes shimmerLine { 0% { background-position: -200% 0; } 100% { background-position: 200% 0; } }

        .tf-header { background: linear-gradient(135deg, #0b1324, #0f1b33); border: 1px solid rgba(56,189,248,0.22); border-radius: 12px; padding: 13px 22px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; position: relative; overflow: hidden; }
        .tf-header::before { content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: linear-gradient(90deg, transparent, #00e5ff, #38bdf8, transparent); background-size: 200% 100%; animation: shimmerLine 3.5s infinite linear; }
        .tf-brand { display: flex; align-items: center; gap: 12px; }
        .tf-title { font-family: 'Space Grotesk', sans-serif; font-size: 1.3rem; font-weight: 700; color: #fff; margin: 0; }
        .tf-sub { font-size: 0.78rem; color: #94a3b8; }
        .live-pill { display: flex; align-items: center; gap: 8px; background: rgba(16,185,129,0.12); border: 1px solid rgba(16,185,129,0.4); color: #34d399; padding: 6px 14px; border-radius: 999px; font-family: 'JetBrains Mono', monospace; font-size: 0.74rem; font-weight: 600; }
        .live-dot { width: 8px; height: 8px; border-radius: 50%; background: #10b981; animation: pulseLive 1.8s infinite; }

        [data-testid="stMetric"] { background: linear-gradient(180deg, #0d1629, #09101f); border: 1px solid rgba(56,189,248,0.16); border-radius: 10px; padding: 11px 15px; transition: 0.2s; }
        [data-testid="stMetric"]:hover { transform: translateY(-2px); border-color: #38bdf8; }
        [data-testid="stMetricLabel"] { color: #94a3b8 !important; font-size: 0.72rem !important; font-weight: 600 !important; text-transform: uppercase; letter-spacing: 0.05em; }
        [data-testid="stMetricValue"] { color: #f8fafc !important; font-family: 'Space Grotesk', sans-serif !important; font-size: 1.7rem !important; font-weight: 700 !important; }

        .notif-safe { background: rgba(16,185,129,0.1); border: 1px solid rgba(16,185,129,0.35); border-left: 4px solid #10b981; color: #6ee7b7; padding: 10px 14px; border-radius: 8px; font-size: 0.83rem; margin-bottom: 12px; }
        .panel-heading { font-family: 'Space Grotesk', sans-serif; font-size: 0.95rem; font-weight: 700; color: #f8fafc; margin-bottom: 4px; }
        .stButton > button, .stDownloadButton > button { background: linear-gradient(135deg, #0ea5e9, #0284c7); color: #fff; border: none; border-radius: 8px; font-size: 0.8rem; font-weight: 600; padding: 0.48rem 1rem; transition: 0.2s; }
        .stButton > button:hover, .stDownloadButton > button:hover { transform: translateY(-1px); filter: brightness(1.08); }
        .sb-status { font-family: 'JetBrains Mono', monospace; font-size: 0.72rem; color: #64748b; line-height: 1.65; padding: 6px 4px; }
        </style>
    """, unsafe_allow_html=True)


def analyze_ip_activity(df: pd.DataFrame, blocked_df: pd.DataFrame, threshold: int, window_sec: int) -> pd.DataFrame:
    cols = ["IP Address", "Origin", "IP Status", "Behavior", "Failed", "Blocked", "Passed", "Last Seen"]
    if df.empty:
        return pd.DataFrame(columns=cols)

    blocked_set = set(blocked_df["ip_address"]) if not blocked_df.empty else set()
    records = []

    for ip, ip_df in df.groupby("ip_address"):
        ip_df = ip_df.sort_values("event_time")
        fails = int((ip_df["status"] == "FAILED").sum())
        blks = int((ip_df["status"] == "BLOCKED").sum())
        passes = int((ip_df["status"] == "SUCCESS").sum())
        origin = ip_df["ip_type"].iloc[-1] if "ip_type" in ip_df.columns else "REAL"
        last_time = ip_df["event_time"].max().strftime("%H:%M:%S")

        failed_times = ip_df[ip_df["status"] == "FAILED"]["event_time"]
        max_burst = max(
            (len(failed_times[(failed_times >= t - timedelta(seconds=window_sec)) & (failed_times <= t)]) for t in failed_times),
            default=0
        )
        if max_burst >= threshold:
            if ip not in blocked_set:
                block_ip(ip, ip_type=origin, reason=f"{threshold}+ fails in {window_sec}s")
            blocked_set.add(ip)

        is_blocked = ip in blocked_set
        behavior = "BOT BRUTE-FORCE" if is_blocked else ("FORGOT PASSWORD PROMPT" if fails >= 5 else ("HUMAN RETRIES" if fails >= 2 else "NORMAL LOGIN"))
        records.append({"IP Address": ip, "Origin": origin, "IP Status": "BLOCKED" if is_blocked else "ACTIVE", "Behavior": behavior, "Failed": fails, "Blocked": blks, "Passed": passes, "Last Seen": last_time})

    res = pd.DataFrame(records, columns=cols)
    return res.sort_values(["IP Status", "Failed"], ascending=[False, False]) if not res.empty else res


def trigger_corner_toast(intel_df: pd.DataFrame):
    blocked_rows = intel_df[intel_df["IP Status"] == "BLOCKED"] if not intel_df.empty else pd.DataFrame()
    if blocked_rows.empty:
        st.session_state["last_toast_sig"] = ""
        return
    sig = "|".join(f"{r['IP Address']}:{r['Failed']}" for _, r in blocked_rows.iterrows())
    if st.session_state.get("last_toast_sig") != sig:
        st.session_state["last_toast_sig"] = sig
        latest = blocked_rows.iloc[0]
        st.toast(f"Brute-Force Blocked! {latest['Origin']} IP {latest['IP Address']} locked.", icon="🛡️")


def evaluate_password(password: str) -> tuple[int, list[str]]:
    if password.lower() in {"password", "123456", "12345678", "qwerty", "admin", "letmein"}:
        return 0, ["Avoid dictionary/common passwords."]
    score = 2 if len(password) >= 12 else (1 if len(password) >= 8 else 0)
    tips = [] if score == 2 else ["Use at least 12 characters."]
    for pat, tip in [(r"[A-Z]", "Add uppercase letters."), (r"[a-z]", "Add lowercase letters."), (r"\d", "Add numeric digits."), (r"[^A-Za-z0-9]", "Add special symbols.")]:
        score += 1 if re.search(pat, password) else 0
        if not re.search(pat, password):
            tips.append(tip)
    return score, tips


def build_chart(data: pd.DataFrame, x_col: str, x_label: str, chart_type: str, height: int, is_timeline: bool):
    colors = {"FAILED": "#f43f5e", "SUCCESS": "#10b981", "BLOCKED": "#f59e0b"}
    labels = {x_col: x_label, "Attempts": "Attempts", "status": "Status"}
    if chart_type == "Bar Chart":
        fig = px.bar(data, x=x_col, y="Attempts", color="status", barmode="group", color_discrete_map=colors, labels=labels)
    elif chart_type == "Scatter Plot":
        fig = px.scatter(data, x=x_col, y="Attempts", color="status", size="Attempts", size_max=20, color_discrete_map=colors, labels=labels)
    elif is_timeline:
        fig = px.area(data, x=x_col, y="Attempts", color="status", markers=True, color_discrete_map=colors, labels=labels)
    else:
        fig = px.line(data, x=x_col, y="Attempts", color="status", markers=True, color_discrete_map=colors, labels=labels)

    fig.update_layout(
        height=height, margin=dict(l=12, r=12, t=46, b=12),
        paper_bgcolor="rgba(13,22,41,0.85)", plot_bgcolor="rgba(6,9,19,0.6)",
        font=dict(family="Inter, sans-serif" if is_timeline else "JetBrains Mono, monospace", color="#cbd5e1", size=12 if is_timeline else 11),
        legend=dict(orientation="h", yanchor="bottom", y=1.04, xanchor="left", x=0, title=None, bgcolor="rgba(0,0,0,0)"),
        xaxis=dict(showgrid=is_timeline, gridcolor="rgba(56,189,248,0.08)", zeroline=False),
        yaxis=dict(showgrid=True, gridcolor="rgba(56,189,248,0.08)", zeroline=False),
        hovermode="x unified" if is_timeline else "closest", dragmode="pan"
    )
    return fig


def render_graph(df: pd.DataFrame, title: str, key_prefix: str, styles: list[str], is_timeline: bool, cfg: dict):
    c1, c2, c3 = st.columns([1.6, 1.0, 0.95])
    c1.markdown(f'<div class="panel-heading">{title}</div>', unsafe_allow_html=True)
    style = c2.selectbox("Style", styles, key=f"{key_prefix}_style", label_visibility="collapsed")
    size = c3.selectbox("Size", ["Compact", "Full Screen"], key=f"{key_prefix}_size", label_visibility="collapsed")
    grouped = (df.assign(bucket=df["event_time"].dt.floor("5s")).groupby(["bucket", "status"]) if is_timeline else df.groupby(["ip_address", "status"])).size().reset_index(name="Attempts")
    fig = build_chart(grouped, "bucket" if is_timeline else "ip_address", "Timestamp" if is_timeline else "Source IP", style, 450 if size == "Full Screen" else 285, is_timeline)
    st.plotly_chart(fig, width="stretch", config=cfg)


def render_graphs_section(df: pd.DataFrame):
    if not HAS_PLOTLY:
        st.bar_chart(df["status"].value_counts())
        return
    cfg = {"scrollZoom": True, "displayModeBar": True, "displaylogo": False, "modeBarButtonsToRemove": ["lasso2d", "select2d"]}
    full = st.session_state.get("g1_size") == "Full Screen" or st.session_state.get("g2_size") == "Full Screen"
    if full:
        render_graph(df, "Authentication Velocity", "g1", ["Line & Area", "Bar Chart", "Scatter Plot"], True, cfg)
        render_graph(df, "Attempts by Source IP", "g2", ["Bar Chart", "Line & Area", "Scatter Plot"], False, cfg)
    else:
        col1, col2 = st.columns([1.3, 1.0])
        with col1:
            render_graph(df, "Authentication Velocity", "g1", ["Line & Area", "Bar Chart", "Scatter Plot"], True, cfg)
        with col2:
            render_graph(df, "Attempts by Source IP", "g2", ["Bar Chart", "Line & Area", "Scatter Plot"], False, cfg)


def view_live_monitoring():
    df = fetch_all_events()
    blocked_df = fetch_blocked_ips()
    thresh, win_sec = st.session_state.get("thresh", 10), st.session_state.get("win_sec", 15)
    intel_df = analyze_ip_activity(df, blocked_df, thresh, win_sec)
    trigger_corner_toast(intel_df)

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Events", len(df))
    k2.metric("Failed Logins", int((df["status"] == "FAILED").sum()) if not df.empty else 0)
    k3.metric("Passed Logins", int((df["status"] == "SUCCESS").sum()) if not df.empty else 0)
    k4.metric("Real IPs Seen", int((intel_df["Origin"] == "REAL").sum()) if not intel_df.empty else 0)
    k5.metric("Blocked IPs", len(blocked_df))

    if not df.empty:
        render_graphs_section(df)
    else:
        st.info("Waiting for login events from ThreatForge Login (http://127.0.0.1:5000/login). Graphs will appear automatically.")

    col_left, col_right = st.columns([1.25, 1.0])
    with col_left:
        st.markdown('<div class="panel-heading">IP Velocity Blocker &amp; Real vs. Fake Origin</div>', unsafe_allow_html=True)
        r1, r2, r3 = st.columns([1.0, 1.0, 1.2])
        r1.slider("Attack Threshold", 5, 30, 10, key="thresh")
        r2.slider("Window (Sec)", 5, 60, 15, key="win_sec")
        filter_cat = r3.selectbox("Filter Origin / Status", ["All IPs", "BLOCKED", "REAL", "FAKE (SPOOFED)"])

        if not intel_df.empty:
            filtered = intel_df[intel_df["IP Status"] == "BLOCKED"] if filter_cat == "BLOCKED" else (intel_df[intel_df["Origin"] == filter_cat] if filter_cat in ("REAL", "FAKE (SPOOFED)") else intel_df)
            cell_map = {"BLOCKED": "color:#f43f5e;font-weight:800;", "FAKE (SPOOFED)": "color:#f59e0b;font-weight:700;", "REAL": "color:#10b981;font-weight:700;", "ACTIVE": "color:#10b981;font-weight:700;"}
            st.dataframe(filtered.style.map(lambda v: cell_map.get(v, ""), subset=["Origin", "IP Status"]), width="stretch", hide_index=True, height=195)
        else:
            st.markdown('<div class="notif-safe"><strong>Perimeter Nominal:</strong> Monitoring login velocity (10+ tries in 15s triggers auto-block).</div>', unsafe_allow_html=True)

        if not blocked_df.empty:
            st.markdown('<div class="panel-heading" style="margin-top:8px;">Blocked IPs</div>', unsafe_allow_html=True)
            for _, row in blocked_df.iterrows():
                b1, b2 = st.columns([3.2, 1.0])
                b1.caption(f"**{row['ip_address']}** [{row['ip_type']}] — {row['reason']}")
                if b2.button("Unblock", key=f"unblock_{row['ip_address']}", width="stretch"):
                    unblock_ip(row["ip_address"])
                    st.rerun()

    with col_right:
        st.markdown('<div class="panel-heading">Live Authentication Log</div>', unsafe_allow_html=True)
        if not df.empty:
            display = df[["id", "event_time", "ip_address", "ip_type", "username", "status"]].copy()
            display["event_time"] = display["event_time"].dt.strftime("%H:%M:%S")
            display = display.rename(columns={"id": "ID", "event_time": "Time", "ip_address": "IP Address", "ip_type": "Origin", "username": "User", "status": "Status"})
            st_colors = {"FAILED": "color:#f43f5e;font-weight:700;", "BLOCKED": "color:#f59e0b;font-weight:700;", "SUCCESS": "color:#10b981;font-weight:700;"}
            st.dataframe(display.style.map(lambda v: st_colors.get(v, ""), subset=["Status"]), width="stretch", height=245, hide_index=True)
            st.download_button("Download Event Log (CSV)", display.to_csv(index=False).encode("utf-8"), "threatforge_login_log.csv", "text/csv")
        else:
            st.caption("No login events recorded yet.")


def view_password_check():
    st.markdown('<div class="panel-heading">Password Strength Check</div>', unsafe_allow_html=True)
    pwd = st.text_input("Enter a test password", type="password")
    if pwd:
        score, tips = evaluate_password(pwd)
        (st.success if score >= 6 else st.warning if score >= 4 else st.error)(
            "Strong password: meets complexity requirements." if score >= 6 else "Moderate password: consider adding more complexity." if score >= 4 else "Weak password: high risk of brute-force compromise."
        )
        st.progress(min(score / 6, 1.0))
        for tip in tips:
            st.write(f"- {tip}")


def view_reports():
    st.markdown('<div class="panel-heading">Security Assessment Report</div>', unsafe_allow_html=True)
    df, blocked_df = fetch_all_events(), fetch_blocked_ips()
    report = "\n".join([
        "THREATFORGE SECURITY ASSESSMENT REPORT", "=" * 42,
        f"Generated:                  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Total Events Logged:        {len(df)}",
        f"Failed Logins:              {int((df['status'] == 'FAILED').sum()) if not df.empty else 0}",
        f"Passed Logins:              {int((df['status'] == 'SUCCESS').sum()) if not df.empty else 0}",
        f"Blocked Attempts:           {int((df['status'] == 'BLOCKED').sum()) if not df.empty else 0}",
        f"Currently Blocked IPs:      {len(blocked_df)}",
    ])
    st.code(report, language="text")
    st.download_button("Download Security Report (.TXT)", report, "threatforge_report.txt", "text/plain")


def main():
    inject_ui_styles()
    st.markdown("""
        <div class="tf-header">
            <div class="tf-brand">
                <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#00e5ff" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>
                <div><div class="tf-title">ThreatForge Security Suite</div><div class="tf-sub">Real-Time Velocity Detection, IP Rotation Defense &amp; Analytics</div></div>
            </div>
            <div class="live-pill"><span class="live-dot"></span><span>LIVE SYNC ACTIVE</span></div>
        </div>
    """, unsafe_allow_html=True)

    st.sidebar.markdown("#### THREATFORGE MENU")
    page = st.sidebar.radio("Navigation", ["Live Operations", "Password Check", "Security Reports"], label_visibility="collapsed")
    st.sidebar.markdown("---")
    if st.sidebar.button("Clear All Events", width="stretch"):
        clear_all_events()
        st.session_state["last_toast_sig"] = ""
        st.rerun()

    st.sidebar.markdown("---")
    st.sidebar.markdown(f'<div class="sb-status">STATUS: ONLINE<br/>SYNCED: {datetime.now().strftime("%H:%M:%S")}<br/><br/>LOGIN PORTAL:<br/>http://127.0.0.1:5000/login</div>', unsafe_allow_html=True)

    if page == "Live Operations":
        view_live_monitoring()
    elif page == "Password Check":
        view_password_check()
    else:
        view_reports()


if __name__ == "__main__":
    main()
