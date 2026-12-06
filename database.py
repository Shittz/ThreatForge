import sqlite3
from datetime import datetime
from pathlib import Path
import pandas as pd

DB_PATH = Path("threatforge.db")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                ip_type TEXT NOT NULL DEFAULT 'REAL',
                username TEXT NOT NULL,
                status TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip_address TEXT PRIMARY KEY,
                ip_type TEXT NOT NULL DEFAULT 'REAL',
                reason TEXT NOT NULL DEFAULT 'Brute-Force Velocity',
                blocked_at TEXT NOT NULL
            )
        """)
        ev_cols = [r[1] for r in conn.execute("PRAGMA table_info(login_events)").fetchall()]
        if "ip_type" not in ev_cols:
            conn.execute("ALTER TABLE login_events ADD COLUMN ip_type TEXT NOT NULL DEFAULT 'REAL'")

        bl_cols = [r[1] for r in conn.execute("PRAGMA table_info(blocked_ips)").fetchall()]
        if "ip_type" not in bl_cols:
            conn.execute("ALTER TABLE blocked_ips ADD COLUMN ip_type TEXT NOT NULL DEFAULT 'REAL'")
        if "reason" not in bl_cols:
            conn.execute("ALTER TABLE blocked_ips ADD COLUMN reason TEXT NOT NULL DEFAULT 'Brute-Force Velocity'")


def classify_ip_origin(ip_address: str, is_simulated: bool = False) -> str:
    if is_simulated:
        return "FAKE (SPOOFED)"
    return "REAL" if ip_address in {"127.0.0.1", "::1", "localhost"} or ip_address.startswith("192.168.") else "FAKE (SPOOFED)"


def log_event(ip_address: str, username: str, status: str, ip_type: str = "REAL", event_time: datetime = None) -> None:
    ts = (event_time or datetime.now()).isoformat(timespec="seconds")
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO login_events (event_time, ip_address, ip_type, username, status) VALUES (?, ?, ?, ?, ?)",
            (ts, ip_address, ip_type, username, status)
        )


def fetch_all_events() -> pd.DataFrame:
    with get_conn() as conn:
        df = pd.read_sql_query("SELECT * FROM login_events ORDER BY event_time DESC, id DESC", conn)
    if not df.empty:
        df["event_time"] = pd.to_datetime(df["event_time"])
    return df


def clear_all_events() -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM login_events")
        conn.execute("DELETE FROM blocked_ips")


def block_ip(ip_address: str, ip_type: str = "REAL", reason: str = "10+ fails within 15s") -> None:
    ts = datetime.now().isoformat(timespec="seconds")
    with get_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO blocked_ips (ip_address, ip_type, reason, blocked_at) VALUES (?, ?, ?, ?)",
            (ip_address, ip_type, reason, ts)
        )


def unblock_ip(ip_address: str) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip_address,))


def is_ip_blocked(ip_address: str) -> bool:
    with get_conn() as conn:
        return conn.execute("SELECT 1 FROM blocked_ips WHERE ip_address = ?", (ip_address,)).fetchone() is not None


def fetch_blocked_ips() -> pd.DataFrame:
    with get_conn() as conn:
        return pd.read_sql_query("SELECT * FROM blocked_ips ORDER BY blocked_at DESC", conn)
