import os
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

DB_PATH = Path("threatforge.db")
API_SECRET_KEY = os.getenv("THREATFORGE_API_KEY", "change-this-to-a-strong-secret-key")

app = FastAPI(title="ThreatForge Ingestion API")

class LoginEvent(BaseModel):
    ip_address: str
    username: str
    status: Literal["FAILED", "SUCCESS"]
    event_time: Optional[str] = None

def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn

def init_db():
    conn = get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_time TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            username TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

@app.post("/api/v1/log-event")
def receive_login_event(event: LoginEvent, x_api_key: str = Header(...)):
    if x_api_key != API_SECRET_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    timestamp = event.event_time or datetime.now().isoformat(timespec="seconds")

    conn = get_conn()
    conn.execute(
        "INSERT INTO login_events (event_time, ip_address, username, status) VALUES (?, ?, ?, ?)",
        (timestamp, event.ip_address, event.username, event.status)
    )
    conn.commit()
    conn.close()

    return {"status": "recorded", "ip": event.ip_address, "result": event.status}
