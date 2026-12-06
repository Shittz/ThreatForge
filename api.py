import os
import secrets
from datetime import datetime
from typing import Literal, Optional
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from database import init_db, log_event

app = FastAPI(title="ThreatForge Ingestion API")
init_db()

class LoginEvent(BaseModel):
    ip_address: str
    username: str
    status: Literal["FAILED", "SUCCESS"]
    event_time: Optional[str] = None

@app.post("/api/v1/log-event")
def receive_login_event(event: LoginEvent, x_api_key: str = Header(...)):
    key = os.getenv("THREATFORGE_API_KEY", "")
    if not key or not secrets.compare_digest(x_api_key, key):
        raise HTTPException(status_code=401, detail="Invalid API Key")
    try:
        stamp = datetime.fromisoformat(event.event_time) if event.event_time else None
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid event time")
    log_event(event.ip_address, event.username, event.status, event_time=stamp)
    return {"status": "recorded", "ip": event.ip_address, "result": event.status}
