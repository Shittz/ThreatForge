# 🛡️ ThreatForge

### Brute Force Attack Detection and Alert System

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688)
![Streamlit](https://img.shields.io/badge/Streamlit-SOC-FF4B4B)
![SQLite](https://img.shields.io/badge/SQLite-storage-003B57)

ThreatForge is an educational cybersecurity project that demonstrates authentication monitoring, suspicious login detection and security alerts in a controlled local environment.

## Features

- FastAPI login portal with a local synthetic-event simulator
- Live SOC dashboard with automatic refresh
- Configurable failed-login thresholds and time windows
- Application-level IP blocking and alerts
- Authentication charts, event history and CSV export
- Password-strength assessment and downloadable security reports
- Optional authenticated event-ingestion API

## Project screenshots

The following screenshots show an earlier ThreatForge prototype (October 2026). The current release has a separate FastAPI login portal and a redesigned SOC dashboard.

### Brute-force detection dashboard

![ThreatForge prototype detection dashboard](screenshots/dashboard.png)

### Authentication analytics and event log

![ThreatForge prototype authentication analytics](screenshots/login%20lab.png)

### Security assessment report

![ThreatForge prototype security report](screenshots/reports.png)

## Architecture

```mermaid
flowchart LR
    A[Local login portal] --> B[SQLite event database]
    C[Optional ingestion API] --> B
    B --> D[Streamlit SOC dashboard]
    D --> E[Detection and alerts]
    E --> B
```

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/Shittz/ThreatForge.git
cd ThreatForge
python -m pip install -r requirements.txt
python run_all.py
```

| Interface | Local URL |
| --- | --- |
| Login portal | http://127.0.0.1:5000 |
| SOC dashboard | http://127.0.0.1:8501 |

The database is generated automatically. Press Ctrl+C to stop the launcher.

## Project structure

| File | Responsibility |
| --- | --- |
| app.py | SOC dashboard, analysis and reporting |
| website.py | Local authentication portal and simulation |
| database.py | Event storage and blocklist management |
| api.py | Optional event ingestion |
| run_all.py | Launches the portal and dashboard |
| requirements.txt | Python dependencies |

## Detection methodology

Authentication events are recorded in SQLite and grouped by source IP. The dashboard counts failed attempts within a configurable time window and flags repeated failures. The local portal also demonstrates application-level blocking. IP-origin labels are demonstration heuristics, not verified spoofing detection.

## Security and limitations

This is a local educational prototype, not a production authentication service or network firewall. The sample accounts, simulated password recovery and synthetic events are intended only for demonstrations. Never enter real credentials or expose the services publicly. The optional ingestion API requires a strong independently configured THREATFORGE_API_KEY. Use only on systems you own or have permission to assess.

## References

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [Python](https://docs.python.org/3/)
- [FastAPI](https://fastapi.tiangolo.com/)
- [Streamlit](https://docs.streamlit.io/)
- [Pandas](https://pandas.pydata.org/docs/)
- [SQLite](https://www.sqlite.org/docs.html)
- [Plotly](https://plotly.com/python/)

## Developer

**Rakshit Sharma**  
B.Tech Electronics and Communication Engineering  
Minor Degree in Cyber Security — MDC-CS-301  
Model Institute of Engineering and Technology, Jammu | 2026
