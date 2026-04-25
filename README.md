# ForenSight DFIR

Automated Digital Forensic Incident Response Platform  
**FastAPI · Streamlit · SQLite · IsolationForest ML**

---

## Quick Start

```bash
pip install -r requirements.txt
python start.py
```

| Service   | URL                         |
|-----------|-----------------------------|
| Dashboard | http://localhost:8501        |
| API       | http://127.0.0.1:8000        |
| API Docs  | http://127.0.0.1:8000/docs   |

> **Windows:** Packet capture requires [Npcap](https://npcap.com) to be installed.  
> **Linux/macOS:** Run with `sudo` or grant raw socket permission to Python.

---

## Manual Start (Two Terminals)

```bash
# Terminal 1 — FastAPI backend
uvicorn app.main:app --host 127.0.0.1 --port 8000

# Terminal 2 — Streamlit dashboard
streamlit run app/dashboard/streamlit_app.py --server.port 8501
```

---

## Configuration (.env)

| Variable | Default | Description |
|---|---|---|
| `PACKET_CAPTURE_INTERFACE` | `Wi-Fi` | Interface name — `Wi-Fi` / `Ethernet` on Windows, `eth0` / `wlan0` on Linux |
| `PACKET_CAPTURE_LIMIT` | `200` | Packets captured per detection cycle |
| `ML_THRESHOLD` | `0.60` | Anomaly score (0–1) above which ML events become alerts |
| `MONITOR_INTERVAL_SECONDS` | `15` | How often the realtime monitor runs |
| `ACTIVE_RESPONSE` | `false` | `true` = actually block IPs at the firewall (needs admin/root) |
| `SLACK_WEBHOOK_URL` | _(empty)_ | Slack webhook for HIGH/CRITICAL alert notifications |
| `THREAT_INTEL_REFRESH_HOURS` | `6` | Live feed refresh interval (0 = disable) |
| `ABUSEIPDB_API_KEY` | _(empty)_ | Free key from https://www.abuseipdb.com/register |
| `SECRET_KEY` | _(change me)_ | JWT signing key — set a strong random value in production |

---

## First Use Workflow

1. `python start.py`
2. Dashboard → **Actions** → **Start Detection Pipeline** (captures traffic, detects threats)
3. Dashboard → **Alerts** (review findings)
4. Dashboard → **Evidence** (inspect artifacts + SHA-256 integrity)
5. Dashboard → **Actions** → **Start Monitor** (continuous background detection)
6. Dashboard → **Threat Intelligence** (check live feed status)
7. Dashboard → **PDF Report** → **Generate and Download PDF**

---

## Replacing the ML Model

The bundled `app/ml/models/anomaly_model.pkl` is a pre-trained IsolationForest.
To swap in any open-source model (e.g. from Hugging Face or a custom train):

1. Train or download a scikit-learn compatible model that accepts the same feature columns:  
   `src_len`, `dst_len`, `protocol_id`, `has_ip`, `src_port`, `dst_port`
2. Save it with `joblib.dump(model, "app/ml/models/anomaly_model.pkl")`
3. Restart the server — it loads the model once at startup.

Feature extraction lives in `app/ml/feature_extractor.py` if you need to adjust columns.

---

## Live Threat Intelligence

On startup, a background thread pulls fresh IP blocklists from:

| Feed | Auth | What it contains |
|---|---|---|
| Emerging Threats compromised-ips.txt | None | Compromised hosts & attacker IPs |
| Feodo Tracker ipblocklist.txt | None | Active C2 botnet IPs |
| AbuseIPDB blacklist (top 10 000) | Free API key | Most-reported abusive IPs |

All IPs merge into `data/rules/sigma/threat_intel.yml`, which the detection engine
reads on every cycle. An offline cache at `data/threat_intel_cache.txt` preserves
the last-known list when feeds are unreachable.

---

## Project Structure

```
forensight/
├── start.py                         ← Single-command launcher
├── .env                             ← All configuration
├── requirements.txt
├── app/
│   ├── main.py                      ← FastAPI app + startup/shutdown lifecycle
│   ├── api/endpoints/
│   │   ├── auth.py                  ← POST /auth/login, /auth/register, GET /auth/me
│   │   ├── alerts.py                ← GET /alerts
│   │   ├── detect.py                ← GET /detect, monitor start/stop/status
│   │   ├── evidence.py              ← Evidence listing, integrity, custody, PDF report
│   │   ├── ml.py                    ← GET /ml/predict
│   │   ├── response.py              ← POST /response/block/{ip}, GET /response/blocklist
│   │   ├── sniffer.py               ← GET /sniff
│   │   └── threat_intel.py          ← GET /threat-intel/status, POST /threat-intel/refresh
│   ├── core/
│   │   ├── config.py                ← All settings (reads from .env)
│   │   └── security.py              ← JWT creation/verification, password hashing
│   ├── db/
│   │   ├── base.py                  ← SQLAlchemy declarative base
│   │   └── session.py               ← Engine + get_db() context manager
│   ├── models/
│   │   ├── alert.py                 ← Alert table
│   │   ├── chain_of_custody.py      ← Append-only audit table
│   │   ├── evidence.py              ← Evidence table
│   │   └── user.py                  ← User table
│   ├── ml/
│   │   ├── feature_extractor.py     ← Packet → feature vector
│   │   ├── predict.py               ← Model loaded once at startup; reload_model() for hot-swap
│   │   └── models/
│   │       └── anomaly_model.pkl    ← Pre-trained IsolationForest (swap to replace)
│   ├── services/
│   │   ├── alert_service.py         ← Save + query alerts
│   │   ├── blocklist.py             ← JSON-backed IP blocklist
│   │   ├── detection_engine.py      ← Brute-force, port-scan, flood, DDoS + ML passes
│   │   ├── firewall.py              ← OS firewall commands (netsh / iptables)
│   │   ├── forensics.py             ← Evidence collection, SHA-256 hashing, custody log
│   │   ├── notifier.py              ← Slack webhook notifications
│   │   ├── packet_sniffer.py        ← Scapy live capture + JSON packet log
│   │   ├── response_engine.py       ← Blocklist + firewall + Slack per alert
│   │   ├── rule_loader.py           ← Loads .yml rules from data/rules/sigma/
│   │   └── threat_intel.py          ← Live feed scheduler
│   ├── utils/
│   │   └── report.py                ← ReportLab PDF generator
│   └── dashboard/
│       └── streamlit_app.py         ← 9-page Streamlit dashboard
└── data/
    ├── logs/                        ← packets.json (rolling packet capture log)
    ├── evidence/                    ← Per-alert evidence folders + blocked_ips.json
    ├── reports/                     ← Generated PDF reports
    ├── rules/sigma/                 ← YAML detection rules + threat_intel.yml
    └── threat_intel_cache.txt       ← Offline feed cache
```

---

## API Endpoints Summary

| Method | Path | Description |
|---|---|---|
| POST | `/auth/register` | Create a user account |
| POST | `/auth/login` | Get a JWT token |
| GET | `/auth/me` | Current user info |
| GET | `/sniff` | Capture live packets |
| GET | `/detect` | Queue one detection run |
| GET | `/detect/status/{id}` | Poll detection task status |
| POST | `/detect/monitor/start` | Start background monitor |
| POST | `/detect/monitor/stop` | Stop background monitor |
| GET | `/detect/monitor/status` | Monitor state |
| GET | `/alerts` | List alerts (filter by severity/run_id) |
| GET | `/ml/predict` | Run anomaly prediction on live packets |
| POST | `/response/block/{ip}` | Manually block an IP |
| GET | `/response/blocklist` | View blocked IPs |
| GET | `/evidence` | List all evidence |
| GET | `/evidence/report/generate` | Download PDF report |
| GET | `/evidence/{id}/integrity` | SHA-256 integrity check |
| GET | `/evidence/{id}/custody` | Chain-of-custody log |
| GET | `/evidence/{id}/download` | Download evidence file |
| GET | `/threat-intel/status` | Feed scheduler status |
| POST | `/threat-intel/refresh` | Force immediate feed refresh |
