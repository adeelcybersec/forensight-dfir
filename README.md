<div align="center">

# 🛡️ ForenSight DFIR

**A lightweight network forensics and mini-SOC platform: ingest PCAPs and Suricata logs, detect attacks with Sigma and correlation rules mapped to MITRE ATT&CK, and manage cases with a tamper-evident chain of custody.**

[![CI](https://github.com/adeelcybersec/forensight-dfir/actions/workflows/ci.yml/badge.svg)](https://github.com/adeelcybersec/forensight-dfir/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

</div>

> **Status:** student portfolio project (v1.0.0). It is tested and validated in a synthetic lab only;
> it has **not** been evaluated on production traffic. See [Measured results](#measured-results) and
> [Known limitations](#known-limitations).

## Screenshots

Captured from the running stack in demo mode with `python -m lab.screenshots` (synthetic data, bannered).

| Overview | Incidents |
|---|---|
| ![Overview](docs/assets/overview.png) | ![Incidents](docs/assets/incidents.png) |
| **Alerts** | **Evidence & custody** |
| ![Alerts](docs/assets/alerts.png) | ![Evidence](docs/assets/evidence.png) |

No animated GIF is included in this release.

## Features

| Area | What it does |
|---|---|
| **Ingest** | Offline PCAP/PCAPNG upload (Scapy, streaming), Suricata `eve.json` import, optional live capture |
| **Detection** | Per-minute correlation rules (port scan, host sweep, brute force, SYN flood/DDoS), real **Sigma** rules parsed by **pySigma**, threat-intel IP matching, optional IsolationForest anomaly scoring |
| **ATT&CK** | Every rule carries technique IDs; coverage heatmap and per-incident mapping |
| **Forensics** | SHA-256 + MD5 on ingest, read-only evidence store, **hash-chained append-only custody log**, integrity re-verification, ZIP export with manifest, optional **YARA** scan |
| **Cases** | Incidents with status, severity, assignee, notes, linked alerts and evidence |
| **Reports** | PDF incident report: cover, summary, timeline, IOCs, ATT&CK table, evidence hashes, custody status, recommendations |
| **Threat intel** | abuse.ch Feodo Tracker and Emerging Threats feeds with expiry; AbuseIPDB and AlienVault OTX lookups with caching, 429 handling and offline mode |
| **Response** | Firewall blocking **off by default**, dry-run mode, never blocks private/loopback/reserved ranges or allowlisted networks |
| **Alerting** | Optional Slack, generic webhook and SMTP e-mail connectors |
| **Security** | JWT auth with viewer/analyst/admin roles, no public sign-up, rate limiting, locked-down CORS, security headers, upload size and type checks |
| **Demo mode** | Clearly bannered synthetic dataset (RFC 5737 documentation IPs only) so the UI has content |

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        P[PCAP upload] --> N
        S[Suricata eve.json] --> N
        L[Live capture<br/>Scapy] --> N
    end
    N[Normaliser<br/>NetEvent] --> D{Detection engine}
    D --> C[Correlation rules<br/>windowed thresholds]
    D --> SG[Sigma rules<br/>pySigma]
    D --> TI[Threat-intel match]
    D --> ML[IsolationForest<br/>optional]
    TI -.feeds.-> F[(Feodo / ET / AbuseIPDB / OTX<br/>cached, TTL)]
    C & SG & TI & ML --> A[Alerts + ATT&CK IDs]
    A --> I[Incidents]
    A --> R[Response gate<br/>off / dry-run / enforce]
    A --> NT[Slack / webhook / e-mail]
    P & S --> E[(Evidence store<br/>SHA-256 + MD5)]
    E --> CC[(Hash-chained<br/>custody log)]
    I --> PDF[PDF report]
    API[FastAPI + JWT] --- A & I & E
    UI[Streamlit dashboard] --> API
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Detection coverage

| Rule | Engine | ATT&CK | Logic |
|---|---|---|---|
| Port scan | correlation | T1046 | ≥15 distinct ports SYN-probed on one host by one source within 60 s |
| Host sweep | correlation | T1018, T1046 | ≥15 hosts probed on one port within 60 s |
| Authentication brute force | correlation | T1110 | ≥10 new connections to an auth port (SSH, RDP, SMB…) within 60 s |
| SYN flood / Distributed SYN flood | correlation | T1498.001 | ≥200 SYNs to one service within 60 s (≥20 sources = distributed) |
| Traffic with known-malicious IP | intel | T1071 (best fit) | Source or destination on an unexpired feed entry |
| Connection to backdoor/RAT port | Sigma | T1571 | New TCP connection to 4444, 1337, 31337, 12345, 6667 |
| Default Tor ports | Sigma | T1090.003 | New TCP connection to 9001/9030/9050/9150 |
| Inbound RDP from public address | Sigma | T1021.001 | SYN to 3389 from a non-RFC 1918 source |
| SMB to external address | Sigma | T1021.002 | SYN to 445 on a non-RFC 1918 destination |
| Anomalous host behaviour | ML | – | IsolationForest score above the 99th percentile of the benign baseline |

All thresholds are configurable. Rule logic is explained in [docs/DETECTION.md](docs/DETECTION.md).

## Quick start

**Docker (recommended)**

```bash
cp .env.example .env      # set FORENSIGHT_SECRET_KEY and FORENSIGHT_BOOTSTRAP_ADMIN_PASSWORD
docker compose up --build
# Dashboard: http://localhost:8501   API docs: http://localhost:8000/docs
```

Set `FORENSIGHT_DEMO_MODE=true` in `.env` to load the synthetic demo dataset.

**Manual**

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.lock && pip install --no-deps -e .
python build_model.py                              # optional: builds models/iforest.joblib
cp .env.example .env                               # then edit it
uvicorn app.main:app --port 8000
streamlit run app/dashboard/Home.py                # second terminal
```

Live capture needs root (Linux) or Npcap + Administrator (Windows). PCAP analysis needs neither.

## Configuration

All settings are environment variables with the prefix `FORENSIGHT_`. See [`.env.example`](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | *(required in production)* | JWT signing key (≥32 chars) |
| `BOOTSTRAP_ADMIN_USER` / `_PASSWORD` | `admin` / *(unset)* | First admin, created only when no users exist |
| `DB_URL` | SQLite in `data/` | Any SQLAlchemy URL (PostgreSQL supported) |
| `CORS_ORIGINS` | `http://localhost:8501` | Comma-separated browser origins |
| `DEMO_MODE` | `false` | Load the labelled synthetic dataset |
| `WINDOW_SECONDS` | `60` | Correlation time window |
| `PORT_SCAN_THRESHOLD`, `BRUTE_FORCE_THRESHOLD`, `SYN_FLOOD_THRESHOLD`, … | 15, 10, 200 | Rule thresholds |
| `ML_ENABLED` | `true` | Use the anomaly model if `models/iforest.joblib` exists |
| `ACTIVE_RESPONSE_ENABLED` | `false` | Allow firewall actions at all |
| `ACTIVE_RESPONSE_DRY_RUN` | `true` | Log the command instead of running it |
| `RESPONSE_ALLOWLIST` | *(empty)* | Extra CIDRs that are never blocked |
| `INTEL_OFFLINE` | `false` | Disable all outbound intel calls |
| `ABUSEIPDB_API_KEY`, `OTX_API_KEY` | *(empty)* | Optional lookup providers |
| `SLACK_WEBHOOK_URL`, `GENERIC_WEBHOOK_URL`, `SMTP_*` | *(empty)* | Optional notifications |
| `NOTIFY_MIN_SEVERITY` | `high` | Lowest severity that triggers notifications |

## API overview

Interactive docs at `/docs` (disabled when `FORENSIGHT_ENV=production`). All routes are under `/api/v1`
and need a bearer token except `/health`.

| Method | Path | Role |
|---|---|---|
| POST | `/auth/login`, `/auth/token` | – |
| POST/GET | `/auth/users` | admin |
| POST | `/analysis/pcap`, `/analysis/suricata`, `/analysis/live` | analyst |
| GET | `/alerts`, `/stats/overview`, `/attack/coverage` | viewer |
| GET/POST/PATCH | `/incidents`, `/incidents/{id}`, `/incidents/{id}/notes` | viewer / analyst |
| GET | `/incidents/{id}/report.pdf` | viewer |
| GET/POST | `/evidence`, `/evidence/{id}/verify`, `/evidence/{id}/custody`, `/evidence/export`, `/evidence/{id}/yara` | viewer / analyst |
| GET | `/intel/lookup/{ip}`, `/intel/status` | viewer |
| POST | `/intel/refresh`, `/response/block` | admin |

## Testing

```bash
pip install -r requirements-dev.lock && pip install --no-deps -e .
pytest --cov=app          # 42 tests; packet capture and network calls are mocked
ruff check . && mypy app && bandit -c pyproject.toml -r app -ll
```

## Measured results

Produced by the lab harness: 7 crafted attack scenarios mixed with benign background traffic, plus one
benign-only capture. Reproduce with:

```bash
python build_model.py && python -m lab.generate_pcaps && python -m lab.run_validation
```

<!-- BEGIN validation.md (generated by lab/run_validation.py — do not edit by hand) -->
| Scenario | ATT&CK | Packets | Detected | Rule FPs | ML FPs |
|---|---|---:|:---:|---:|---:|
| benign | - | 10,901 | n/a | 0 | 1 |
| port_scan | T1046 | 8,775 | yes | 0 | 4 |
| host_sweep | T1018 | 6,718 | yes | 0 | 4 |
| ssh_brute_force | T1110 | 7,024 | yes | 0 | 2 |
| syn_flood | T1498.001 | 9,407 | yes | 0 | 4 |
| c2_beacon | T1071 | 5,757 | yes | 0 | 1 |
| backdoor_port | T1571 | 6,327 | yes | 0 | 4 |
| rdp_from_internet | T1021.001 | 6,541 | yes | 0 | 2 |

Scenarios detected: **7/7** · rule false positives: **0** · ML false positives: **22** · 61,450 packets · run 2026-12-15T16:01:52Z (ForenSight 1.0.0, Python 3.13.17)
<!-- END validation.md -->

**Anomaly model** (from `models/model_card.json`, held-out lab test set): see
[docs/MODEL_CARD.md](docs/MODEL_CARD.md). It is weak: it flags port scans and host sweeps but misses
low-volume attacks and spoofed floods. For that reason ML alerts are low or medium severity, and the
rule engines carry detection.

**What these numbers do not show.** The traffic is crafted by `app/lab/synth.py`, which was written
alongside the rules, so the scenarios are the cases the rules were designed for. These results show
the logic works as specified. They are not a measure of real-world detection rate or false-positive
rate. Replaying public captures (for example CIC-IDS2017) is on the roadmap.

## Known limitations

- Correlation works on packet metadata only; encrypted payloads are not inspected.
- The anomaly model is trained on synthetic traffic and performs poorly (see model card).
- Live capture analyses one bounded capture per request; there is no continuous sensor mode.
- Sigma support covers the modifiers used by the bundled rules (wildcards, contains/startswith/endswith,
  CIDR, regex, numbers, null). Correlation rules from the Sigma v2 spec are not implemented.
- Single-node design; SQLite by default.

## Roadmap

- Replay public PCAP datasets (CIC-IDS2017, Malware-Traffic-Analysis) and report the results
- Zeek `conn.log` ingest
- MISP export of incident IOCs
- Geo-IP map using a freely licensed database
- Volatility 3 memory triage hook

## Security and ethical use

Use ForenSight only on networks you own or are authorised to monitor. Capturing other people's traffic
without permission may be illegal. Lab attack traffic is generated offline using reserved documentation
addresses and never sent anywhere. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Acknowledgements

Built on these open-source projects (licences in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):
[FastAPI](https://fastapi.tiangolo.com), [SQLAlchemy](https://www.sqlalchemy.org),
[pySigma](https://github.com/SigmaHQ/pySigma), [Scapy](https://scapy.net),
[scikit-learn](https://scikit-learn.org), [ReportLab](https://www.reportlab.com),
[YARA](https://virustotal.github.io/yara/), [Streamlit](https://streamlit.io), [Plotly](https://plotly.com),
[PyJWT](https://pyjwt.readthedocs.io), [slowapi](https://github.com/laurentS/slowapi). Threat data from
[abuse.ch Feodo Tracker](https://feodotracker.abuse.ch), [Emerging Threats](https://rules.emergingthreats.net),
[AbuseIPDB](https://www.abuseipdb.com) and [AlienVault OTX](https://otx.alienvault.com).
Technique data from [MITRE ATT&CK®](https://attack.mitre.org).

## License

[MIT](LICENSE)

## Author

**Adeel Ahmad**, BS Cyber Security & Digital Forensics, The Islamia University of Bahawalpur.
