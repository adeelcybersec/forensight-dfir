# Architecture

| Layer | Module | Responsibility |
|---|---|---|
| Config | `app/core/config.py` | pydantic-settings, `FORENSIGHT_*` env vars, secret-key policy |
| Security | `app/core/security.py`, `app/api/deps.py` | PBKDF2 passwords, JWT, role checks, rate limiter |
| Storage | `app/db.py` | SQLAlchemy 2.0 models; hash-chained `custody_log` |
| Sources | `app/detection/sources.py` | PCAP (streaming), Suricata EVE, live Scapy capture → `NetEvent` |
| Detection | `app/detection/{correlation,sigma_engine,engine}.py` | windowed rules, Sigma evaluation, intel match, de-duplication |
| ML | `app/ml/{features,model}.py` | per-source window features, IsolationForest scoring |
| Services | `app/services/*` | pipeline, forensics, response gate, intel, notify, report, YARA, demo |
| API | `app/api/routes/*` | `/api/v1` REST endpoints |
| UI | `app/dashboard/Home.py` | Streamlit client of the API (no direct DB access) |
| Lab | `app/lab/synth.py`, `lab/*` | synthetic traffic, PCAP generation, validation, docs injection |

**Request flow for a PCAP upload:** bytes are size- and magic-checked → stored as evidence (SHA-256 + MD5,
`COLLECTED` custody entry) → parsed to `NetEvent`s → `analyze()` runs all engines → alerts stored →
an incident is opened if anything is high/critical → notifications → response gate (recommend / dry-run /
enforce) → `ANALYZED` custody entry.

**Design decisions:** the API is the only component that touches the DB, so the UI can be swapped out.
Detection is pure functions over `NetEvent` lists, which makes it testable without packets or root.
Thresholds use time windows so results do not depend on capture size. Custody uses a hash chain
instead of database permissions, so tampering can be detected even by someone with direct DB access.
