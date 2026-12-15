# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com), versioning: SemVer.

## [1.0.0] - 2026-12-15
### Security
- Removed committed `.env` (contained a live AbuseIPDB key; must be rotated), database, captured traffic and virtualenvs from the tree.
- Authentication on every endpoint with viewer/analyst/admin roles; removed public self-registration (anyone could register as admin).
- Active response validates IPs, refuses private/loopback/reserved and allowlisted ranges, is off by default and supports dry-run (previously accepted strings such as `any`).
- Replaced `python-jose` (known CVE) and `passlib` with PyJWT and stdlib PBKDF2; added rate limiting, CORS policy and security headers.
- Chain-of-custody log is hash-chained, so tampering through raw SQL is detectable.
### Added
- PCAP and Suricata eve.json ingest; Sigma rules parsed by pySigma; ATT&CK mapping and coverage view; host sweep and distributed flood rules.
- Evidence MD5 + SHA-256, export bundles, optional YARA scanning; incidents with notes and assignee; richer PDF report.
- Threat-intel expiry, AbuseIPDB/OTX lookups with caching and offline mode; Slack, webhook and e-mail connectors.
- Reproducible lab (`lab/`), model build with a model card, 42 tests, CI, Docker and compose.
- Dark Streamlit SOC dashboard with demo mode.
### Changed
- Detection thresholds are now per source per time window.
- ML model rebuilt on behavioural window features; the earlier claims of UNSW-NB15 training were inaccurate (the data was random numbers) and have been withdrawn.
