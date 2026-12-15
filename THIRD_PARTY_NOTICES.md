# Third-party notices

ForenSight uses these projects as unmodified dependencies (installed by pip, not vendored). No
third-party source code is copied into this repository. All bundled Sigma and YARA rules were written for
this project and are MIT-licensed.

| Project | License |
|---|---|
| FastAPI, Starlette, Pydantic, pydantic-settings | MIT |
| Uvicorn, httpx | BSD-3-Clause |
| SQLAlchemy | MIT |
| PyJWT | MIT |
| slowapi | MIT |
| python-multipart | Apache-2.0 |
| pySigma | LGPL-2.1 (used as an unmodified library) |
| Scapy | GPL-2.0-only (used as an unmodified library; see note) |
| NumPy, scikit-learn, joblib, pandas | BSD-3-Clause |
| ReportLab | BSD-3-Clause |
| PyYAML | MIT |
| yara-python (optional) | Apache-2.0 |
| Streamlit | Apache-2.0 |
| Plotly | MIT |

**Note on Scapy (GPL-2.0):** ForenSight imports Scapy at runtime. If you distribute a combined work
(for example a Docker image), GPL-2.0 obligations apply to that distribution; the ForenSight source
itself remains MIT.

**Data sources:** MITRE ATT&CK® technique names are © The MITRE Corporation, used under the ATT&CK
Terms of Use. Threat feeds (abuse.ch, Emerging Threats, AbuseIPDB, AlienVault OTX) are fetched at runtime
under their own terms and are not redistributed in this repository.
