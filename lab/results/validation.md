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
