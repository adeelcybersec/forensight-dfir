# Lab and validation

All lab traffic is **generated offline** by `app/lab/synth.py`. It uses only RFC 1918 and RFC 5737
documentation addresses and is never sent on a network, so no isolated Docker network is needed.

```bash
python build_model.py              # trains + evaluates the model, writes models/model_card.json
python -m lab.generate_pcaps       # writes lab/pcaps/*.pcap + ground_truth.json (deterministic seeds)
python -m lab.run_validation       # scores every PCAP, writes lab/results/validation.{json,md}
python -m lab.update_docs          # copies the results into README.md and docs/MODEL_CARD.md
```

Scenarios: port scan, host sweep, SSH brute force (80 sessions), spoofed SYN flood (3,000 SYNs),
C2 beaconing to a fixture-listed IP, backdoor-port connection, inbound RDP from a public address.
Each is mixed with benign office-like background traffic from a different seed.

**Not done yet:** replaying real tools (nmap, hydra, hping3) in an isolated Docker network, and public
datasets. Both would give more realistic numbers and are on the roadmap.

## Screenshots
Start the stack with `FORENSIGHT_DEMO_MODE=true`, then run
`python -m lab.screenshots --password <admin password> [--channel msedge]`.
