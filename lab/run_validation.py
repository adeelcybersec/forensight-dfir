"""Replay every lab PCAP through the detection engine and score it against ground truth.

    python -m lab.generate_pcaps && python build_model.py && python -m lab.run_validation

Writes lab/results/validation.json and lab/results/validation.md. The README's results
table is copied from validation.md; nothing in it is typed by hand.

Scoring:
  * detected          the expected rule fired on the expected attacker (or victim for
                      the spoofed DDoS, which has no single source)
  * false positives   any rule-based alert that does not belong to the scenario
  * ml alerts         reported separately: on attacker = corroborating, else = ML false positive
"""

from __future__ import annotations

import json
import platform
import time
from pathlib import Path

from app import __version__
from app.core.config import Settings
from app.detection.engine import analyze
from app.detection.sources import read_pcap
from app.lab.synth import INTEL_FIXTURE

LAB = Path(__file__).resolve().parent
PCAPS = LAB / "pcaps"
RESULTS = LAB / "results"


def _belongs(alert, sc) -> bool:
    return sc["attacker"] in (alert.src_ip, alert.dst_ip) or (
        sc["attacker"] is None and alert.dst_ip == sc["victim"]
    )


def main() -> None:
    settings = Settings(env="test", intel_offline=True, ml_enabled=True)
    truth = json.loads((PCAPS / "ground_truth.json").read_text())
    rows = []
    for sc in truth:
        t0 = time.perf_counter()
        events = read_pcap(PCAPS / sc["file"])
        alerts = analyze(events, settings, INTEL_FIXTURE)
        elapsed = time.perf_counter() - t0
        rule_alerts = [a for a in alerts if a.engine != "ml"]
        ml_alerts = [a for a in alerts if a.engine == "ml"]
        if sc["expected_rule"]:
            detected = any(
                a.rule_id == sc["expected_rule"] and _belongs(a, sc) for a in rule_alerts
            )
            fps = [a for a in rule_alerts if not _belongs(a, sc)]
            ml_on_attacker = (
                sum(a.src_ip == sc["attacker"] for a in ml_alerts) if sc["attacker"] else 0
            )
        else:
            detected, fps, ml_on_attacker = None, rule_alerts, 0
        rows.append(
            {
                "scenario": sc["name"],
                "file": sc["file"],
                "packets": len(events),
                "expected_rule": sc["expected_rule"],
                "techniques": sc["techniques"],
                "detected": detected,
                "rule_alerts": len(rule_alerts),
                "false_positives": len(fps),
                "false_positive_rules": sorted({a.rule_id for a in fps}),
                "ml_alerts_on_attacker": ml_on_attacker,
                "ml_false_positives": len(ml_alerts) - ml_on_attacker,
                "seconds": round(elapsed, 2),
            }
        )
        print(
            f"{sc['name']:<20} detected={detected!s:<5} fp={len(fps)} ml_fp={rows[-1]['ml_false_positives']}"
        )

    attacks = [r for r in rows if r["detected"] is not None]
    summary = {
        "forensight_version": __version__,
        "python": platform.python_version(),
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scenarios_detected": f"{sum(r['detected'] for r in attacks)}/{len(attacks)}",
        "rule_false_positives_total": sum(r["false_positives"] for r in rows),
        "ml_false_positives_total": sum(r["ml_false_positives"] for r in rows),
        "packets_total": sum(r["packets"] for r in rows),
        "results": rows,
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "validation.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    md = [
        "| Scenario | ATT&CK | Packets | Detected | Rule FPs | ML FPs |",
        "|---|---|---:|:---:|---:|---:|",
    ]
    for r in rows:
        det = "n/a" if r["detected"] is None else ("yes" if r["detected"] else "**no**")
        md.append(
            f"| {r['scenario']} | {', '.join(r['techniques']) or '-'} | {r['packets']:,} | {det} "
            f"| {r['false_positives']} | {r['ml_false_positives']} |"
        )
    md.append("")
    md.append(
        f"Scenarios detected: **{summary['scenarios_detected']}** · rule false positives: "
        f"**{summary['rule_false_positives_total']}** · ML false positives: "
        f"**{summary['ml_false_positives_total']}** · {summary['packets_total']:,} packets · "
        f"run {summary['run_at']} (ForenSight {__version__}, Python {summary['python']})"
    )
    (RESULTS / "validation.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("validation written to lab/results/")


if __name__ == "__main__":
    main()
