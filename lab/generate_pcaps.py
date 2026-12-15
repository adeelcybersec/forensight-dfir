"""Write the lab PCAPs and their ground truth.

    python -m lab.generate_pcaps          # -> lab/pcaps/*.pcap + lab/pcaps/ground_truth.json

Each attack PCAP contains the attack mixed with benign background from a different seed,
so detections are tested against realistic noise, not in isolation.
"""

from __future__ import annotations

import json
from pathlib import Path

from scapy.utils import wrpcap

from app.lab import synth

OUT = Path(__file__).resolve().parent / "pcaps"
BASE = 1_700_000_000.0  # fixed epoch so files are byte-for-byte reproducible


def main() -> None:
    OUT.mkdir(exist_ok=True)
    truth = []
    bg = synth.benign(seed=1, start=BASE, duration=1800, clients=40)
    wrpcap(str(OUT / "benign.pcap"), sorted(bg.packets, key=lambda p: float(p.time)))
    truth.append({"file": "benign.pcap", **synth.scenario_summary(bg)})
    for i, attack in enumerate(synth.ATTACKS):
        background = synth.benign(seed=10 + i, start=BASE, duration=900, clients=25)
        sc = attack(seed=20 + i, start=BASE + 300)
        packets = sorted(background.packets + sc.packets, key=lambda p: float(p.time))
        name = f"{sc.name}.pcap"
        wrpcap(str(OUT / name), packets)
        truth.append({"file": name, **synth.scenario_summary(sc), "packets": len(packets)})
        print(f"wrote {name} ({len(packets)} packets)")
    (OUT / "ground_truth.json").write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
