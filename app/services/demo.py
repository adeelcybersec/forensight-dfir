"""Demo mode: load a clearly-labelled synthetic dataset so the dashboard has content.

Everything created here has is_demo=True, and the UI shows a DEMO banner. Addresses are
RFC 5737 documentation ranges, so demo data can never be mistaken for a real host.
"""

from __future__ import annotations

import logging
import tempfile
import time
from pathlib import Path

from scapy.utils import wrpcap
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db import AnalysisRun
from app.detection.sources import packet_to_event
from app.lab import synth
from app.services.forensics import log_custody, store_evidence
from app.services.pipeline import run_analysis

log = logging.getLogger(__name__)


def seed_demo(db: Session, settings: Settings) -> int:
    if db.scalars(select(AnalysisRun).where(AnalysisRun.is_demo.is_(True)).limit(1)).first():
        return 0
    now = time.time()
    runs = 0
    # Spread scenarios over the past 12 hours so time-series charts have shape.
    for i, attack in enumerate(synth.ATTACKS):
        start = now - (12 - i * 1.6) * 3600
        background = synth.benign(seed=1000 + i, start=start - 300, duration=600, clients=8)
        scenario = attack(seed=2000 + i, start=start)
        packets = sorted(background.packets + scenario.packets, key=lambda p: float(p.time))
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / f"demo_{scenario.name}.pcap"
            wrpcap(str(pcap), packets)
            data = pcap.read_bytes()
        ev = store_evidence(
            db,
            data,
            f"demo_{scenario.name}.pcap",
            "pcap",
            "demo-seeder",
            "DEMO synthetic capture",
            is_demo=True,
        )
        log_custody(db, ev.id, "ANALYZED", "demo-seeder", "demo pipeline run")
        events = [e for e in (packet_to_event(p) for p in packets) if e]
        run_analysis(
            db,
            settings,
            events,
            "demo",
            f"DEMO {scenario.name}",
            "demo-seeder",
            evidence_id=ev.id,
            is_demo=True,
            bad_ips=synth.INTEL_FIXTURE,
        )
        runs += 1
    log.info("demo dataset loaded", extra={"runs": runs})
    return runs
