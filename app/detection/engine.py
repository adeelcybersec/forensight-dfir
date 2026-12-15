"""Run every detector over a batch of events and return de-duplicated detections."""

from __future__ import annotations

from collections import Counter
from functools import lru_cache
from pathlib import Path

from app.core.config import Settings
from app.detection.correlation import Thresholds, run_correlation
from app.detection.events import Detection, NetEvent
from app.detection.sigma_engine import LoadedRule, load_rules, run_sigma
from app.ml.model import run_ml


@lru_cache(maxsize=2)
def cached_rules(directory: str) -> list[LoadedRule]:
    return load_rules(Path(directory))


def thresholds_from(s: Settings) -> Thresholds:
    return Thresholds(
        window_seconds=s.window_seconds,
        port_scan=s.port_scan_threshold,
        host_sweep=s.host_sweep_threshold,
        brute_force=s.brute_force_threshold,
        syn_flood=s.syn_flood_threshold,
        ddos_sources=s.ddos_source_threshold,
    )


def detect_intel(events: list[NetEvent], bad_ips: dict[str, str]) -> list[Detection]:
    """Flag traffic to/from IPs on a threat-intel feed. bad_ips maps IP -> feed name."""
    hits: dict[tuple[str, str], Detection] = {}
    for ev in events:
        for ip, direction in ((ev.dst_ip, "to"), (ev.src_ip, "from")):
            if ip and ip in bad_ips:
                # One alert per conversation: requests and replies share the same key.
                peer = (ev.src_ip if ip == ev.dst_ip else ev.dst_ip) or "-"
                key = (peer, ip)
                if key in hits:
                    hits[key].details["packets"] += 1
                    break
                hits[key] = Detection(
                    rule_id="fs-intel-ip-match",
                    title="Traffic with known-malicious IP",
                    severity="critical" if bad_ips[ip] == "feodotracker" else "high",
                    engine="intel",
                    src_ip=ev.src_ip,
                    dst_ip=ev.dst_ip,
                    dst_port=ev.dst_port,
                    transport=ev.transport,
                    # Best-fit mapping: feed listings are mostly botnet C2 servers.
                    techniques=["T1071"],
                    description=f"Traffic {direction} {ip}, listed by {bad_ips[ip]}",
                    first_seen=ev.ts,
                    details={"indicator": ip, "feed": bad_ips[ip], "packets": 1},
                )
                break
    return list(hits.values())


def analyze(
    events: list[NetEvent], settings: Settings, bad_ips: dict[str, str] | None = None
) -> list[Detection]:
    detections = [
        *run_correlation(events, thresholds_from(settings)),
        *run_sigma(events, cached_rules(str(settings.rules_dir / "sigma"))),
        *detect_intel(events, bad_ips or {}),
    ]
    if settings.ml_enabled:
        detections += run_ml(
            events, str(settings.model_path), settings.window_seconds, settings.ml_min_packets
        )
    unique: dict[tuple, Detection] = {}
    for d in detections:
        unique.setdefault(d.key(), d)
    return list(unique.values())


def protocol_counts(events: list[NetEvent]) -> dict[str, int]:
    return dict(Counter(ev.transport for ev in events))
