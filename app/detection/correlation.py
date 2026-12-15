"""Threshold/correlation detectors that need more than one packet to decide.

Every detector groups events into fixed time windows (settings.window_seconds) so
thresholds mean "per source per minute", not "per arbitrary capture size".
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from app.detection.events import Detection, NetEvent

AUTH_PORTS = {21, 22, 23, 25, 110, 143, 389, 445, 1433, 3306, 3389, 5432, 5900}


@dataclass(frozen=True)
class Thresholds:
    window_seconds: int = 60
    port_scan: int = 15
    host_sweep: int = 15
    brute_force: int = 10
    syn_flood: int = 200
    ddos_sources: int = 20


def _window(ev: NetEvent, size: int) -> int:
    return int(ev.ts // size) if size > 0 else 0


def _sev(count: int, threshold: int) -> str:
    return "critical" if count >= threshold * 4 else "high"


def detect_port_scan(events: list[NetEvent], t: Thresholds) -> list[Detection]:
    ports: dict[tuple[str, str, int], set[int]] = defaultdict(set)
    first: dict[tuple[str, str, int], float] = {}
    for ev in events:
        if not (ev.src_ip and ev.dst_ip and ev.dst_port):
            continue
        if not (ev.is_syn or ev.transport == "UDP"):
            continue
        k = (ev.src_ip, ev.dst_ip, _window(ev, t.window_seconds))
        ports[k].add(ev.dst_port)
        first.setdefault(k, ev.ts)
    out = []
    for (src, dst, _), p in ports.items():
        if len(p) >= t.port_scan:
            out.append(
                Detection(
                    rule_id="fs-corr-port-scan",
                    title="Port scan",
                    severity=_sev(len(p), t.port_scan),
                    engine="correlation",
                    src_ip=src,
                    dst_ip=dst,
                    techniques=["T1046"],
                    description=f"{src} probed {len(p)} distinct ports on {dst} within "
                    f"{t.window_seconds}s",
                    first_seen=first[(src, dst, _)],
                    details={"distinct_ports": len(p), "sample_ports": sorted(p)[:20]},
                )
            )
    return out


def detect_host_sweep(events: list[NetEvent], t: Thresholds) -> list[Detection]:
    hosts: dict[tuple[str, int, int], set[str]] = defaultdict(set)
    first: dict[tuple[str, int, int], float] = {}
    for ev in events:
        if not (ev.src_ip and ev.dst_ip and ev.dst_port and ev.is_syn):
            continue
        k = (ev.src_ip, ev.dst_port, _window(ev, t.window_seconds))
        hosts[k].add(ev.dst_ip)
        first.setdefault(k, ev.ts)
    out = []
    for (src, port, w), h in hosts.items():
        if len(h) >= t.host_sweep:
            out.append(
                Detection(
                    rule_id="fs-corr-host-sweep",
                    title="Host sweep",
                    severity="medium",
                    engine="correlation",
                    src_ip=src,
                    dst_port=port,
                    transport="TCP",
                    techniques=["T1018", "T1046"],
                    description=f"{src} connected to port {port} on {len(h)} hosts",
                    first_seen=first[(src, port, w)],
                    details={"distinct_hosts": len(h)},
                )
            )
    return out


def detect_brute_force(events: list[NetEvent], t: Thresholds) -> list[Detection]:
    counts: dict[tuple[str, str, int, int], int] = defaultdict(int)
    first: dict[tuple[str, str, int, int], float] = {}
    for ev in events:
        if not (ev.src_ip and ev.dst_ip and ev.is_syn and ev.dst_port in AUTH_PORTS):
            continue
        k = (ev.src_ip, ev.dst_ip, ev.dst_port, _window(ev, t.window_seconds))
        counts[k] += 1
        first.setdefault(k, ev.ts)
    out = []
    for (src, dst, port, w), n in counts.items():
        if n >= t.brute_force:
            out.append(
                Detection(
                    rule_id="fs-corr-brute-force",
                    title="Authentication brute force",
                    severity=_sev(n, t.brute_force),
                    engine="correlation",
                    src_ip=src,
                    dst_ip=dst,
                    dst_port=port,
                    transport="TCP",
                    techniques=["T1110"],
                    description=f"{n} new connections from {src} to {dst}:{port} "
                    f"within {t.window_seconds}s",
                    first_seen=first[(src, dst, port, w)],
                    details={"connection_attempts": n},
                )
            )
    return out


def detect_syn_flood(events: list[NetEvent], t: Thresholds) -> list[Detection]:
    syns: dict[tuple[str, int, int], int] = defaultdict(int)
    sources: dict[tuple[str, int, int], dict[str, int]] = defaultdict(lambda: defaultdict(int))
    first: dict[tuple[str, int, int], float] = {}
    for ev in events:
        if not (ev.src_ip and ev.dst_ip and ev.is_syn):
            continue
        k = (ev.dst_ip, ev.dst_port, _window(ev, t.window_seconds))
        syns[k] += 1
        sources[k][ev.src_ip] += 1
        first.setdefault(k, ev.ts)
    out = []
    for (dst, port, w), n in syns.items():
        if n < t.syn_flood:
            continue
        srcs = sources[(dst, port, w)]
        distributed = len(srcs) >= t.ddos_sources
        top_src = max(srcs, key=lambda s: srcs[s])
        out.append(
            Detection(
                rule_id="fs-corr-ddos" if distributed else "fs-corr-syn-flood",
                title="Distributed SYN flood" if distributed else "SYN flood",
                severity="critical",
                engine="correlation",
                # For a distributed flood the source is many (often spoofed) hosts: no single src.
                src_ip=None if distributed else top_src,
                dst_ip=dst,
                dst_port=port,
                transport="TCP",
                techniques=["T1498.001"],
                description=f"{n} SYNs to {dst}:{port} from {len(srcs)} source(s) "
                f"within {t.window_seconds}s",
                first_seen=first[(dst, port, w)],
                details={"syn_count": n, "distinct_sources": len(srcs)},
            )
        )
    return out


def run_correlation(events: list[NetEvent], t: Thresholds) -> list[Detection]:
    return [
        *detect_port_scan(events, t),
        *detect_host_sweep(events, t),
        *detect_brute_force(events, t),
        *detect_syn_flood(events, t),
    ]
