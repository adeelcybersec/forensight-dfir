"""Per-source behavioural features for the anomaly model.

One row = one source IP inside one time window. Features describe *behaviour*
(fan-out, SYN ratio, packet rate), not identity (raw IPs or ports), so the model can
generalise to hosts it has never seen.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

import numpy as np

from app.detection.events import NetEvent

FEATURES = [
    "packets",  # packets sent by the source in the window
    "bytes",  # total bytes sent
    "distinct_dst_ips",  # fan-out across hosts (sweeps)
    "distinct_dst_ports",  # fan-out across ports (scans)
    "syn_ratio",  # share of bare SYNs (connection attempts that may never complete)
    "udp_ratio",
    "icmp_ratio",
    "mean_len",  # average packet size
    "wellknown_port_ratio",  # share of packets to ports < 1024
    "pkts_per_sec",
]


@dataclass
class _Acc:
    packets: int = 0
    bytes: int = 0
    syn: int = 0
    udp: int = 0
    icmp: int = 0
    wellknown: int = 0
    t_min: float = float("inf")
    t_max: float = float("-inf")
    dst_ips: set[str] = field(default_factory=set)
    dst_ports: set[int] = field(default_factory=set)


def window_features(
    events: list[NetEvent], window_seconds: int = 60
) -> tuple[list[tuple[str, int]], np.ndarray]:
    """Return (keys, matrix) where keys[i] = (src_ip, window_index)."""
    acc: dict[tuple[str, int], _Acc] = defaultdict(_Acc)
    for ev in events:
        if not ev.src_ip:
            continue
        a = acc[(ev.src_ip, int(ev.ts // window_seconds))]
        a.packets += 1
        a.bytes += ev.length
        a.syn += ev.is_syn
        a.udp += ev.transport == "UDP"
        a.icmp += ev.transport == "ICMP"
        a.wellknown += 0 < ev.dst_port < 1024
        a.t_min, a.t_max = min(a.t_min, ev.ts), max(a.t_max, ev.ts)
        if ev.dst_ip:
            a.dst_ips.add(ev.dst_ip)
        if ev.dst_port:
            a.dst_ports.add(ev.dst_port)

    keys = list(acc)
    rows = []
    for k in keys:
        a = acc[k]
        n = a.packets
        duration = max(a.t_max - a.t_min, 1.0)
        rows.append(
            [
                n,
                a.bytes,
                len(a.dst_ips),
                len(a.dst_ports),
                a.syn / n,
                a.udp / n,
                a.icmp / n,
                a.bytes / n,
                a.wellknown / n,
                n / duration,
            ]
        )
    matrix = np.asarray(rows, dtype=float).reshape(-1, len(FEATURES))
    return keys, matrix
