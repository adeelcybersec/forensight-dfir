"""Event sources: offline PCAP, Suricata eve.json, and live Scapy capture."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from app.detection.events import Detection, NetEvent

log = logging.getLogger(__name__)


def packet_to_event(pkt: Any) -> NetEvent | None:
    """Convert one Scapy packet to a NetEvent (None for non-IP frames we cannot attribute)."""
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return None
    transport, sport, dport, flags = "OTHER", 0, 0, ""
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        transport, sport, dport, flags = "TCP", int(tcp.sport), int(tcp.dport), str(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        transport, sport, dport = "UDP", int(udp.sport), int(udp.dport)
    elif pkt.haslayer(ICMP):
        transport = "ICMP"
    return NetEvent(
        ts=float(pkt.time),
        src_ip=str(ip.src),
        dst_ip=str(ip.dst),
        src_port=sport,
        dst_port=dport,
        transport=transport,
        tcp_flags=flags,
        length=len(pkt),
    )


def read_pcap(path: str | Path, limit: int | None = None) -> list[NetEvent]:
    """Stream a pcap/pcapng file; memory use stays flat for large captures."""
    from scapy.utils import PcapReader

    events: list[NetEvent] = []
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            ev = packet_to_event(pkt)
            if ev is not None:
                events.append(ev)
            if limit and len(events) >= limit:
                break
    return events


def live_capture(interface: str | None, count: int, timeout: int) -> list[NetEvent]:
    """Capture live packets (needs root/admin, and Npcap on Windows)."""
    from scapy.sendrecv import sniff

    packets = sniff(iface=interface or None, count=count, timeout=timeout, store=True)
    return [ev for ev in (packet_to_event(p) for p in packets) if ev is not None]


_SURICATA_SEVERITY = {1: "high", 2: "medium", 3: "low"}


def read_suricata_eve(lines: Iterable[str]) -> tuple[list[NetEvent], list[Detection]]:
    """Parse Suricata EVE JSON lines.

    `alert` records become Detections directly (Suricata already decided they matter);
    `flow` records become NetEvents so our own correlation rules also run on them.
    """
    from datetime import datetime

    events: list[NetEvent] = []
    detections: list[Detection] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        ts = 0.0
        if isinstance(rec.get("timestamp"), str):
            try:
                ts = datetime.fromisoformat(rec["timestamp"].replace("Z", "+00:00")).timestamp()
            except ValueError:
                ts = 0.0
        proto = str(rec.get("proto", "OTHER")).upper()
        etype = rec.get("event_type")
        if etype == "alert":
            alert = rec.get("alert") or {}
            tags = [
                m.upper()
                for m in (alert.get("metadata") or {}).get("mitre_technique_id", [])
                if isinstance(m, str)
            ]
            detections.append(
                Detection(
                    rule_id=f"suricata:{alert.get('signature_id', 'unknown')}",
                    title=str(alert.get("signature", "Suricata alert"))[:250],
                    severity=_SURICATA_SEVERITY.get(int(alert.get("severity", 3) or 3), "low"),
                    engine="suricata",
                    src_ip=rec.get("src_ip"),
                    dst_ip=rec.get("dest_ip"),
                    dst_port=rec.get("dest_port"),
                    transport=proto,
                    techniques=tags,
                    description=str(alert.get("category", "")),
                    first_seen=ts or None,
                    details={"signature_id": alert.get("signature_id"), "rev": alert.get("rev")},
                )
            )
        elif etype == "flow":
            events.append(
                NetEvent(
                    ts=ts,
                    src_ip=rec.get("src_ip"),
                    dst_ip=rec.get("dest_ip"),
                    src_port=int(rec.get("src_port") or 0),
                    dst_port=int(rec.get("dest_port") or 0),
                    transport=proto if proto in {"TCP", "UDP", "ICMP"} else "OTHER",
                    # A flow that never got a SYN-ACK is the closest eve analogue to a bare SYN.
                    tcp_flags="S" if (rec.get("tcp") or {}).get("tcp_flags") == "02" else "",
                    length=int((rec.get("flow") or {}).get("bytes_toserver") or 0),
                )
            )
    return events, detections
