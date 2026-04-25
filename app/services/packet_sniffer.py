import json
import logging
import os
from datetime import datetime
from typing import Dict, List

from app.core.config import settings

logger = logging.getLogger(__name__)

_LOG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data", "logs", "packets.json",
)

MAX_LOG_LINES = 5000


def capture_packets(limit: int | None = None, allow_cached: bool = False) -> List[Dict]:
    packet_limit = limit or settings.packet_capture_limit
    try:
        return _live_capture(packet_limit)
    except Exception as exc:
        if allow_cached:
            logger.warning(f"[Sniffer] Live capture failed ({exc}), reading cached packets")
            return _read_cached(packet_limit)

        logger.warning(f"[Sniffer] Live capture failed ({exc}), returning no packets")
        return []


def _live_capture(limit: int) -> List[Dict]:
    from scapy.all import IP, TCP, UDP, sniff

    sniffed_packets = sniff(
        iface=settings.packet_capture_interface,
        count=limit,
        timeout=10,
        store=True,
    )

    packets: List[Dict] = []
    for packet in sniffed_packets:
        ip_layer = packet.getlayer(IP)
        tcp_layer = packet.getlayer(TCP)
        udp_layer = packet.getlayer(UDP)

        packets.append({
            "time": datetime.utcnow().isoformat(),
            "src": getattr(ip_layer, "src", None),
            "dst": getattr(ip_layer, "dst", None),
            "protocol": _protocol_name(packet),
            "transport": "TCP" if tcp_layer else "UDP" if udp_layer else None,
            "src_port": int(getattr(tcp_layer, "sport", getattr(udp_layer, "sport", 0)) or 0),
            "dst_port": int(getattr(tcp_layer, "dport", getattr(udp_layer, "dport", 0)) or 0),
            "packet_length": len(packet),
            "tcp_flags": str(getattr(tcp_layer, "flags", "")) if tcp_layer else "",
            "capture_source": "live",
        })

    _append_to_log(packets)
    return packets


def _protocol_name(packet) -> str:
    if packet.haslayer("TCP"):
        return "TCP"
    if packet.haslayer("UDP"):
        return "UDP"
    if packet.haslayer("ICMP"):
        return "ICMP"
    if packet.haslayer("ARP"):
        return "ARP"
    return packet.__class__.__name__.upper()


def _append_to_log(packets: List[Dict]):
    os.makedirs(os.path.dirname(_LOG_FILE), exist_ok=True)

    try:
        existing: List[str] = []
        if os.path.exists(_LOG_FILE):
            with open(_LOG_FILE, "r", encoding="utf-8") as file:
                existing = file.readlines()

        existing.append(json.dumps(packets) + "\n")
        if len(existing) > MAX_LOG_LINES:
            existing = existing[-MAX_LOG_LINES:]

        with open(_LOG_FILE, "w", encoding="utf-8") as file:
            file.writelines(existing)
    except Exception as exc:
        logger.warning(f"[Sniffer] Log write failed: {exc}")


def _read_cached(limit: int) -> List[Dict]:
    if not os.path.exists(_LOG_FILE):
        return []

    packets: List[Dict] = []
    try:
        with open(_LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line:
                    continue
                try:
                    batch = json.loads(line)
                    if isinstance(batch, list):
                        packets.extend(batch)
                except json.JSONDecodeError:
                    continue
    except Exception as exc:
        logger.warning(f"[Sniffer] Could not read cache: {exc}")

    recent = packets[-limit:]
    for packet in recent:
        packet.setdefault("capture_source", "cached")
        packet.setdefault("packet_length", 0)
        packet.setdefault("tcp_flags", "")
        packet.setdefault("transport", None)
    return recent
