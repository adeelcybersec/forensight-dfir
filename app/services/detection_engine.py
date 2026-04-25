import logging
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple

from app.core.config import settings
from app.services.rule_loader import load_rules

logger = logging.getLogger(__name__)
DEFAULT_SENSITIVE_PORTS = {21, 22, 23, 25, 110, 143, 389, 445, 1433, 3306, 3389, 5900}


def detect_threats(scan_data: Optional[Dict] = None,
                   packet_data: Optional[List[Dict]] = None) -> List[Dict]:
    rules = load_rules()
    packets = packet_data or []
    alerts: List[Dict] = []

    if packets:
        alerts.extend(_detect_suspicious_ip_traffic(packets, rules))
        alerts.extend(_detect_brute_force(packets, rules))
        alerts.extend(_detect_port_scan(packets))
        alerts.extend(_detect_flood_patterns(packets))
        alerts.extend(_detect_ml_anomalies(packets))

    unique_alerts: List[Dict] = []
    seen = set()
    for alert in alerts:
        key = (
            alert.get("type"),
            alert.get("rule"),
            alert.get("src") or alert.get("host"),
            str(alert.get("dst") or alert.get("port")),
        )
        if key not in seen:
            seen.add(key)
            unique_alerts.append(alert)

    logger.info(f"[Detection] {len(unique_alerts)} unique alerts generated")
    return unique_alerts


def _detect_suspicious_ip_traffic(packet_data: List[Dict], rules: List[Dict]) -> List[Dict]:
    alerts: List[Dict] = []
    suspicious_ips = set()

    for rule in rules:
        suspicious_ips.update(rule.get("detection", {}).get("ips", []))

    for packet in packet_data:
        src = packet.get("src")
        dst = packet.get("dst")
        if src in suspicious_ips or dst in suspicious_ips:
            alerts.append({
                "type": "ip_alert",
                "rule": "Communication with suspicious IP",
                "severity": "critical",
                "src": src,
                "dst": dst,
            })

    return alerts


def _detect_brute_force(packet_data: List[Dict], rules: List[Dict]) -> List[Dict]:
    sensitive_ports = _sensitive_ports_from_rules(rules)
    grouped: Dict[Tuple[str, str, int], int] = Counter()

    for packet in packet_data:
        src = packet.get("src")
        dst = packet.get("dst")
        dst_port = _normalize_port(packet.get("dst_port"))
        if not src or not dst or dst_port not in sensitive_ports or not _is_connection_attempt(packet):
            continue
        grouped[(src, dst, dst_port)] += 1

    alerts: List[Dict] = []
    for (src, dst, dst_port), attempts in grouped.items():
        if attempts >= settings.brute_force_threshold:
            alerts.append({
                "type": "brute_force_attempt",
                "rule": "Repeated access attempts against sensitive service",
                "severity": "critical" if attempts >= settings.brute_force_threshold * 2 else "high",
                "src": src,
                "dst": dst,
                "port": dst_port,
                "attempt_count": attempts,
            })
    return alerts


def _detect_port_scan(packet_data: List[Dict]) -> List[Dict]:
    grouped: Dict[Tuple[str, str], set] = defaultdict(set)

    for packet in packet_data:
        src = packet.get("src")
        dst = packet.get("dst")
        dst_port = _normalize_port(packet.get("dst_port"))
        if not src or not dst or dst_port <= 0 or not _is_scan_candidate(packet):
            continue
        grouped[(src, dst)].add(dst_port)

    alerts: List[Dict] = []
    for (src, dst), ports in grouped.items():
        if len(ports) >= settings.port_scan_threshold:
            alerts.append({
                "type": "port_scan",
                "rule": "Rapid access to multiple destination ports",
                "severity": "critical" if len(ports) >= settings.port_scan_threshold * 2 else "high",
                "src": src,
                "dst": dst,
                "port_count": len(ports),
            })
    return alerts


def _detect_flood_patterns(packet_data: List[Dict]) -> List[Dict]:
    by_source_target: Dict[Tuple[str, str], int] = Counter()
    by_target: Dict[Tuple[str, int], int] = Counter()
    target_sources: Dict[Tuple[str, int], set] = defaultdict(set)

    for packet in packet_data:
        src = packet.get("src")
        dst = packet.get("dst")
        dst_port = _normalize_port(packet.get("dst_port"))
        if src and dst and _is_flood_candidate(packet):
            by_source_target[(src, dst)] += 1
        if src and dst and dst_port > 0 and _is_flood_candidate(packet):
            by_target[(dst, dst_port)] += 1
            target_sources[(dst, dst_port)].add(src)

    alerts: List[Dict] = []

    for (src, dst), packet_count in by_source_target.items():
        if packet_count >= settings.flood_packet_threshold:
            alerts.append({
                "type": "traffic_flood",
                "rule": "High-rate packet flood from single source",
                "severity": "critical" if packet_count >= settings.flood_packet_threshold * 2 else "high",
                "src": src,
                "dst": dst,
                "packet_count": packet_count,
            })

    for (dst, dst_port), packet_count in by_target.items():
        source_count = len(target_sources[(dst, dst_port)])
        if source_count >= settings.ddos_unique_source_threshold and packet_count >= settings.ddos_packet_threshold:
            alerts.append({
                "type": "ddos_activity",
                "rule": "Multiple sources targeting the same service",
                "severity": "critical",
                "dst": dst,
                "port": dst_port,
                "packet_count": packet_count,
                "source_count": source_count,
            })

    return alerts


def _detect_ml_anomalies(packet_data: List[Dict]) -> List[Dict]:
    try:
        from app.ml.predict import predict_anomalies
    except Exception as exc:
        logger.warning(f"[Detection] ML module unavailable: {exc}")
        return []

    try:
        ml_results = predict_anomalies(packet_data)
    except FileNotFoundError:
        logger.info("[Detection] Bundled ML model not found; skipping ML pass")
        return []
    except Exception as exc:
        logger.warning(f"[Detection] ML detection error: {exc}")
        return []

    alerts: List[Dict] = []
    for result in ml_results:
        if result.get("is_anomaly") and result.get("anomaly_score", 0) >= settings.ml_threshold:
            alerts.append({
                "type": "ml_anomaly",
                "rule": "ML Anomaly Detection",
                "severity": _score_to_severity(float(result["anomaly_score"])),
                "src": result.get("src"),
                "dst": result.get("dst"),
                "score": result["anomaly_score"],
            })
    return alerts


def _sensitive_ports_from_rules(rules: List[Dict]) -> set:
    ports = set(DEFAULT_SENSITIVE_PORTS)
    for rule in rules:
        for port in rule.get("detection", {}).get("ports", []):
            normalized = _normalize_port(port)
            if normalized > 0:
                ports.add(normalized)
    return ports


def _normalize_port(value) -> int:
    try:
        return int(value or 0)
    except Exception:
        return 0


def _is_connection_attempt(packet: Dict) -> bool:
    transport = (packet.get("transport") or "").upper()
    tcp_flags = str(packet.get("tcp_flags") or "").upper()

    # Test fixtures and synthetic data may omit transport metadata; treat them as attempts.
    if not transport and not tcp_flags:
        return True

    if transport != "TCP":
        return False

    return "S" in tcp_flags and "A" not in tcp_flags


def _is_scan_candidate(packet: Dict) -> bool:
    transport = (packet.get("transport") or "").upper()
    if transport == "UDP":
        return not _is_multicast_or_broadcast(packet.get("dst"))
    return _is_connection_attempt(packet)


def _is_flood_candidate(packet: Dict) -> bool:
    if _is_multicast_or_broadcast(packet.get("dst")):
        return False
    return _is_connection_attempt(packet)


def _is_multicast_or_broadcast(value: Optional[str]) -> bool:
    if not value:
        return False
    return value.startswith(("224.", "239.", "255.255.255.255"))


def _score_to_severity(score: float) -> str:
    if score >= 0.85:
        return "critical"
    if score >= 0.70:
        return "high"
    if score >= 0.50:
        return "medium"
    return "low"
