"""Unit tests for detectors, Sigma evaluation and event sources (no network, no root)."""

from __future__ import annotations

import json

from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import wrpcap

from app.core.config import PROJECT_ROOT, Settings
from app.detection.correlation import Thresholds, run_correlation
from app.detection.engine import analyze, detect_intel
from app.detection.events import NetEvent
from app.detection.sigma_engine import evaluate, load_rules, run_sigma
from app.detection.sources import read_pcap, read_suricata_eve
from app.lab import synth

T = Thresholds()


def syn(src, dst, dport, ts=0.0):
    return NetEvent(
        ts=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=50000,
        dst_port=dport,
        transport="TCP",
        tcp_flags="S",
    )


def test_port_scan_detected_and_mapped_to_attack():
    events = [syn("203.0.113.9", "10.0.0.5", p, ts=p * 0.01) for p in range(1, 40)]
    found = {d.rule_id: d for d in run_correlation(events, T)}
    assert "fs-corr-port-scan" in found
    assert found["fs-corr-port-scan"].techniques == ["T1046"]
    assert found["fs-corr-port-scan"].src_ip == "203.0.113.9"


def test_established_traffic_is_not_a_scan_or_brute_force():
    # 500 data packets on one HTTPS session: busy, but not connection attempts.
    events = [
        NetEvent(
            ts=i * 0.01,
            src_ip="10.0.0.2",
            dst_ip="198.51.100.1",
            src_port=51000,
            dst_port=443,
            transport="TCP",
            tcp_flags="PA",
        )
        for i in range(500)
    ]
    assert run_correlation(events, T) == []


def test_thresholds_are_per_time_window():
    # 12 SSH attempts spread over 12 minutes never reach 10-per-minute.
    slow = [syn("203.0.113.1", "10.0.0.5", 22, ts=i * 60) for i in range(12)]
    fast = [syn("203.0.113.1", "10.0.0.5", 22, ts=i) for i in range(12)]
    assert not [d for d in run_correlation(slow, T) if d.rule_id == "fs-corr-brute-force"]
    assert [d for d in run_correlation(fast, T) if d.rule_id == "fs-corr-brute-force"]


def test_distributed_flood_has_no_single_source():
    events = [syn(f"203.0.113.{i % 200}", "10.0.0.5", 80, ts=i * 0.001) for i in range(400)]
    d = [x for x in run_correlation(events, T) if x.rule_id == "fs-corr-ddos"]
    assert d and d[0].src_ip is None and d[0].dst_ip == "10.0.0.5"


def test_sigma_rules_load_with_attack_tags():
    rules = load_rules(PROJECT_ROOT / "rules" / "sigma")
    assert len(rules) >= 4
    assert all(r.techniques for r in rules)


def test_sigma_cidr_and_not_condition():
    rules = {r.rule.title: r for r in load_rules(PROJECT_ROOT / "rules" / "sigma")}
    rdp = rules["Inbound RDP From Public Address"]
    assert evaluate(rdp.tree, syn("203.0.113.5", "10.0.0.7", 3389).as_record())
    assert not evaluate(rdp.tree, syn("192.168.1.5", "10.0.0.7", 3389).as_record())
    assert not evaluate(rdp.tree, syn("203.0.113.5", "10.0.0.7", 3390).as_record())


def test_sigma_hits_are_aggregated():
    rules = load_rules(PROJECT_ROOT / "rules" / "sigma")
    events = [syn("10.0.0.9", "198.51.100.3", 4444, ts=i) for i in range(5)]
    hits = run_sigma(events, rules)
    assert (
        len(hits) == 1
        and hits[0].details["matched_events"] == 5
        and hits[0].techniques == ["T1571"]
    )


def test_intel_match_one_alert_per_conversation():
    events = [
        syn("10.0.0.2", "192.0.2.66", 443),
        NetEvent(1, "192.0.2.66", "10.0.0.2", 443, 50000, "TCP", "SA"),
    ]
    hits = detect_intel(events, {"192.0.2.66": "feodotracker"})
    assert len(hits) == 1 and hits[0].severity == "critical"


def test_read_pcap_roundtrip(tmp_path):
    pkts = [
        IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=22, flags="S"),
        IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=5353, dport=53),
    ]
    path = tmp_path / "t.pcap"
    wrpcap(str(path), pkts)
    events = read_pcap(path)
    assert [e.transport for e in events] == ["TCP", "UDP"]
    assert events[0].is_syn and events[0].dst_port == 22


def test_suricata_eve_parsing():
    lines = [
        json.dumps(
            {
                "timestamp": "2026-01-01T00:00:00.000000+0000",
                "event_type": "alert",
                "src_ip": "203.0.113.4",
                "dest_ip": "10.0.0.5",
                "dest_port": 22,
                "proto": "TCP",
                "alert": {
                    "signature_id": 2001219,
                    "signature": "ET SCAN Potential SSH Scan",
                    "severity": 2,
                },
            }
        ),
        json.dumps(
            {
                "event_type": "flow",
                "src_ip": "10.0.0.1",
                "dest_ip": "10.0.0.2",
                "src_port": 1,
                "dest_port": 2,
                "proto": "UDP",
            }
        ),
        "not json",
    ]
    events, alerts = read_suricata_eve(lines)
    assert len(events) == 1 and len(alerts) == 1
    assert alerts[0].rule_id == "suricata:2001219" and alerts[0].severity == "medium"


def test_lab_benign_traffic_produces_no_rule_alerts():
    s = Settings(env="test", ml_enabled=False)
    bg = synth.benign(seed=7, start=1_000_000.0, duration=600, clients=15)
    from app.detection.sources import packet_to_event

    events = [e for e in (packet_to_event(p) for p in bg.packets) if e]
    assert analyze(events, s, {}) == []
