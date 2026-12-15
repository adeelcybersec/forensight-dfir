"""Deterministic synthetic traffic for the lab, demo mode and model training.

All addresses are reserved ranges so nothing here can point at a real host:
  10.10.0.0/24     lab "internal" network (RFC 1918)
  198.51.100.0/24  benign "internet" servers (RFC 5737 TEST-NET-2)
  203.0.113.0/24   attackers (RFC 5737 TEST-NET-3)
  192.0.2.66       C2 server, listed in the lab threat-intel fixture (TEST-NET-1)

This is crafted traffic. It exercises the detection logic with known ground truth, but
it is NOT a substitute for real-world captures; see docs/VALIDATION.md.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet, Raw

C2_IP = "192.0.2.66"
INTEL_FIXTURE = {C2_IP: "lab-fixture"}
SERVER = "10.10.0.5"
GATEWAY = "10.10.0.1"


@dataclass
class Scenario:
    name: str
    packets: list[Packet]
    # Ground truth: which rule should fire, and on which address.
    expected_rule: str | None
    attacker: str | None = None
    victim: str | None = None
    techniques: list[str] = field(default_factory=list)


def _stamp(pkt: Packet, t: float) -> Packet:
    pkt.time = t
    return pkt


def _tcp_session(
    rng: random.Random, src: str, dst: str, dport: int, t: float, payloads: int = 3
) -> list[Packet]:
    sport = rng.randint(49152, 65535)
    seq, ack = rng.randint(1, 2**31), rng.randint(1, 2**31)
    out = [
        _stamp(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=seq), t),
        _stamp(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=ack), t + 0.02),
        _stamp(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A"), t + 0.04),
    ]
    tt = t + 0.05
    for _ in range(payloads):
        tt += rng.uniform(0.01, 0.4)
        out.append(
            _stamp(
                IP(src=src, dst=dst)
                / TCP(sport=sport, dport=dport, flags="PA")
                / Raw(b"x" * rng.randint(40, 600)),
                tt,
            )
        )
        out.append(
            _stamp(
                IP(src=dst, dst=src)
                / TCP(sport=dport, dport=sport, flags="PA")
                / Raw(b"y" * rng.randint(100, 1400)),
                tt + 0.03,
            )
        )
    out.append(_stamp(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA"), tt + 0.1))
    return out


def benign(seed: int, start: float, duration: float = 600, clients: int = 25) -> Scenario:
    """Office-like background: HTTPS/HTTP browsing, DNS, NTP, a little internal SSH and SMB."""
    rng = random.Random(seed)
    pkts: list[Packet] = []
    hosts = [f"10.10.0.{i}" for i in range(10, 10 + clients)]
    for h in hosts:
        for _ in range(rng.randint(15, 40)):
            t = start + rng.uniform(0, duration)
            r = rng.random()
            if r < 0.55:
                pkts += _tcp_session(
                    rng, h, f"198.51.100.{rng.randint(1, 60)}", 443, t, rng.randint(2, 8)
                )
            elif r < 0.65:
                pkts += _tcp_session(
                    rng, h, f"198.51.100.{rng.randint(1, 60)}", 80, t, rng.randint(1, 4)
                )
            elif r < 0.92:
                sport = rng.randint(49152, 65535)
                pkts.append(
                    _stamp(IP(src=h, dst=GATEWAY) / UDP(sport=sport, dport=53) / Raw(b"q" * 40), t)
                )
                pkts.append(
                    _stamp(
                        IP(src=GATEWAY, dst=h) / UDP(sport=53, dport=sport) / Raw(b"a" * 120),
                        t + 0.01,
                    )
                )
            elif r < 0.95:
                pkts.append(_stamp(IP(src=h, dst="198.51.100.250") / UDP(sport=123, dport=123), t))
            elif r < 0.98:
                pkts += _tcp_session(rng, h, "10.10.0.6", 445, t, rng.randint(2, 6))
            else:
                pkts += _tcp_session(rng, h, SERVER, 22, t, rng.randint(3, 10))
        if rng.random() < 0.3:
            pkts.append(_stamp(IP(src=h, dst=GATEWAY) / ICMP(), start + rng.uniform(0, duration)))
    return Scenario("benign", pkts, expected_rule=None)


def port_scan(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    atk, pkts = "203.0.113.10", []
    ports = rng.sample(range(1, 10000), 1000)
    for i, p in enumerate(ports):
        t = start + i * 0.01
        pkts.append(
            _stamp(
                IP(src=atk, dst=SERVER) / TCP(sport=rng.randint(40000, 60000), dport=p, flags="S"),
                t,
            )
        )
        flags = "SA" if p in (22, 80, 443) else "RA"
        pkts.append(
            _stamp(IP(src=SERVER, dst=atk) / TCP(sport=p, dport=40000, flags=flags), t + 0.001)
        )
    return Scenario("port_scan", pkts, "fs-corr-port-scan", atk, SERVER, ["T1046"])


def host_sweep(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    atk, pkts = "203.0.113.11", []
    for i in range(1, 255):
        pkts.append(
            _stamp(
                IP(src=atk, dst=f"10.10.0.{i}")
                / TCP(sport=rng.randint(40000, 60000), dport=22, flags="S"),
                start + i * 0.05,
            )
        )
    return Scenario("host_sweep", pkts, "fs-corr-host-sweep", atk, None, ["T1018"])


def ssh_brute_force(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    atk, pkts = "203.0.113.12", []
    for i in range(80):  # hydra-like: many short sessions, a few seconds apart
        pkts += _tcp_session(rng, atk, SERVER, 22, start + i * 0.7, payloads=2)
    return Scenario("ssh_brute_force", pkts, "fs-corr-brute-force", atk, SERVER, ["T1110"])


def syn_flood(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    pkts = []
    for i in range(3000):
        src = f"203.0.113.{rng.randint(100, 250)}"  # spoofed sources
        pkts.append(
            _stamp(
                IP(src=src, dst=SERVER) / TCP(sport=rng.randint(1024, 65535), dport=80, flags="S"),
                start + i * 0.004,
            )
        )
    return Scenario("syn_flood", pkts, "fs-corr-ddos", None, SERVER, ["T1498.001"])


def c2_beacon(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    victim, pkts = "10.10.0.23", []
    t = start
    for _ in range(20):
        pkts += _tcp_session(rng, victim, C2_IP, 443, t, payloads=1)
        t += 30 + rng.uniform(-3, 3)  # 30 s beacon with jitter
    return Scenario("c2_beacon", pkts, "fs-intel-ip-match", victim, C2_IP, ["T1071"])


def backdoor_port(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    victim = "10.10.0.24"
    pkts = _tcp_session(rng, victim, "198.51.100.200", 4444, start, payloads=5)
    return Scenario(
        "backdoor_port", pkts, "sigma:6f1c2b4e-6a52-4a1f-9a6e-1b7b0c0f4c01", victim, None, ["T1571"]
    )


def rdp_from_internet(seed: int, start: float) -> Scenario:
    rng = random.Random(seed)
    atk = "203.0.113.13"
    pkts: list[Packet] = []
    for i in range(3):
        pkts += _tcp_session(rng, atk, "10.10.0.7", 3389, start + i * 5, payloads=2)
    return Scenario(
        "rdp_from_internet",
        pkts,
        "sigma:6f1c2b4e-6a52-4a1f-9a6e-1b7b0c0f4c03",
        atk,
        None,
        ["T1021.001"],
    )


ATTACKS = [
    port_scan,
    host_sweep,
    ssh_brute_force,
    syn_flood,
    c2_beacon,
    backdoor_port,
    rdp_from_internet,
]


def scenario_summary(s: Scenario) -> dict[str, Any]:
    return {
        "name": s.name,
        "packets": len(s.packets),
        "expected_rule": s.expected_rule,
        "attacker": s.attacker,
        "victim": s.victim,
        "techniques": s.techniques,
    }
