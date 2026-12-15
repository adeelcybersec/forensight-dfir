"""Normalised network event and detection types shared by every source and detector."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class NetEvent:
    ts: float
    src_ip: str | None
    dst_ip: str | None
    src_port: int = 0
    dst_port: int = 0
    transport: str = "OTHER"  # TCP | UDP | ICMP | ARP | OTHER
    tcp_flags: str = ""  # scapy notation, e.g. "S", "SA", "PA"
    length: int = 0

    @property
    def is_syn(self) -> bool:
        """Connection attempt: SYN set, ACK not set."""
        return self.transport == "TCP" and "S" in self.tcp_flags and "A" not in self.tcp_flags

    def as_record(self) -> dict[str, Any]:
        """Flat field view used by Sigma rules."""
        return asdict(self)


@dataclass
class Detection:
    rule_id: str
    title: str
    severity: str
    engine: str  # correlation | sigma | intel | ml | suricata
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    transport: str | None = None
    techniques: list[str] = field(default_factory=list)
    description: str = ""
    first_seen: float | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def key(self) -> tuple[Any, ...]:
        return (self.rule_id, self.src_ip, self.dst_ip, self.dst_port)
