"""Active response: block an IP at the host firewall — safely.

Safety rules, in order:
1. The value must parse as a single IP address (no CIDRs, no keywords like "any").
2. Private, loopback, link-local, multicast, reserved and unspecified addresses are never
   blocked, nor anything in FORENSIGHT_RESPONSE_ALLOWLIST.
3. ACTIVE_RESPONSE_ENABLED=false (default) only records a recommendation.
4. ACTIVE_RESPONSE_DRY_RUN=true (default) records the exact command without running it.
Only with ENABLED=true and DRY_RUN=false is the command executed (no shell, fixed argv).
"""

from __future__ import annotations

import ipaddress
import logging
import subprocess  # nosec B404 - fixed argv, validated IP, no shell
import sys
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db import ResponseAction

log = logging.getLogger(__name__)


@dataclass
class Decision:
    ip: str
    mode: str  # recommended | dry_run | enforced | refused | error
    detail: str


def protected_reason(ip: str, settings: Settings) -> str | None:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not a single valid IP address"
    for flag in (
        "is_private",
        "is_loopback",
        "is_link_local",
        "is_multicast",
        "is_reserved",
        "is_unspecified",
    ):
        if getattr(addr, flag):
            return f"protected address ({flag.removeprefix('is_')})"
    for net in settings.allowlist_networks:
        if addr in net:
            return f"in allowlist {net}"
    return None


def firewall_command(ip: str) -> list[str]:
    addr = str(ipaddress.ip_address(ip))  # re-serialise: guarantees a canonical, inert string
    if sys.platform.startswith("win"):
        return [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name=ForenSight_Block_{addr}",
            "dir=in",
            "action=block",
            f"remoteip={addr}",
        ]
    return ["iptables", "-I", "INPUT", "-s", addr, "-j", "DROP"]


def block_ip(db: Session, ip: str, reason: str, actor: str, settings: Settings) -> Decision:
    refused = protected_reason(ip, settings)
    if refused:
        decision = Decision(ip, "refused", refused)
    elif not settings.active_response_enabled:
        decision = Decision(
            ip, "recommended", "active response disabled; recorded as recommendation"
        )
    else:
        cmd = firewall_command(ip)
        if settings.active_response_dry_run:
            decision = Decision(ip, "dry_run", "would run: " + " ".join(cmd))
        else:
            try:
                subprocess.run(cmd, check=True, capture_output=True, timeout=10)  # noqa: S603  # nosec B603
                decision = Decision(ip, "enforced", " ".join(cmd))
            except (subprocess.SubprocessError, OSError) as exc:
                decision = Decision(ip, "error", str(exc)[:500])
    db.add(
        ResponseAction(
            ip=ip[:64], mode=decision.mode, reason=reason, actor=actor, detail=decision.detail
        )
    )
    log.info("response decision", extra={"ip": ip, "mode": decision.mode, "actor": actor})
    return decision
