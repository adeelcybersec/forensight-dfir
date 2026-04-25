import subprocess
import sys
import logging

from app.core.config import settings

logger = logging.getLogger(__name__)


def block_ip(ip: str) -> dict:
    """
    Block an IP via the OS firewall.
    If active_response is False, logs the action but does NOT execute (dry-run).
    Returns: {status: 'blocked'|'dry_run'|'error', detail: str}
    """
    # FIX: active_response flag was checked in response_engine but NOT here.
    # Now firewall.py respects the flag too so manual /response/block also dry-runs.
    if not settings.active_response:
        logger.info(f"[Firewall] DRY-RUN: would block {ip}")
        return {"status": "dry_run", "detail": f"active_response=False; {ip} not blocked"}

    try:
        if sys.platform.startswith("win"):
            rule_name = f"ForenSight_Block_{ip}"
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}",
            ]
        else:
            # Linux — requires root / sudo
            cmd = ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]

        result = subprocess.run(cmd, check=True, capture_output=True, timeout=10)
        logger.info(f"[Firewall] Blocked {ip}")
        return {"status": "blocked", "detail": result.stdout.decode(errors="ignore").strip() or "ok"}

    except subprocess.CalledProcessError as e:
        err = e.stderr.decode(errors="ignore").strip()
        logger.error(f"[Firewall] Block failed for {ip}: {err}")
        return {"status": "error", "detail": err}
    except subprocess.TimeoutExpired:
        return {"status": "error", "detail": "firewall command timed out"}
