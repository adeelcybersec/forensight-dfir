"""
services/response_engine.py

Processes detected alerts: adds source IPs to the blocklist, optionally
applies OS firewall rules (when ACTIVE_RESPONSE=true), and sends Slack
notifications for HIGH / CRITICAL severity events.
"""

import logging
from typing import Dict, List, Optional

from app.core.config import settings
from app.services.blocklist import add_ip
from app.services.firewall import block_ip
from app.services.notifier import notify_slack

logger = logging.getLogger(__name__)

HIGH_RISK_SEVERITY = {"high", "critical"}

ACTIONABLE_TYPES = {
    "ip_alert",
    "ml_anomaly",
    "brute_force_attempt",
    "port_scan",
    "traffic_flood",
    "ddos_activity",
}


def handle_alerts(alerts: List[Dict]) -> List[Dict]:
    """
    For each alert:
      - Notify Slack on HIGH/CRITICAL (if webhook configured)
      - Add the source IP to the blocklist
      - Block at the firewall if ACTIVE_RESPONSE=true
    Returns a list of action records describing what was done.
    """
    actions = []

    for alert in alerts:
        severity = (alert.get("severity") or "").lower()
        alert_type = alert.get("type", "")
        ip = alert.get("src") or alert.get("host")

        # Slack notification for high-severity events
        if severity in HIGH_RISK_SEVERITY:
            msg = (
                f":rotating_light: *ForenSight* | `{severity.upper()}`\n"
                f"Rule: {alert.get('rule')} | Type: {alert_type} | IP: {ip or 'N/A'}"
            )
            notify_slack(msg)

        # Block the source IP if the alert type is actionable
        if alert_type in ACTIONABLE_TYPES and ip:
            is_new = add_ip(ip)

            if not settings.active_response:
                actions.append({
                    "alert_type": alert_type,
                    "action": "isolated_in_blocklist" if is_new else "already_isolated",
                    "note": "firewall_dry_run (set ACTIVE_RESPONSE=true to enforce)",
                    "ip": ip,
                })
                continue

            if not is_new:
                actions.append({"alert_type": alert_type, "action": "already_blocked", "ip": ip})
                continue

            fw = block_ip(ip)
            actions.append({
                "alert_type": alert_type,
                "action": fw.get("status"),
                "ip": ip,
                "firewall": fw,
            })
        else:
            actions.append({"alert_type": alert_type, "action": "no_op", "ip": ip})

    return actions
