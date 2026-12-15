"""Optional alert connectors: Slack, generic JSON webhook, e-mail. All configured via env."""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage
from typing import Any

import httpx

from app.core.config import SEVERITIES, Settings

log = logging.getLogger(__name__)


def should_notify(severity: str, settings: Settings) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(settings.notify_min_severity)


def notify(alerts: list[dict[str, Any]], settings: Settings) -> dict[str, str]:
    """Send one summary message per channel. Failures are logged, never raised."""
    selected = [a for a in alerts if should_notify(a["severity"], settings)]
    if not selected:
        return {}
    lines = [
        f"[{a['severity'].upper()}] {a['title']} src={a.get('src_ip') or '-'} dst={a.get('dst_ip') or '-'}"
        for a in selected[:20]
    ]
    text = f"ForenSight: {len(selected)} alert(s)\n" + "\n".join(lines)
    status: dict[str, str] = {}

    for name, url in (
        ("slack", settings.slack_webhook_url),
        ("webhook", settings.generic_webhook_url),
    ):
        if not url:
            continue
        payload = (
            {"text": text} if name == "slack" else {"source": "forensight", "alerts": selected}
        )
        try:
            httpx.post(url.get_secret_value(), json=payload, timeout=5.0).raise_for_status()
            status[name] = "sent"
        except httpx.HTTPError as exc:
            log.warning("%s notification failed: %s", name, type(exc).__name__)
            status[name] = "failed"

    if settings.smtp_host and settings.alert_email_to:
        msg = EmailMessage()
        msg["Subject"] = f"ForenSight: {len(selected)} alert(s)"
        msg["From"] = settings.smtp_user or "forensight@localhost"
        msg["To"] = settings.alert_email_to
        msg.set_content(text)
        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
                smtp.starttls()
                if settings.smtp_user and settings.smtp_password:
                    smtp.login(settings.smtp_user, settings.smtp_password.get_secret_value())
                smtp.send_message(msg)
            status["email"] = "sent"
        except (smtplib.SMTPException, OSError) as exc:
            log.warning("email notification failed: %s", type(exc).__name__)
            status["email"] = "failed"
    return status
