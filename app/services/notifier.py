"""
services/notifier.py

Sends Slack notifications via incoming webhook.
Configure SLACK_WEBHOOK_URL in .env to enable.
"""

import logging
import httpx
from app.core.config import settings

logger = logging.getLogger(__name__)


def notify_slack(text: str) -> dict:
    """
    Send a message to Slack. Returns {"status": "sent"} or {"status": "skipped"/"error"}.
    Does nothing if SLACK_WEBHOOK_URL is not configured.
    """
    if not settings.slack_webhook_url:
        return {"status": "skipped", "reason": "no_webhook_configured"}

    try:
        response = httpx.post(
            settings.slack_webhook_url,
            json={"text": text},
            timeout=5.0,
        )
        response.raise_for_status()
        return {"status": "sent"}
    except Exception as exc:
        logger.warning(f"[Notifier] Slack notification failed: {exc}")
        return {"status": "error", "detail": str(exc)}
