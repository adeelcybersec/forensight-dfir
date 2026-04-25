import json
import logging
from typing import Dict, List, Optional

from app.db.session import get_db
from app.models.alert import Alert

logger = logging.getLogger(__name__)


def save_alerts(alerts: List[Dict], run_id: Optional[str] = None) -> int:
    """
    Persist a list of alert dicts to the database.
    Returns the number of alerts saved.
    FIX: original had no context manager — session leaked on any exception.
    """
    if not alerts:
        return 0

    saved = 0

    # FIX: use context manager so session always commits+closes cleanly
    with get_db() as db:
        for a in alerts:
            try:
                alert = Alert(
                    type=a.get("type", "unknown"),
                    rule=a.get("rule"),
                    severity=a.get("severity", "low"),
                    source=a.get("src") or a.get("host"),
                    target=a.get("dst") or str(a.get("port", "")),
                    # FIX: ml_score now stored — was silently dropped before
                    ml_score=a.get("score"),
                    # FIX: include detection run ID so run-scoped report queries work
                    extra=json.dumps({**a, "run_id": run_id}),
                )
                db.add(alert)
                saved += 1
            except Exception as e:
                logger.warning(f"[AlertService] Failed to save alert: {e}")

    logger.info(f"[AlertService] Saved {saved}/{len(alerts)} alerts")
    return saved


def get_all_alerts(limit: int = 200, severity: str = None) -> List[Dict]:
    """Query alerts with optional severity filter."""
    with get_db() as db:
        query = db.query(Alert)
        if severity:
            query = query.filter(Alert.severity == severity.lower())
        rows = query.order_by(Alert.created_at.desc()).limit(limit).all()

    return [_alert_to_dict(r) for r in rows]


def get_alerts_for_run(run_id: str, limit: int = 500) -> List[Dict]:
    if not run_id:
        return []

    with get_db() as db:
        rows = db.query(Alert).order_by(Alert.created_at.desc()).limit(limit).all()

    matched = []
    for row in rows:
        payload = _parse_extra(row.extra)
        if payload.get("run_id") == run_id:
            matched.append(_alert_to_dict(row, payload))
    return matched


def _parse_extra(extra: Optional[str]) -> Dict:
    if not extra:
        return {}
    try:
        payload = json.loads(extra)
        return payload if isinstance(payload, dict) else {}
    except json.JSONDecodeError:
        return {}


def _alert_to_dict(a: Alert, extra_payload: Optional[Dict] = None) -> Dict:
    extra_payload = extra_payload or _parse_extra(a.extra)
    return {
        "id": a.id,
        "type": a.type,
        "rule": a.rule,
        "severity": a.severity,
        "source": a.source,
        "target": a.target,
        "ml_score": a.ml_score,
        "created_at": a.created_at.isoformat() if a.created_at else None,
        "run_id": extra_payload.get("run_id"),
    }
