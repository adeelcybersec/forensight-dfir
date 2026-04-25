from fastapi import APIRouter, Query
from typing import Optional

from app.services.alert_service import get_all_alerts

router = APIRouter()


@router.get("/alerts")
def get_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity: low/medium/high/critical"),
    run_id: Optional[str] = Query(None, description="Filter by detection run ID"),
    limit: int = Query(100, le=500),
):
    # FIX: original had bare `return alerts` on same line as assignment — returned None
    # FIX: now uses alert_service so DB session is properly managed
    alerts = get_all_alerts(limit=limit, severity=severity)
    if run_id:
        alerts = [alert for alert in alerts if alert.get("run_id") == run_id]
    return alerts
