"""
api/endpoints/evidence.py

Evidence management, chain-of-custody queries, and PDF report generation.

IMPORTANT: The /report/generate route MUST be declared before /{evidence_id}/...
routes, otherwise FastAPI will match the literal string "report" as an evidence_id.
"""

import logging
import os
import uuid
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse

from app.services.forensics import (
    export_evidence,
    get_all_evidence,
    get_chain_of_custody,
    get_evidence_for_alert,
    verify_integrity,
)
from app.services.alert_service import get_all_alerts, get_alerts_for_run
from app.utils.report import generate_report

router = APIRouter(prefix="/evidence")
logger = logging.getLogger(__name__)

_REPORTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))),
    "data", "reports",
)


# ── Collection listing ─────────────────────────────────────────────────────────

@router.get("")
def list_evidence(limit: int = Query(100, le=500)):
    """List all collected evidence artifacts."""
    return get_all_evidence(limit=limit)


@router.get("/alert/{alert_id}")
def evidence_for_alert(alert_id: str):
    """List evidence items collected for a specific detection run."""
    items = get_evidence_for_alert(alert_id)
    if not items:
        raise HTTPException(404, f"No evidence found for alert_id={alert_id}")
    return items


# ── PDF Report — declared BEFORE /{evidence_id} to avoid route shadowing ───────

@router.get("/report/generate")
def generate_incident_report(
    alert_id: Optional[str] = Query(None, description="Scope to one detection run. Omit for all alerts."),
    limit: int = Query(100, le=500),
):
    """
    Generate and download a PDF forensic incident report.
    Scopes to a single detection run when alert_id is provided,
    otherwise includes the most recent `limit` alerts.
    """
    if alert_id:
        alerts = get_alerts_for_run(alert_id, limit=limit)
        evidence_items = get_evidence_for_alert(alert_id)
    else:
        alerts = get_all_alerts(limit=limit)
        evidence_items = get_all_evidence(limit=limit)

    chain_logs = {ev["id"]: get_chain_of_custody(ev["id"]) for ev in evidence_items}

    incident_id = alert_id or str(uuid.uuid4())
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    filename = f"forensight_report_{timestamp}.pdf"
    output_path = os.path.join(_REPORTS_DIR, filename)

    result = generate_report(
        alerts=alerts,
        evidence_items=evidence_items,
        chain_logs=chain_logs,
        incident_id=incident_id,
        output_path=output_path,
    )

    if not result:
        raise HTTPException(500, "PDF generation failed — check server logs")

    return FileResponse(result, media_type="application/pdf", filename=filename)


# ── Per-item endpoints — kept AFTER /report/generate ──────────────────────────

@router.get("/{evidence_id}/integrity")
def integrity_check(evidence_id: str):
    """Re-hash the evidence file and verify it matches the stored SHA-256."""
    result = verify_integrity(evidence_id)
    if result["status"] == "NOT_FOUND":
        raise HTTPException(404, detail=result)
    return result


@router.get("/{evidence_id}/custody")
def chain_of_custody(evidence_id: str):
    """Return the full append-only chain-of-custody audit log for one evidence item."""
    entries = get_chain_of_custody(evidence_id)
    if not entries:
        raise HTTPException(404, f"No custody entries for evidence_id={evidence_id}")
    return {"evidence_id": evidence_id, "entries": entries, "total": len(entries)}


@router.get("/{evidence_id}/download")
def download_evidence(evidence_id: str):
    """Download the raw evidence file."""
    path = export_evidence(evidence_id)
    if not path or not os.path.exists(path):
        raise HTTPException(404, "Evidence file not found on disk")
    return FileResponse(path, filename=os.path.basename(path))
