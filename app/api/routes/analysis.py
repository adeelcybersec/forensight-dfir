"""Ingest endpoints: PCAP upload, Suricata eve.json upload, live capture."""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Analyst, DbDep, Principal, Settings, SettingsDep, Viewer, limiter
from app.db import AnalysisRun
from app.detection.sources import live_capture, read_pcap, read_suricata_eve
from app.services.forensics import log_custody, store_evidence
from app.services.pipeline import run_analysis

router = APIRouter(prefix="/analysis", tags=["analysis"])

PCAP_MAGICS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)


async def _read_limited(file: UploadFile, settings: Settings) -> bytes:
    limit = settings.max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File larger than {settings.max_upload_mb} MB")
    if not data:
        raise HTTPException(400, "Empty file")
    return data


@router.post("/pcap")
@limiter.limit("10/minute")
async def analyze_pcap(
    request: Request,
    file: UploadFile = File(...),
    db: Session = DbDep,
    settings: Settings = SettingsDep,
    user: Principal = Analyst,
) -> dict:
    data = await _read_limited(file, settings)
    if not data.startswith(PCAP_MAGICS):
        raise HTTPException(415, "Not a pcap/pcapng file")
    name = file.filename or "upload.pcap"
    ev = store_evidence(db, data, name, "pcap", user.username, "Uploaded for offline analysis")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "capture.pcap"
        path.write_bytes(data)
        try:
            events = await asyncio.to_thread(read_pcap, path)
        except Exception as exc:  # scapy raises many types on malformed files
            raise HTTPException(422, f"Could not parse capture: {type(exc).__name__}") from exc
    log_custody(db, ev.id, "ANALYZED", user.username, f"{len(events)} IP packets parsed")
    return {
        "evidence_id": ev.id,
        "sha256": ev.sha256,
        **run_analysis(db, settings, events, "pcap", name, user.username, evidence_id=ev.id),
    }


@router.post("/suricata")
@limiter.limit("10/minute")
async def analyze_suricata(
    request: Request,
    file: UploadFile = File(...),
    db: Session = DbDep,
    settings: Settings = SettingsDep,
    user: Principal = Analyst,
) -> dict:
    data = await _read_limited(file, settings)
    name = file.filename or "eve.json"
    ev = store_evidence(db, data, name, "suricata", user.username, "Suricata EVE JSON upload")
    events, suricata_alerts = read_suricata_eve(data.decode("utf-8", errors="replace").splitlines())
    log_custody(
        db, ev.id, "ANALYZED", user.username, f"{len(events)} flows, {len(suricata_alerts)} alerts"
    )
    return {
        "evidence_id": ev.id,
        **run_analysis(
            db,
            settings,
            events,
            "suricata",
            name,
            user.username,
            extra_detections=suricata_alerts,
            evidence_id=ev.id,
        ),
    }


@router.post("/live")
@limiter.limit("6/minute")
async def analyze_live(
    request: Request,
    db: Session = DbDep,
    settings: Settings = SettingsDep,
    user: Principal = Analyst,
) -> dict:
    try:
        events = await asyncio.to_thread(
            live_capture,
            settings.capture_interface,
            settings.capture_packets,
            settings.capture_timeout,
        )
    except (PermissionError, OSError, RuntimeError) as exc:
        raise HTTPException(
            503, f"Live capture unavailable: {type(exc).__name__} (needs root/Npcap)"
        ) from exc
    return run_analysis(
        db, settings, events, "live", settings.capture_interface or "default", user.username
    )


@router.get("/runs")
def list_runs(db: Session = DbDep, user: Principal = Viewer, limit: int = 50) -> list[dict]:
    rows = db.scalars(select(AnalysisRun).order_by(AnalysisRun.id.desc()).limit(min(limit, 500)))
    return [
        {
            "id": r.id,
            "source": r.source,
            "label": r.label,
            "started_at": r.started_at.isoformat() + "Z",
            "packets": r.packets,
            "alerts": r.alerts,
            "protocol_counts": r.protocol_counts,
            "evidence_id": r.evidence_id,
            "is_demo": r.is_demo,
        }
        for r in rows
    ]
