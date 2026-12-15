"""Evidence: upload, list, verify, custody, download, export bundle, YARA scan."""

from __future__ import annotations

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Analyst, DbDep, Principal, Settings, SettingsDep, Viewer, limiter
from app.db import CustodyEntry, Evidence, Incident
from app.services import forensics
from app.services.yara_scan import YaraUnavailable, scan_file

router = APIRouter(prefix="/evidence", tags=["evidence"])


class ExportIn(BaseModel):
    incident_id: int | None = None
    evidence_ids: list[str] = Field(default_factory=list, max_length=500)
    reason: str = Field(min_length=3, max_length=500)


def _ev(e: Evidence) -> dict:
    return {
        "id": e.id,
        "name": e.name,
        "kind": e.kind,
        "size_bytes": e.size_bytes,
        "sha256": e.sha256,
        "md5": e.md5,
        "collected_by": e.collected_by,
        "collected_at": e.collected_at.isoformat() + "Z",
        "description": e.description,
        "incident_id": e.incident_id,
        "is_demo": e.is_demo,
    }


def _get(db: Session, evidence_id: str) -> Evidence:
    ev = db.get(Evidence, evidence_id)
    if not ev:
        raise HTTPException(404, "Evidence not found")
    return ev


@router.get("")
def list_evidence(db: Session = DbDep, user: Principal = Viewer, limit: int = 200) -> list[dict]:
    return [
        _ev(e)
        for e in db.scalars(
            select(Evidence).order_by(Evidence.collected_at.desc()).limit(min(limit, 1000))
        )
    ]


@router.post("", status_code=201)
@limiter.limit("20/minute")
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    description: str = Form("", max_length=2000),
    incident_id: int | None = Form(None),
    db: Session = DbDep,
    settings: Settings = SettingsDep,
    user: Principal = Analyst,
) -> dict:
    limit = settings.max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File larger than {settings.max_upload_mb} MB")
    if incident_id is not None and not db.get(Incident, incident_id):
        raise HTTPException(404, "Incident not found")
    ev = forensics.store_evidence(
        db, data, file.filename or "evidence.bin", "upload", user.username, description, incident_id
    )
    return _ev(ev)


@router.get("/custody/verify")
def verify_custody_chain(db: Session = DbDep, user: Principal = Viewer) -> dict:
    return forensics.verify_chain(db)


@router.post("/export")
def export(body: ExportIn, db: Session = DbDep, user: Principal = Analyst) -> Response:
    if body.incident_id is not None:
        items = list(db.scalars(select(Evidence).where(Evidence.incident_id == body.incident_id)))
    else:
        items = [_get(db, i) for i in body.evidence_ids]
    if not items:
        raise HTTPException(404, "No evidence selected")
    data = forensics.export_bundle(db, items, user.username, body.reason)
    return Response(
        data,
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="forensight_evidence_bundle.zip"'},
    )


@router.get("/{evidence_id}")
def get_evidence(evidence_id: str, db: Session = DbDep, user: Principal = Viewer) -> dict:
    return _ev(_get(db, evidence_id))


@router.post("/{evidence_id}/verify")
def verify(evidence_id: str, db: Session = DbDep, user: Principal = Analyst) -> dict:
    return forensics.verify_evidence(db, _get(db, evidence_id), user.username)


@router.get("/{evidence_id}/custody")
def custody(evidence_id: str, db: Session = DbDep, user: Principal = Viewer) -> list[dict]:
    _get(db, evidence_id)
    rows = db.scalars(
        select(CustodyEntry)
        .where(CustodyEntry.evidence_id == evidence_id)
        .order_by(CustodyEntry.id)
    )
    return [
        {
            "action": c.action,
            "examiner": c.examiner,
            "reason": c.reason,
            "timestamp": c.timestamp.isoformat() + "Z",
            "entry_hash": c.entry_hash,
        }
        for c in rows
    ]


@router.get("/{evidence_id}/download")
def download(evidence_id: str, db: Session = DbDep, user: Principal = Analyst) -> FileResponse:
    ev = _get(db, evidence_id)
    path = forensics.evidence_path(ev)
    if not path.exists():
        raise HTTPException(404, "Evidence file missing on disk")
    forensics.log_custody(db, ev.id, "ACCESSED", user.username, "downloaded via API")
    return FileResponse(path, filename=ev.name, media_type="application/octet-stream")


@router.post("/{evidence_id}/yara")
def yara(
    evidence_id: str,
    db: Session = DbDep,
    settings: Settings = SettingsDep,
    user: Principal = Analyst,
) -> dict:
    ev = _get(db, evidence_id)
    try:
        matches = scan_file(forensics.evidence_path(ev), settings.rules_dir / "yara")
    except YaraUnavailable as exc:
        raise HTTPException(501, str(exc)) from exc
    forensics.log_custody(db, ev.id, "YARA_SCANNED", user.username, f"{len(matches)} match(es)")
    return {"evidence_id": ev.id, "matches": matches}
