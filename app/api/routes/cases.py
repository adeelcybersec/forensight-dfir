"""Incident (case) management and PDF reports."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Analyst, DbDep, Principal, Viewer
from app.db import Incident, IncidentNote
from app.services.forensics import verify_chain
from app.services.pipeline import alert_to_dict
from app.services.report import build_incident_report

router = APIRouter(prefix="/incidents", tags=["incidents"])

Status = Literal["open", "investigating", "contained", "closed"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: Severity = "medium"
    summary: str = Field("", max_length=10_000)
    assignee: str | None = Field(None, max_length=64)


class IncidentPatch(BaseModel):
    status: Status | None = None
    severity: Severity | None = None
    assignee: str | None = Field(None, max_length=64)
    summary: str | None = Field(None, max_length=10_000)


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=10_000)


def _summary(i: Incident) -> dict:
    return {
        "id": i.id,
        "title": i.title,
        "status": i.status,
        "severity": i.severity,
        "assignee": i.assignee,
        "summary": i.summary,
        "created_at": i.created_at.isoformat() + "Z",
        "updated_at": i.updated_at.isoformat() + "Z",
        "alert_count": len(i.alerts),
        "evidence_count": len(i.evidence),
        "is_demo": i.is_demo,
    }


def _get(db: Session, incident_id: int) -> Incident:
    inc = db.get(Incident, incident_id)
    if not inc:
        raise HTTPException(404, "Incident not found")
    return inc


@router.get("")
def list_incidents(
    db: Session = DbDep, user: Principal = Viewer, status: Status | None = None
) -> list[dict]:
    q = select(Incident).order_by(Incident.id.desc())
    if status:
        q = q.where(Incident.status == status)
    return [_summary(i) for i in db.scalars(q.limit(500))]


@router.post("", status_code=201)
def create_incident(body: IncidentIn, db: Session = DbDep, user: Principal = Analyst) -> dict:
    inc = Incident(**body.model_dump())
    db.add(inc)
    db.flush()
    db.add(IncidentNote(incident_id=inc.id, author=user.username, body="Incident opened manually."))
    db.flush()
    db.refresh(inc)
    return _summary(inc)


@router.get("/{incident_id}")
def get_incident(incident_id: int, db: Session = DbDep, user: Principal = Viewer) -> dict:
    inc = _get(db, incident_id)
    return {
        **_summary(inc),
        "alerts": [
            alert_to_dict(a) for a in sorted(inc.alerts, key=lambda a: a.first_seen or a.created_at)
        ],
        "notes": [
            {"author": n.author, "body": n.body, "created_at": n.created_at.isoformat() + "Z"}
            for n in inc.notes
        ],
        "evidence": [
            {
                "id": e.id,
                "name": e.name,
                "sha256": e.sha256,
                "md5": e.md5,
                "size_bytes": e.size_bytes,
            }
            for e in inc.evidence
        ],
    }


@router.patch("/{incident_id}")
def update_incident(
    incident_id: int, body: IncidentPatch, db: Session = DbDep, user: Principal = Analyst
) -> dict:
    inc = _get(db, incident_id)
    changes = body.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(inc, field, value)
    if changes:
        desc = ", ".join(f"{k}={v}" for k, v in changes.items() if k != "summary")
        db.add(
            IncidentNote(
                incident_id=inc.id, author=user.username, body=f"Updated: {desc or 'summary'}"
            )
        )
    db.flush()
    db.refresh(inc)
    return _summary(inc)


@router.post("/{incident_id}/notes", status_code=201)
def add_note(
    incident_id: int, body: NoteIn, db: Session = DbDep, user: Principal = Analyst
) -> dict:
    _get(db, incident_id)
    db.add(IncidentNote(incident_id=incident_id, author=user.username, body=body.body))
    return {"status": "added"}


@router.get("/{incident_id}/report.pdf")
def incident_report(incident_id: int, db: Session = DbDep, user: Principal = Viewer) -> Response:
    inc = _get(db, incident_id)
    pdf = build_incident_report(inc, user.username, verify_chain(db))
    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="incident_{inc.id}.pdf"'},
    )
