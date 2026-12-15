"""Glue: events -> detections -> stored alerts -> incident -> notifications -> response."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import SEVERITIES, Settings
from app.db import Alert, AnalysisRun, Evidence, Incident
from app.detection.engine import analyze, protocol_counts
from app.detection.events import Detection, NetEvent
from app.services import intel, notify, response

log = logging.getLogger(__name__)


def _to_dt(ts: float | None) -> datetime | None:
    return datetime.fromtimestamp(ts, UTC).replace(tzinfo=None) if ts else None


def alert_to_dict(a: Alert) -> dict[str, Any]:
    return {
        "id": a.id,
        "created_at": a.created_at.isoformat() + "Z",
        "first_seen": a.first_seen.isoformat() + "Z" if a.first_seen else None,
        "rule_id": a.rule_id,
        "title": a.title,
        "severity": a.severity,
        "engine": a.engine,
        "src_ip": a.src_ip,
        "dst_ip": a.dst_ip,
        "dst_port": a.dst_port,
        "transport": a.transport,
        "techniques": a.techniques,
        "description": a.description,
        "details": a.details,
        "run_id": a.run_id,
        "incident_id": a.incident_id,
        "is_demo": a.is_demo,
    }


def run_analysis(
    db: Session,
    settings: Settings,
    events: list[NetEvent],
    source: str,
    label: str,
    actor: str,
    extra_detections: list[Detection] | None = None,
    evidence_id: str | None = None,
    is_demo: bool = False,
    bad_ips: dict[str, str] | None = None,
) -> dict[str, Any]:
    feeds = bad_ips if bad_ips is not None else intel.active_indicators(db)
    detections = analyze(events, settings, feeds) + list(extra_detections or [])
    run = AnalysisRun(
        source=source,
        label=label[:255],
        packets=len(events),
        alerts=len(detections),
        protocol_counts=protocol_counts(events),
        evidence_id=evidence_id,
        is_demo=is_demo,
    )
    db.add(run)
    db.flush()

    alerts = [
        Alert(
            rule_id=d.rule_id,
            title=d.title,
            severity=d.severity,
            engine=d.engine,
            src_ip=d.src_ip,
            dst_ip=d.dst_ip,
            dst_port=d.dst_port,
            transport=d.transport,
            techniques=d.techniques,
            description=d.description,
            details=d.details,
            first_seen=_to_dt(d.first_seen),
            run_id=run.id,
            is_demo=is_demo,
        )
        for d in detections
    ]
    db.add_all(alerts)

    # One incident per run that produced high/critical alerts; analysts can merge later.
    incident = None
    serious = [a for a in alerts if a.severity in ("high", "critical")]
    if serious:
        worst = max(serious, key=lambda a: SEVERITIES.index(a.severity))
        incident = Incident(
            title=f"{worst.title} ({source}: {label})"[:255],
            severity=worst.severity,
            summary=f"Auto-created from analysis run {run.id}: {len(alerts)} alert(s), "
            f"{len(serious)} high/critical.",
            is_demo=is_demo,
        )
        db.add(incident)
        db.flush()
        for a in alerts:
            a.incident_id = incident.id
        if evidence_id:
            ev = db.get(Evidence, evidence_id)
            if ev:
                ev.incident_id = incident.id
    db.flush()

    payload = [alert_to_dict(a) for a in alerts]
    notified = {} if is_demo else notify.notify(payload, settings)

    # Response: only for single-source attacks, and only through the safety gate.
    actions = []
    if not is_demo:
        for a in serious:
            if a.src_ip and a.engine in ("correlation", "intel"):
                d = response.block_ip(db, a.src_ip, f"alert {a.id}: {a.title}", actor, settings)
                actions.append({"ip": d.ip, "mode": d.mode, "detail": d.detail})

    log.info(
        "analysis complete", extra={"run_id": run.id, "packets": len(events), "alerts": len(alerts)}
    )
    return {
        "run_id": run.id,
        "packets": len(events),
        "alerts": len(alerts),
        "incident_id": incident.id if incident else None,
        "notifications": notified,
        "response_actions": actions,
    }
