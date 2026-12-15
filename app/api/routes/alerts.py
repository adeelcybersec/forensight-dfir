"""Alerts, dashboard statistics and ATT&CK coverage."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from fastapi import APIRouter, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import DbDep, Principal, Settings, SettingsDep, Viewer
from app.core.config import SEVERITIES
from app.db import Alert, AnalysisRun, Evidence, Incident, utcnow
from app.detection.attack import TACTIC_ORDER, TECHNIQUES
from app.detection.engine import cached_rules
from app.services.pipeline import alert_to_dict

router = APIRouter(tags=["alerts"])

CORRELATION_RULES = {
    "fs-corr-port-scan": ("Port scan", ["T1046"]),
    "fs-corr-host-sweep": ("Host sweep", ["T1018", "T1046"]),
    "fs-corr-brute-force": ("Authentication brute force", ["T1110"]),
    "fs-corr-syn-flood": ("SYN flood", ["T1498.001"]),
    "fs-corr-ddos": ("Distributed SYN flood", ["T1498.001"]),
    "fs-intel-ip-match": ("Traffic with known-malicious IP", ["T1071"]),
    "fs-ml-iforest": ("Anomalous host behaviour (ML)", []),
}


@router.get("/alerts")
def list_alerts(
    db: Session = DbDep,
    user: Principal = Viewer,
    severity: str | None = Query(None, pattern="^(info|low|medium|high|critical)$"),
    technique: str | None = Query(None, max_length=16),
    src_ip: str | None = Query(None, max_length=45),
    include_demo: bool = True,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    q = select(Alert).order_by(Alert.id.desc())
    if severity:
        q = q.where(Alert.severity == severity)
    if src_ip:
        q = q.where(Alert.src_ip == src_ip)
    if not include_demo:
        q = q.where(Alert.is_demo.is_(False))
    rows = db.scalars(q.limit(limit if not technique else 5000).offset(offset)).all()
    if technique:  # JSON-array filter done in Python to stay portable across SQLite/Postgres
        rows = [a for a in rows if technique.upper() in a.techniques][:limit]
    return [alert_to_dict(a) for a in rows]


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: int, db: Session = DbDep, user: Principal = Viewer) -> dict:
    a = db.get(Alert, alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    return alert_to_dict(a)


@router.get("/stats/overview")
def overview(
    db: Session = DbDep, user: Principal = Viewer, hours: int = Query(24, ge=1, le=720)
) -> dict:
    since = utcnow() - timedelta(hours=hours)
    alerts = db.scalars(select(Alert).where(Alert.created_at >= since)).all()
    # Bucket by the time traffic was observed when known, else by ingest time.
    timeline: dict[str, Counter] = defaultdict(Counter)
    for a in alerts:
        ts = a.first_seen or a.created_at
        timeline[ts.strftime("%Y-%m-%dT%H:00")][a.severity] += 1
    protocols: Counter = Counter()
    for r in db.scalars(select(AnalysisRun).where(AnalysisRun.started_at >= since)):
        protocols.update(r.protocol_counts or {})
    return {
        "window_hours": hours,
        "kpis": {
            "alerts": len(alerts),
            "critical": sum(a.severity == "critical" for a in alerts),
            "open_incidents": db.scalar(
                select(func.count()).select_from(Incident).where(Incident.status != "closed")
            ),
            "evidence_items": db.scalar(select(func.count()).select_from(Evidence)),
            "packets_analyzed": sum(
                r.packets
                for r in db.scalars(select(AnalysisRun).where(AnalysisRun.started_at >= since))
            ),
        },
        "by_severity": {s: sum(a.severity == s for a in alerts) for s in SEVERITIES},
        "timeline": [{"hour": h, **c} for h, c in sorted(timeline.items())],
        "top_sources": Counter(a.src_ip for a in alerts if a.src_ip).most_common(10),
        "protocols": dict(protocols),
        "techniques": Counter(t for a in alerts for t in a.techniques).most_common(),
        "demo_data_present": any(a.is_demo for a in alerts),
    }


@router.get("/attack/coverage")
def attack_coverage(
    db: Session = DbDep, settings: Settings = SettingsDep, user: Principal = Viewer
) -> dict:
    rules: dict[str, list[str]] = defaultdict(list)
    for rid, (title, techs) in CORRELATION_RULES.items():
        for t in techs:
            rules[t].append(f"{title} ({rid})")
    for lr in cached_rules(str(settings.rules_dir / "sigma")):
        for t in lr.techniques:
            rules[t].append(f"{lr.rule.title} (Sigma)")
    seen = Counter(t for a in db.scalars(select(Alert)) for t in a.techniques)
    techniques = [
        {"id": tid, **meta, "rules": rules.get(tid, []), "alerts": seen.get(tid, 0)}
        for tid, meta in TECHNIQUES.items()
    ]
    return {"tactics": TACTIC_ORDER, "techniques": techniques}
