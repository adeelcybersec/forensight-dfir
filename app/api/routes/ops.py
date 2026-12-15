"""Threat intel, active response, settings view and health."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import __version__
from app.api.deps import Admin, Analyst, DbDep, Principal, Settings, SettingsDep, Viewer
from app.db import ResponseAction
from app.ml.model import load_bundle
from app.services import intel, response

router = APIRouter(tags=["operations"])


class BlockIn(BaseModel):
    ip: str = Field(min_length=2, max_length=45)
    reason: str = Field(min_length=3, max_length=500)


@router.get("/health", tags=["health"])
def health() -> dict:
    return {"status": "ok", "version": __version__}


@router.get("/intel/lookup/{ip}")
def intel_lookup(
    ip: str, db: Session = DbDep, settings: Settings = SettingsDep, user: Principal = Viewer
) -> dict:
    try:
        return intel.lookup_ip(db, ip, settings)
    except ValueError as exc:
        raise HTTPException(422, "Not a valid IP address") from exc


@router.get("/intel/status")
def intel_status(
    db: Session = DbDep, settings: Settings = SettingsDep, user: Principal = Viewer
) -> dict:
    return {
        "offline": settings.intel_offline,
        "feeds": intel.feed_status(db),
        "providers": {
            "abuseipdb": bool(settings.abuseipdb_api_key),
            "otx": bool(settings.otx_api_key),
        },
    }


@router.post("/intel/refresh")
def intel_refresh(
    db: Session = DbDep, settings: Settings = SettingsDep, user: Principal = Admin
) -> dict:
    return intel.refresh_feeds(db, settings)


@router.post("/response/block")
def block(
    body: BlockIn, db: Session = DbDep, settings: Settings = SettingsDep, user: Principal = Admin
) -> dict:
    d = response.block_ip(db, body.ip, body.reason, user.username, settings)
    return {"ip": d.ip, "mode": d.mode, "detail": d.detail}


@router.get("/response/actions")
def response_actions(db: Session = DbDep, user: Principal = Analyst) -> list[dict]:
    rows = db.scalars(select(ResponseAction).order_by(ResponseAction.id.desc()).limit(200))
    return [
        {
            "ip": r.ip,
            "mode": r.mode,
            "reason": r.reason,
            "actor": r.actor,
            "detail": r.detail,
            "created_at": r.created_at.isoformat() + "Z",
        }
        for r in rows
    ]


@router.get("/settings")
def settings_view(settings: Settings = SettingsDep, user: Principal = Admin) -> dict:
    """Effective configuration. Secrets are reported only as configured / not configured."""
    bundle = load_bundle(str(settings.model_path)) if settings.ml_enabled else None
    return {
        "env": settings.env,
        "demo_mode": settings.demo_mode,
        "window_seconds": settings.window_seconds,
        "thresholds": {
            "port_scan": settings.port_scan_threshold,
            "host_sweep": settings.host_sweep_threshold,
            "brute_force": settings.brute_force_threshold,
            "syn_flood": settings.syn_flood_threshold,
            "ddos_sources": settings.ddos_source_threshold,
        },
        "active_response": {
            "enabled": settings.active_response_enabled,
            "dry_run": settings.active_response_dry_run,
            "allowlist": settings.response_allowlist,
        },
        "ml": {
            "enabled": settings.ml_enabled,
            "model_loaded": bundle is not None,
            "model_version": bundle.get("version") if bundle else None,
            "metrics": bundle.get("metrics") if bundle else None,
        },
        "intel": {"offline": settings.intel_offline, "ttl_hours": settings.intel_ttl_hours},
        "notifications": {
            "slack": bool(settings.slack_webhook_url),
            "webhook": bool(settings.generic_webhook_url),
            "email": bool(settings.smtp_host and settings.alert_email_to),
            "min_severity": settings.notify_min_severity,
        },
    }
