"""
api/endpoints/threat_intel.py

Threat intelligence feed management endpoints.
"""

from fastapi import APIRouter

from app.services.threat_intel import threat_intel_scheduler

router = APIRouter(prefix="/threat-intel", tags=["Threat Intelligence"])


@router.get("/status")
def get_status():
    """Return current state of the threat intelligence scheduler."""
    return threat_intel_scheduler.status()


@router.post("/refresh")
def force_refresh():
    """
    Pull latest IPs from all configured feeds right now (blocking, ~5-10 s).
    Returns a summary of how many IPs were loaded per source.
    """
    return threat_intel_scheduler.refresh_now()
