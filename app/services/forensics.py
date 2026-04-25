"""
services/forensics.py

Evidence acquisition engine.
On every alert trigger this module:
  1. Copies the relevant packet log / scan log / alert JSON into
     data/evidence/<evidence_uuid>/
  2. Computes a SHA-256 hash of the file (immutable fingerprint)
  3. Stores an Evidence row in the database
  4. Writes an opening ChainOfCustody entry (action=COLLECTED)

All subsequent reads also write a ChainOfCustody entry (action=ACCESSED)
so every touch of an evidence file is permanently audited.
"""

import hashlib
import json
import logging
import os
import shutil
import uuid
from datetime import datetime
from typing import Dict, List, Optional

from app.core.config import settings
from app.db.session import get_db
from app.models.evidence import Evidence
from app.models.chain_of_custody import ChainOfCustody

logger = logging.getLogger(__name__)

# Base directory where evidence folders live
_EVIDENCE_BASE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "data", "evidence",
)


# ── Public API ─────────────────────────────────────────────────────────────────

def collect_evidence_for_alert(
    alert_id: str,
    alerts: List[Dict],
    scan_data: Optional[Dict] = None,
    packet_data: Optional[List[Dict]] = None,
    performed_by: str = "system",
) -> List[Dict]:
    """
    Called once per detection run.
    Collects up to three artifact files and returns a list of evidence dicts.
    """
    collected = []

    # 1 — Alert snapshot (always collected)
    ev = _collect_json(
        data={"alert_id": alert_id, "alerts": alerts, "captured_at": datetime.utcnow().isoformat()},
        alert_id=alert_id,
        source_type="alert_snapshot",
        description=f"{len(alerts)} alert(s) captured",
        performed_by=performed_by,
    )
    if ev:
        collected.append(ev)

    # 2 — Scan results
    if scan_data:
        ev = _collect_json(
            data=scan_data,
            alert_id=alert_id,
            source_type="scan_log",
            description="Nmap scan results at time of detection",
            performed_by=performed_by,
        )
        if ev:
            collected.append(ev)

    # 3 — Packet capture
    if packet_data:
        ev = _collect_json(
            data=packet_data,
            alert_id=alert_id,
            source_type="packet_log",
            description=f"{len(packet_data)} packets captured at time of detection",
            performed_by=performed_by,
        )
        if ev:
            collected.append(ev)

    logger.info(f"[Forensics] Collected {len(collected)} evidence items for alert {alert_id}")
    return collected


def get_evidence_for_alert(alert_id: str, performed_by: str = "system") -> List[Dict]:
    """Return all evidence items linked to an alert. Logs ACCESSED in chain."""
    with get_db() as db:
        rows = db.query(Evidence).filter(Evidence.alert_id == alert_id).all()
        result = [_evidence_to_dict(r) for r in rows]
        # Log access for every item
        for row in rows:
            _log_chain(db, row.id, "ACCESSED", performed_by, "Evidence queried via API")

    return result


def get_all_evidence(limit: int = 200) -> List[Dict]:
    """Return most recent evidence items."""
    with get_db() as db:
        rows = (
            db.query(Evidence)
            .order_by(Evidence.collected_at.desc())
            .limit(limit)
            .all()
        )
    return [_evidence_to_dict(r) for r in rows]


def verify_integrity(evidence_id: str, performed_by: str = "system") -> Dict:
    """
    Re-hash the evidence file and compare with stored SHA-256.
    Returns {status: 'INTACT'|'COMPROMISED'|'MISSING', ...}
    """
    with get_db() as db:
        row = db.query(Evidence).filter(Evidence.id == evidence_id).first()
        if not row:
            return {"status": "NOT_FOUND", "evidence_id": evidence_id}

        file_path = row.file_path
        stored_hash = row.sha256_hash

        if not os.path.exists(file_path):
            _log_chain(db, evidence_id, "INTEGRITY_FAIL", performed_by,
                       "File missing from disk", json.dumps({"file_path": file_path}))
            return {"status": "MISSING", "evidence_id": evidence_id, "file_path": file_path}

        current_hash = _sha256(file_path)
        if current_hash == stored_hash:
            _log_chain(db, evidence_id, "ACCESSED", performed_by,
                       "Integrity check passed", json.dumps({"hash": current_hash}))
            return {
                "status": "INTACT",
                "evidence_id": evidence_id,
                "sha256": current_hash,
            }
        else:
            _log_chain(db, evidence_id, "INTEGRITY_FAIL", performed_by,
                       "Hash mismatch — file may have been tampered with",
                       json.dumps({"stored": stored_hash, "current": current_hash}))
            return {
                "status": "COMPROMISED",
                "evidence_id": evidence_id,
                "stored_hash": stored_hash,
                "current_hash": current_hash,
            }


def get_chain_of_custody(evidence_id: str, performed_by: str = "system") -> List[Dict]:
    """Return full append-only audit log for an evidence item."""
    with get_db() as db:
        rows = (
            db.query(ChainOfCustody)
            .filter(ChainOfCustody.evidence_id == evidence_id)
            .order_by(ChainOfCustody.timestamp.asc())
            .all()
        )
        # Log that the chain itself was accessed
        if rows:
            _log_chain(db, evidence_id, "ACCESSED", performed_by,
                       "Chain of custody log reviewed")

    return [_chain_to_dict(r) for r in rows]


def export_evidence(evidence_id: str, performed_by: str = "system") -> Optional[str]:
    """
    Returns the absolute file path of the evidence file for download/export.
    Logs EXPORTED in chain.
    """
    with get_db() as db:
        row = db.query(Evidence).filter(Evidence.id == evidence_id).first()
        if not row:
            return None
        _log_chain(db, evidence_id, "EXPORTED", performed_by,
                   "Evidence file exported", json.dumps({"file_path": row.file_path}))
    return row.file_path


# ── Internal helpers ───────────────────────────────────────────────────────────

def _collect_json(
    data,
    alert_id: str,
    source_type: str,
    description: str,
    performed_by: str,
) -> Optional[Dict]:
    """Serialize `data` to JSON, save to disk, hash it, store Evidence row."""
    try:
        evidence_id = str(uuid.uuid4())
        folder = os.path.join(_EVIDENCE_BASE, evidence_id)
        os.makedirs(folder, exist_ok=True)

        filename = f"{source_type}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        file_path = os.path.join(folder, filename)

        # Write file
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)

        # Hash it
        sha256 = _sha256(file_path)

        # Persist Evidence row + chain entry
        with get_db() as db:
            ev = Evidence(
                id=evidence_id,
                alert_id=alert_id,
                source_type=source_type,
                file_path=file_path,
                sha256_hash=sha256,
                description=description,
                collected_by=performed_by,
            )
            db.add(ev)

            _log_chain(
                db, evidence_id, "COLLECTED", performed_by,
                description,
                json.dumps({"file": filename, "sha256": sha256, "size_bytes": os.path.getsize(file_path)}),
            )

        logger.info(f"[Forensics] Evidence collected: {evidence_id} | {source_type} | SHA256={sha256[:16]}...")
        return _evidence_to_dict(ev)

    except Exception as e:
        logger.error(f"[Forensics] Failed to collect {source_type}: {e}")
        return None


def _sha256(file_path: str) -> str:
    """Compute SHA-256 of a file in 64 KB chunks (memory-safe for large files)."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _log_chain(db, evidence_id: str, action: str, performed_by: str,
               reason: str, detail: str = None):
    """Insert one ChainOfCustody row. Always called inside an open db session."""
    entry = ChainOfCustody(
        evidence_id=evidence_id,
        action=action,
        performed_by=performed_by,
        reason=reason,
        detail=detail,
    )
    db.add(entry)


def _evidence_to_dict(e: Evidence) -> Dict:
    return {
        "id": e.id,
        "alert_id": e.alert_id,
        "source_type": e.source_type,
        "file_path": e.file_path,
        "sha256_hash": e.sha256_hash,
        "description": e.description,
        "collected_at": e.collected_at.isoformat() if e.collected_at else None,
        "collected_by": e.collected_by,
    }


def _chain_to_dict(c: ChainOfCustody) -> Dict:
    return {
        "id": c.id,
        "evidence_id": c.evidence_id,
        "action": c.action,
        "performed_by": c.performed_by,
        "reason": c.reason,
        "detail": c.detail,
        "timestamp": c.timestamp.isoformat() if c.timestamp else None,
    }
