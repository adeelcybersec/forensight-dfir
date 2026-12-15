"""Evidence store: hashing (SHA-256 + MD5), hash-chained custody log, verification, export."""

from __future__ import annotations

import hashlib
import io
import json
import re
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db import CustodyEntry, Evidence, utcnow

GENESIS = "0" * 64
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str) -> str:
    """Strip directories and unusual characters so uploads cannot escape the evidence dir."""
    base = Path(name).name or "evidence.bin"
    return _SAFE_NAME.sub("_", base)[:120]


def hash_bytes(data: bytes) -> tuple[str, str]:
    return hashlib.sha256(data).hexdigest(), hashlib.md5(data, usedforsecurity=False).hexdigest()


def hash_file(path: Path) -> tuple[str, str]:
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


def _entry_hash(
    prev: str, evidence_id: str, action: str, examiner: str, reason: str, ts: datetime
) -> str:
    material = "|".join([prev, evidence_id, action, examiner, reason, ts.isoformat()])
    return hashlib.sha256(material.encode()).hexdigest()


def log_custody(
    db: Session, evidence_id: str, action: str, examiner: str, reason: str = ""
) -> CustodyEntry:
    last = db.scalars(select(CustodyEntry).order_by(CustodyEntry.id.desc()).limit(1)).first()
    prev = last.entry_hash if last else GENESIS
    ts = utcnow()
    entry = CustodyEntry(
        evidence_id=evidence_id,
        action=action,
        examiner=examiner,
        reason=reason,
        timestamp=ts,
        prev_hash=prev,
        entry_hash=_entry_hash(prev, evidence_id, action, examiner, reason, ts),
    )
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session) -> dict[str, Any]:
    """Recompute every link. Any edited, inserted or deleted row breaks the chain."""
    prev = GENESIS
    count = 0
    for e in db.scalars(select(CustodyEntry).order_by(CustodyEntry.id)):
        expected = _entry_hash(prev, e.evidence_id, e.action, e.examiner, e.reason, e.timestamp)
        if e.prev_hash != prev or e.entry_hash != expected:
            return {"valid": False, "entries_checked": count, "broken_at_entry": e.id}
        prev = e.entry_hash
        count += 1
    return {"valid": True, "entries_checked": count, "head": prev}


def store_evidence(
    db: Session,
    data: bytes,
    name: str,
    kind: str,
    examiner: str,
    description: str = "",
    incident_id: int | None = None,
    is_demo: bool = False,
) -> Evidence:
    s = get_settings()
    evidence_id = str(uuid.uuid4())
    rel = Path(evidence_id) / safe_filename(name)
    path = s.evidence_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o444)  # read-only on disk; integrity is still proven by hashes, not perms
    sha256, md5 = hash_bytes(data)
    ev = Evidence(
        id=evidence_id,
        name=safe_filename(name),
        kind=kind,
        stored_path=rel.as_posix(),
        size_bytes=len(data),
        sha256=sha256,
        md5=md5,
        collected_by=examiner,
        description=description,
        incident_id=incident_id,
        is_demo=is_demo,
    )
    db.add(ev)
    db.flush()
    log_custody(
        db, evidence_id, "COLLECTED", examiner, f"sha256={sha256} md5={md5} size={len(data)}"
    )
    return ev


def evidence_path(ev: Evidence) -> Path:
    base = get_settings().evidence_dir.resolve()
    path = (base / ev.stored_path).resolve()
    if base not in path.parents:  # defence in depth against path traversal
        raise ValueError("evidence path escapes the evidence directory")
    return path


def verify_evidence(db: Session, ev: Evidence, examiner: str) -> dict[str, Any]:
    path = evidence_path(ev)
    if not path.exists():
        log_custody(db, ev.id, "VERIFY_FAILED", examiner, "file missing")
        return {"status": "MISSING", "evidence_id": ev.id}
    sha256, md5 = hash_file(path)
    ok = sha256 == ev.sha256 and md5 == ev.md5
    log_custody(db, ev.id, "VERIFIED" if ok else "VERIFY_FAILED", examiner, f"sha256={sha256}")
    return {
        "status": "INTACT" if ok else "MODIFIED",
        "evidence_id": ev.id,
        "expected_sha256": ev.sha256,
        "actual_sha256": sha256,
    }


def export_bundle(db: Session, items: list[Evidence], examiner: str, reason: str) -> bytes:
    """ZIP containing the files, a hash manifest and the custody log for each item."""
    buf = io.BytesIO()
    manifest = []
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for ev in items:
            log_custody(db, ev.id, "EXPORTED", examiner, reason)
            path = evidence_path(ev)
            if path.exists():
                zf.write(path, f"evidence/{ev.id}/{ev.name}")
            custody = [
                {
                    "action": c.action,
                    "examiner": c.examiner,
                    "reason": c.reason,
                    "timestamp": c.timestamp.isoformat() + "Z",
                    "entry_hash": c.entry_hash,
                }
                for c in db.scalars(
                    select(CustodyEntry)
                    .where(CustodyEntry.evidence_id == ev.id)
                    .order_by(CustodyEntry.id)
                )
            ]
            manifest.append(
                {
                    "id": ev.id,
                    "name": ev.name,
                    "sha256": ev.sha256,
                    "md5": ev.md5,
                    "size_bytes": ev.size_bytes,
                    "collected_by": ev.collected_by,
                    "collected_at": ev.collected_at.isoformat() + "Z",
                    "custody": custody,
                }
            )
        zf.writestr(
            "manifest.json",
            json.dumps(
                {
                    "exported_by": examiner,
                    "exported_at": utcnow().isoformat() + "Z",
                    "items": manifest,
                },
                indent=2,
            ),
        )
    return buf.getvalue()
