"""Security-relevant service logic: passwords, tokens, response safety, custody, intel, report."""

from __future__ import annotations

import hashlib
import io
import zipfile

import httpx
import pytest
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import create_access_token, decode_token, hash_password, verify_password
from app.db import CustodyEntry, ResponseAction, get_sessionmaker, init_engine
from app.services import forensics, intel, response


@pytest.fixture
def db() -> Session:
    init_engine(get_settings().database_url)
    s = get_sessionmaker()()
    yield s
    s.rollback()
    s.close()


def test_password_hash_roundtrip_and_salt():
    h1, h2 = hash_password("s3cret-password", 1000), hash_password("s3cret-password", 1000)
    assert h1 != h2  # random salt
    assert verify_password("s3cret-password", h1)
    assert not verify_password("wrong", h1)
    assert not verify_password("x", "garbage")


def test_token_roundtrip_and_tamper():
    tok = create_access_token("alice", "analyst")
    assert decode_token(tok)["role"] == "analyst"
    assert decode_token(tok[:-2] + "xx") is None
    assert decode_token(create_access_token("alice", "analyst", minutes=-1)) is None


@pytest.mark.parametrize(
    "ip",
    [
        "any",
        "0.0.0.0",
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.1",
        "169.254.1.1",
        "224.0.0.1",
        "::1",
        "1.2.3.0/24",
        "8.8.8.8; rm -rf /",
    ],
)
def test_response_refuses_unsafe_targets(db, ip):
    s = Settings(env="test", active_response_enabled=True, active_response_dry_run=False)
    assert response.block_ip(db, ip, "test", "tester", s).mode == "refused"


def test_response_allowlist_and_modes(db, monkeypatch):
    calls = []
    monkeypatch.setattr(response.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    off = Settings(env="test")
    assert response.block_ip(db, "8.8.8.8", "t", "x", off).mode == "recommended"
    dry = Settings(env="test", active_response_enabled=True)
    d = response.block_ip(db, "8.8.8.8", "t", "x", dry)
    assert d.mode == "dry_run" and "8.8.8.8" in d.detail and calls == []
    allow = Settings(
        env="test",
        active_response_enabled=True,
        active_response_dry_run=False,
        response_allowlist="8.8.8.0/24",
    )
    assert response.block_ip(db, "8.8.8.8", "t", "x", allow).mode == "refused"
    live = Settings(env="test", active_response_enabled=True, active_response_dry_run=False)
    assert response.block_ip(db, "8.8.4.4", "t", "x", live).mode == "enforced"
    assert len(calls) == 1 and "8.8.4.4" in " ".join(calls[0])
    assert db.query(ResponseAction).count() == 4


def test_evidence_hashes_custody_chain_and_tamper_detection(db):
    ev = forensics.store_evidence(db, b"hello evidence", "../../etc/passwd", "upload", "examiner1")
    assert ev.name == "passwd"  # traversal stripped
    assert ev.sha256 == hashlib.sha256(b"hello evidence").hexdigest()
    assert ev.md5 == hashlib.md5(b"hello evidence").hexdigest()
    assert forensics.verify_evidence(db, ev, "examiner1")["status"] == "INTACT"
    assert forensics.verify_chain(db)["valid"]

    path = forensics.evidence_path(ev)
    path.chmod(0o644)
    path.write_bytes(b"tampered")
    assert forensics.verify_evidence(db, ev, "examiner1")["status"] == "MODIFIED"

    # Raw SQL edit (bypassing the ORM guard) must break the hash chain.
    db.flush()
    db.execute(
        CustodyEntry.__table__.update().where(CustodyEntry.id == 1).values(examiner="mallory")
    )
    assert forensics.verify_chain(db) == {
        "valid": False,
        "entries_checked": 0,
        "broken_at_entry": 1,
    }


def test_custody_rows_cannot_be_deleted_via_orm(db):
    ev = forensics.store_evidence(db, b"x", "a.bin", "upload", "e")
    entry = db.query(CustodyEntry).filter_by(evidence_id=ev.id).first()
    db.delete(entry)
    with pytest.raises(PermissionError):
        db.flush()


def test_export_bundle_contains_manifest_and_files(db):
    ev = forensics.store_evidence(db, b"pcap-bytes", "cap.pcap", "pcap", "e")
    data = forensics.export_bundle(db, [ev], "e", "court request")
    zf = zipfile.ZipFile(io.BytesIO(data))
    names = zf.namelist()
    assert "manifest.json" in names and f"evidence/{ev.id}/cap.pcap" in names
    assert b'"action": "EXPORTED"' in zf.read("manifest.json")


def test_intel_feed_parse_ttl_and_offline_lookup(db):
    assert intel.parse_ip_list("# c\n1.2.3.4\n10.0.0.0/8\nbad\n5.6.7.8 # x\n") == {
        "1.2.3.4",
        "5.6.7.8",
    }
    intel.replace_feed(db, "feodotracker", {"1.2.3.4"}, ttl_hours=1)
    intel.replace_feed(db, "old", {"9.9.9.9"}, ttl_hours=-1)  # already expired
    assert intel.active_indicators(db) == {"1.2.3.4": "feodotracker"}
    s = Settings(env="test", intel_offline=True, abuseipdb_api_key="k")
    r = intel.lookup_ip(db, "1.2.3.4", s)
    assert r["feed_match"] == "feodotracker" and "offline" in r["providers"]["abuseipdb"]["error"]
    with pytest.raises(ValueError):
        intel.lookup_ip(db, "not-an-ip", s)


def test_intel_lookup_handles_rate_limit_and_caches(db):
    s = Settings(env="test", intel_offline=False, abuseipdb_api_key="k")
    responses = iter(
        [httpx.Response(429), httpx.Response(200, json={"data": {"abuseConfidenceScore": 90}})]
    )
    client = httpx.Client(transport=httpx.MockTransport(lambda req: next(responses)))
    assert (
        "rate limited"
        in intel.lookup_ip(db, "8.8.8.8", s, client)["providers"]["abuseipdb"]["error"]
    )
    assert (
        intel.lookup_ip(db, "8.8.8.8", s, client)["providers"]["abuseipdb"]["abuse_confidence"]
        == 90
    )
    db.flush()
    # Third call is served from cache: the mock transport would raise StopIteration otherwise.
    assert intel.lookup_ip(db, "8.8.8.8", s, client)["providers"]["abuseipdb"]["cached"] is True


def test_refresh_feeds_survives_network_failure(db):
    def handler(req):
        raise httpx.ConnectError("down")

    s = Settings(env="test", intel_offline=False)
    out = intel.refresh_feeds(db, s, httpx.Client(transport=httpx.MockTransport(handler)))
    assert all("failed" in v for v in out["sources"].values())
