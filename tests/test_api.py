"""API tests: authentication, authorisation, ingest, cases, evidence, reports."""

from __future__ import annotations

from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap


def _scan_pcap(tmp_path) -> bytes:
    pkts = []
    for p in range(1, 60):
        pkt = IP(src="203.0.113.50", dst="10.0.0.5") / TCP(sport=40000 + p, dport=p, flags="S")
        pkt.time = 1_700_000_000 + p * 0.01
        pkts.append(pkt)
    path = tmp_path / "scan.pcap"
    wrpcap(str(path), pkts)
    return path.read_bytes()


def test_health_is_public(client):
    assert client.get("/api/v1/health").json()["status"] == "ok"


def test_every_data_endpoint_requires_auth(client):
    for path in (
        "/api/v1/alerts",
        "/api/v1/incidents",
        "/api/v1/evidence",
        "/api/v1/stats/overview",
        "/api/v1/attack/coverage",
        "/api/v1/settings",
        "/api/v1/intel/status",
    ):
        assert client.get(path).status_code == 401, path


def test_security_headers(client):
    r = client.get("/api/v1/health")
    assert (
        r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    )


def test_no_public_self_registration(client):
    r = client.post(
        "/api/v1/auth/users", json={"username": "eve", "password": "x" * 20, "role": "admin"}
    )
    assert r.status_code == 401


def test_bad_login_and_rate_limit(client):
    codes = [
        client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "nope"}
        ).status_code
        for _ in range(12)
    ]
    assert codes[0] == 401 and 429 in codes


def test_roles_enforced(client, make_user):
    viewer = make_user("viewer")
    assert client.get("/api/v1/alerts", headers=viewer).status_code == 200
    assert (
        client.post(
            "/api/v1/response/block", json={"ip": "8.8.8.8", "reason": "x" * 5}, headers=viewer
        ).status_code
        == 403
    )
    assert (
        client.post("/api/v1/incidents", json={"title": "abc"}, headers=viewer).status_code == 403
    )


def test_weak_password_rejected(client, admin):
    r = client.post(
        "/api/v1/auth/users",
        json={"username": "bob", "password": "short", "role": "viewer"},
        headers=admin,
    )
    assert r.status_code == 422


def test_pcap_upload_end_to_end(client, admin, tmp_path):
    r = client.post(
        "/api/v1/analysis/pcap", files={"file": ("scan.pcap", _scan_pcap(tmp_path))}, headers=admin
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["alerts"] >= 1 and body["incident_id"] and len(body["sha256"]) == 64
    # Private attacker addresses are never blocked; this one is TEST-NET (reserved) -> refused.
    assert all(a["mode"] in ("refused", "recommended") for a in body["response_actions"])

    alerts = client.get("/api/v1/alerts", params={"technique": "T1046"}, headers=admin).json()
    assert alerts and alerts[0]["src_ip"] == "203.0.113.50"

    inc = client.get(f"/api/v1/incidents/{body['incident_id']}", headers=admin).json()
    assert inc["evidence"][0]["sha256"] == body["sha256"]

    r = client.patch(
        f"/api/v1/incidents/{inc['id']}",
        json={"status": "investigating", "assignee": "admin"},
        headers=admin,
    )
    assert r.json()["status"] == "investigating"
    client.post(
        f"/api/v1/incidents/{inc['id']}/notes", json={"body": "Scan from TEST-NET"}, headers=admin
    )

    pdf = client.get(f"/api/v1/incidents/{inc['id']}/report.pdf", headers=admin)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")

    custody = client.get(f"/api/v1/evidence/{body['evidence_id']}/custody", headers=admin).json()
    assert [c["action"] for c in custody] == ["COLLECTED", "ANALYZED"]
    assert client.get("/api/v1/evidence/custody/verify", headers=admin).json()["valid"] is True

    cov = client.get("/api/v1/attack/coverage", headers=admin).json()
    assert next(t for t in cov["techniques"] if t["id"] == "T1046")["alerts"] >= 1


def test_non_pcap_upload_rejected(client, admin):
    r = client.post(
        "/api/v1/analysis/pcap", files={"file": ("x.pcap", b"MZ not a pcap")}, headers=admin
    )
    assert r.status_code == 415


def test_block_endpoint_validates_input(client, admin):
    r = client.post("/api/v1/response/block", json={"ip": "any", "reason": "test"}, headers=admin)
    assert r.json()["mode"] == "refused"


def test_settings_never_leak_secrets(client, admin):
    body = client.get("/api/v1/settings", headers=admin).text
    assert "x" * 48 not in body and "correct-horse" not in body


def test_evidence_upload_and_export(client, admin):
    r = client.post("/api/v1/evidence", files={"file": ("notes.txt", b"evidence")}, headers=admin)
    assert r.status_code == 201
    eid = r.json()["id"]
    assert client.post(f"/api/v1/evidence/{eid}/verify", headers=admin).json()["status"] == "INTACT"
    z = client.post(
        "/api/v1/evidence/export",
        json={"evidence_ids": [eid], "reason": "case file"},
        headers=admin,
    )
    assert z.status_code == 200 and z.content[:2] == b"PK"
