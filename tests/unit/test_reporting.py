from pathlib import Path

from fastapi.testclient import TestClient

from app.api.endpoints import evidence as evidence_endpoint
from app.main import app


def test_report_endpoint_returns_pdf_with_required_sections(monkeypatch):
    reports_dir = Path.cwd() / "data" / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    before = {path.name for path in reports_dir.glob("forensight_report_*.pdf")}
    monkeypatch.setattr(evidence_endpoint, "_REPORTS_DIR", str(reports_dir))
    monkeypatch.setattr(
        evidence_endpoint,
        "get_all_alerts",
        lambda limit=100: [
            {
                "type": "port_scan",
                "severity": "critical",
                "source": "192.168.1.99",
                "target": "192.168.1.10",
                "ml_score": 0.89,
                "created_at": "2026-04-22T13:00:00",
            },
            {
                "type": "ml_anomaly",
                "severity": "high",
                "source": "192.168.1.99",
                "target": "192.168.1.10",
                "ml_score": 0.93,
                "created_at": "2026-04-22T13:00:10",
            },
        ],
    )
    monkeypatch.setattr(
        evidence_endpoint,
        "get_all_evidence",
        lambda limit=100: [
            {
                "id": "abc12345-xxxx-yyyy-zzzz-1234567890ab",
                "source_type": "packet_log",
                "sha256_hash": "a" * 64,
                "collected_at": "2026-04-22T13:00:20",
            }
        ],
    )
    monkeypatch.setattr(
        evidence_endpoint,
        "get_chain_of_custody",
        lambda evidence_id: [
            {
                "evidence_id": evidence_id,
                "action": "COLLECTED",
                "performed_by": "system",
                "reason": "Alert triggered",
                "timestamp": "2026-04-22T13:00:21",
            }
        ],
    )

    with TestClient(app) as client:
        response = client.get("/evidence/report/generate")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/pdf")
    assert b"Incident Summary" in response.content
    assert b"Attack Timeline" in response.content
    assert b"Evidence Manifest" in response.content
    assert b"Chain of Custody Log" in response.content

    after = {path.name for path in reports_dir.glob("forensight_report_*.pdf")}
    created = after - before
    for filename in created:
        try:
            (reports_dir / filename).unlink()
        except OSError:
            pass
