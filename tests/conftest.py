from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

ADMIN_PW = "correct-horse-battery-staple"


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch) -> Iterator[None]:
    """Every test gets an isolated data dir and DB, offline intel and no network calls."""
    monkeypatch.setenv("FORENSIGHT_ENV", "test")
    monkeypatch.setenv("FORENSIGHT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("FORENSIGHT_DB_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    monkeypatch.setenv("FORENSIGHT_SECRET_KEY", "x" * 48)
    monkeypatch.setenv("FORENSIGHT_INTEL_OFFLINE", "true")
    monkeypatch.setenv("FORENSIGHT_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PW)
    monkeypatch.setenv("FORENSIGHT_ML_ENABLED", "false")
    for key in (
        "FORENSIGHT_DEMO_MODE",
        "FORENSIGHT_ACTIVE_RESPONSE_ENABLED",
        "FORENSIGHT_SLACK_WEBHOOK_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    os.makedirs(tmp_path / "data", exist_ok=True)
    from app.core.config import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client() -> Iterator[TestClient]:
    from app.api.deps import limiter
    from app.main import create_app

    limiter.reset()
    with TestClient(create_app()) as c:
        yield c


def _token(c: TestClient, user: str, pw: str) -> dict[str, str]:
    r = c.post("/api/v1/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def admin(client: TestClient) -> dict[str, str]:
    return _token(client, "admin", ADMIN_PW)


@pytest.fixture
def make_user(client: TestClient, admin):
    def _make(role: str) -> dict[str, str]:
        name, pw = f"user_{role}", "a-long-enough-password"
        r = client.post(
            "/api/v1/auth/users",
            json={"username": name, "password": pw, "role": role},
            headers=admin,
        )
        assert r.status_code == 201, r.text
        return _token(client, name, pw)

    return _make
