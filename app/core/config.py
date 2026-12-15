"""Application settings, read from environment variables (prefix FORENSIGHT_) or .env."""

from __future__ import annotations

import ipaddress
import logging
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SEVERITIES = ("info", "low", "medium", "high", "critical")

log = logging.getLogger(__name__)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FORENSIGHT_", env_file=".env", extra="ignore")

    # Core
    env: Literal["development", "production", "test"] = "development"
    secret_key: SecretStr = SecretStr("")
    db_url: str = ""
    data_dir: Path = PROJECT_ROOT / "data"
    rules_dir: Path = PROJECT_ROOT / "rules"
    model_path: Path = PROJECT_ROOT / "models" / "iforest.joblib"
    log_level: str = "INFO"
    log_json: bool = False
    access_token_minutes: int = 60
    bootstrap_admin_user: str = "admin"
    bootstrap_admin_password: SecretStr | None = None
    cors_origins: str = "http://localhost:8501"
    demo_mode: bool = False
    max_upload_mb: int = 50

    # Capture
    capture_interface: str | None = None
    capture_packets: int = 500
    capture_timeout: int = 10

    # Detection (thresholds apply per source within one time window)
    window_seconds: int = 60
    port_scan_threshold: int = 15
    host_sweep_threshold: int = 15
    brute_force_threshold: int = 10
    syn_flood_threshold: int = 200
    ddos_source_threshold: int = 20
    ml_enabled: bool = True
    ml_min_packets: int = 5

    # Active response — OFF by default; both flags must be flipped to enforce.
    active_response_enabled: bool = False
    active_response_dry_run: bool = True
    response_allowlist: str = ""

    # Threat intelligence
    intel_offline: bool = False
    intel_ttl_hours: int = 24
    abuseipdb_api_key: SecretStr | None = None
    otx_api_key: SecretStr | None = None

    # Notifications
    slack_webhook_url: SecretStr | None = None
    generic_webhook_url: SecretStr | None = None
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: SecretStr | None = None
    alert_email_to: str | None = None
    notify_min_severity: Literal["info", "low", "medium", "high", "critical"] = "high"

    # ── derived helpers ──────────────────────────────────────────────────────
    @property
    def database_url(self) -> str:
        return self.db_url or f"sqlite:///{(self.data_dir / 'forensight.db').as_posix()}"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowlist_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets = []
        for item in self.response_allowlist.split(","):
            if item.strip():
                nets.append(ipaddress.ip_network(item.strip(), strict=False))
        return nets


def _ensure_secret(s: Settings) -> Settings:
    if s.secret_key.get_secret_value():
        if len(s.secret_key.get_secret_value()) < 32 and s.env == "production":
            raise RuntimeError("FORENSIGHT_SECRET_KEY must be at least 32 characters in production")
        return s
    if s.env == "production":
        raise RuntimeError("FORENSIGHT_SECRET_KEY is required in production")
    # Development/test: ephemeral key, tokens die on restart. Never silently reuse a default.
    s.secret_key = SecretStr(secrets.token_urlsafe(48))
    log.warning("FORENSIGHT_SECRET_KEY not set; using an ephemeral key (tokens reset on restart)")
    return s


@lru_cache
def get_settings() -> Settings:
    return _ensure_secret(Settings())
