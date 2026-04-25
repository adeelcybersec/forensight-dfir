import sys
from pathlib import Path
from typing import Optional

from pydantic_settings import BaseSettings


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _resolve_path(value: str) -> str:
    path = Path(value)
    if path.is_absolute():
        return str(path)
    return str((PROJECT_ROOT / path).resolve())


def _default_db_url() -> str:
    return f"sqlite:///{(PROJECT_ROOT / 'forensight.db').as_posix()}"


def _default_interface() -> str:
    return "Wi-Fi" if sys.platform.startswith("win") else "eth0"


class Settings(BaseSettings):
    # Database
    db_url: str = _default_db_url()

    # Security
    secret_key: str = "forensight-dev-secret"

    # ML anomaly detection
    ml_threshold: float = 0.50
    ml_model_path: str = "app/ml/models/anomaly_model.pkl"

    # Network collection
    network_range: str = "192.168.1.0/24"
    packet_capture_interface: str = _default_interface()
    packet_capture_limit: int = 200
    monitor_interval_seconds: int = 15
    log_dir: str = "./data/logs"

    # Detection thresholds
    brute_force_threshold: int = 15
    port_scan_threshold: int = 12
    flood_packet_threshold: int = 80
    ddos_packet_threshold: int = 120
    ddos_unique_source_threshold: int = 5
    alert_cooldown_seconds: int = 300

    # Response
    active_response: bool = False

    # Alerting
    slack_webhook_url: Optional[str] = None

    # Storage
    blocklist_file: str = "./data/evidence/blocked_ips.json"

    # Threat intelligence feeds
    threat_intel_refresh_hours: int = 6   # 0 = disable auto-refresh
    abuseipdb_api_key: str = ""           # free key at abuseipdb.com

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
settings.ml_model_path = _resolve_path(settings.ml_model_path)
settings.log_dir = _resolve_path(settings.log_dir)
settings.blocklist_file = _resolve_path(settings.blocklist_file)

if settings.db_url.startswith("sqlite:///./"):
    db_file = settings.db_url.removeprefix("sqlite:///./")
    settings.db_url = f"sqlite:///{(PROJECT_ROOT / db_file).as_posix()}"
