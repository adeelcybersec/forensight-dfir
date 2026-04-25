import json
import os
import logging
from typing import Set

from app.core.config import settings

logger = logging.getLogger(__name__)


def _ensure_file():
    path = settings.blocklist_file
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"ips": []}, f)


def load_blocked() -> Set[str]:
    _ensure_file()
    try:
        with open(settings.blocklist_file, "r", encoding="utf-8") as f:
            return set(json.load(f).get("ips", []))
    except Exception as e:
        logger.warning(f"[Blocklist] Read error: {e}")
        return set()


def save_blocked(ips: Set[str]):
    _ensure_file()
    try:
        with open(settings.blocklist_file, "w", encoding="utf-8") as f:
            json.dump({"ips": sorted(ips)}, f, indent=2)
    except Exception as e:
        logger.error(f"[Blocklist] Write error: {e}")


def add_ip(ip: str) -> bool:
    """Add IP to blocklist. Returns True if newly added, False if already present."""
    blocked = load_blocked()
    if ip in blocked:
        return False
    blocked.add(ip)
    save_blocked(blocked)
    logger.info(f"[Blocklist] Added {ip}")
    return True


def is_blocked(ip: str) -> bool:
    return ip in load_blocked()
