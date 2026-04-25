"""
services/threat_intel.py

Live threat intelligence feed manager.

Pulls from three real public sources on a configurable schedule and merges
results into the on-disk rule files that detection_engine.py uses:

  1. Emerging Threats — blocklist (free, no auth required)
     https://rules.emergingthreats.net/blockrules/compromised-ips.txt

  2. AbuseIPDB — top-1000 most-abused IPs (requires free API key)
     https://api.abuseipdb.com/api/v2/blacklist

  3. Feodo Tracker — C2 botnet IPs (free, no auth required)
     https://feodotracker.abuse.ch/downloads/ipblocklist.txt

All fetched IPs are merged into  data/rules/sigma/threat_intel.yml
which is the same YAML format that rule_loader.py already parses.

Usage:
    from app.services.threat_intel import ThreatIntelScheduler
    scheduler = ThreatIntelScheduler()
    scheduler.start()          # background thread, refreshes every N hours
    scheduler.stop()
    scheduler.refresh_now()    # blocking one-shot update
"""

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import FrozenSet, Set

import httpx
import yaml

from app.core.config import settings

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
_BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_RULES_DIR = os.path.join(_BASE_DIR, "data", "rules", "sigma")
_INTEL_RULE_FILE = os.path.join(_RULES_DIR, "threat_intel.yml")
_CACHE_FILE = os.path.join(_BASE_DIR, "data", "threat_intel_cache.txt")

# --------------------------------------------------------------------------- #
# Feed definitions
# --------------------------------------------------------------------------- #
_EMERGING_THREATS_URL = (
    "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
)
_FEODO_TRACKER_URL = (
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
)
_ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/blacklist"

# Lines beginning with these characters are comments / headers in the feeds
_COMMENT_CHARS = ("#", ";", "//", " ")

# Fetch timeout per source (seconds)
_HTTP_TIMEOUT = 15


# --------------------------------------------------------------------------- #
# Public scheduler
# --------------------------------------------------------------------------- #

class ThreatIntelScheduler:
    """
    Background thread that refreshes threat intelligence on a fixed interval.

    The interval is controlled by ``THREAT_INTEL_REFRESH_HOURS`` in .env
    (default: 6 hours).  Set to 0 to disable automatic refresh.
    """

    def __init__(self):
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._last_refresh: datetime | None = None
        self._ip_count: int = 0

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            logger.info("[ThreatIntel] Scheduler already running")
            return

        interval_hours = getattr(settings, "threat_intel_refresh_hours", 6)
        if interval_hours <= 0:
            logger.info("[ThreatIntel] Auto-refresh disabled (THREAT_INTEL_REFRESH_HOURS=0)")
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            args=(interval_hours,),
            daemon=True,
            name="threat-intel-refresh",
        )
        self._thread.start()
        logger.info(f"[ThreatIntel] Scheduler started — refresh every {interval_hours}h")

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("[ThreatIntel] Scheduler stopped")

    def refresh_now(self) -> dict:
        """Blocking refresh. Returns a summary dict."""
        with self._lock:
            return self._do_refresh()

    def status(self) -> dict:
        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "last_refresh": self._last_refresh.isoformat() if self._last_refresh else None,
            "ip_count": self._ip_count,
            "intel_rule_file": _INTEL_RULE_FILE,
        }

    # ------------------------------------------------------------------ #
    # Internal
    # ------------------------------------------------------------------ #

    def _loop(self, interval_hours: int) -> None:
        # First run immediately at startup
        with self._lock:
            self._do_refresh()

        interval_seconds = interval_hours * 3600
        while not self._stop_event.wait(timeout=interval_seconds):
            with self._lock:
                self._do_refresh()

    def _do_refresh(self) -> dict:
        logger.info("[ThreatIntel] Starting feed refresh …")
        all_ips: Set[str] = set()
        sources_ok: list[str] = []
        sources_failed: list[str] = []

        # 1 — Emerging Threats
        ips = _fetch_plaintext_feed(_EMERGING_THREATS_URL, "EmergingThreats")
        if ips is not None:
            all_ips.update(ips)
            sources_ok.append("EmergingThreats")
        else:
            sources_failed.append("EmergingThreats")

        # 2 — Feodo Tracker
        ips = _fetch_plaintext_feed(_FEODO_TRACKER_URL, "FeodoTracker")
        if ips is not None:
            all_ips.update(ips)
            sources_ok.append("FeodoTracker")
        else:
            sources_failed.append("FeodoTracker")

        # 3 — AbuseIPDB (only if key is configured)
        abuseipdb_key = getattr(settings, "abuseipdb_api_key", "") or ""
        if abuseipdb_key:
            ips = _fetch_abuseipdb(abuseipdb_key)
            if ips is not None:
                all_ips.update(ips)
                sources_ok.append("AbuseIPDB")
            else:
                sources_failed.append("AbuseIPDB")
        else:
            logger.debug("[ThreatIntel] AbuseIPDB skipped — ABUSEIPDB_API_KEY not set")

        # Merge with any previously-cached IPs so we don't lose coverage
        # when a feed is temporarily unreachable
        cached = _load_cache()
        all_ips.update(cached)

        # Write updated cache
        _save_cache(all_ips)

        # Write YAML rule file
        _write_rule_file(frozenset(all_ips))

        self._last_refresh = datetime.now(timezone.utc)
        self._ip_count = len(all_ips)

        summary = {
            "refreshed_at": self._last_refresh.isoformat(),
            "total_ips": self._ip_count,
            "sources_ok": sources_ok,
            "sources_failed": sources_failed,
        }
        logger.info(
            f"[ThreatIntel] Refresh complete — {self._ip_count} IPs "
            f"(ok: {sources_ok}, failed: {sources_failed})"
        )
        return summary


# --------------------------------------------------------------------------- #
# Feed fetchers
# --------------------------------------------------------------------------- #

def _fetch_plaintext_feed(url: str, label: str) -> Set[str] | None:
    """
    Download a newline-separated plaintext IP list.
    Returns a set of IP strings, or None on failure.
    """
    try:
        with httpx.Client(timeout=_HTTP_TIMEOUT, follow_redirects=True) as client:
            response = client.get(url)
            response.raise_for_status()

        ips: Set[str] = set()
        for raw_line in response.text.splitlines():
            line = raw_line.strip()
            if not line or line[0] in _COMMENT_CHARS:
                continue
            # Some feeds include CIDR ranges — skip non-plain IPs for now
            if "/" in line:
                continue
            if _looks_like_ip(line):
                ips.add(line)

        logger.info(f"[ThreatIntel] {label}: fetched {len(ips)} IPs from {url}")
        return ips

    except Exception as exc:
        logger.warning(f"[ThreatIntel] {label} fetch failed: {exc}")
        return None


def _fetch_abuseipdb(api_key: str) -> Set[str] | None:
    """
    Fetch the top 10 000 most-reported IPs from AbuseIPDB v2 blacklist endpoint.
    Requires a free account API key: https://www.abuseipdb.com/register
    """
    try:
        headers = {"Accept": "application/json", "Key": api_key}
        params = {"confidenceMinimum": "90", "limit": "10000"}
        with httpx.Client(timeout=_HTTP_TIMEOUT) as client:
            response = client.get(_ABUSEIPDB_URL, headers=headers, params=params)
            response.raise_for_status()

        data = response.json()
        ips: Set[str] = set()
        for entry in data.get("data", []):
            ip = entry.get("ipAddress", "").strip()
            if ip and _looks_like_ip(ip):
                ips.add(ip)

        logger.info(f"[ThreatIntel] AbuseIPDB: fetched {len(ips)} IPs")
        return ips

    except Exception as exc:
        logger.warning(f"[ThreatIntel] AbuseIPDB fetch failed: {exc}")
        return None


# --------------------------------------------------------------------------- #
# Cache helpers
# --------------------------------------------------------------------------- #

def _load_cache() -> Set[str]:
    if not os.path.exists(_CACHE_FILE):
        return set()
    try:
        with open(_CACHE_FILE, "r", encoding="utf-8") as f:
            return {line.strip() for line in f if line.strip()}
    except Exception as exc:
        logger.warning(f"[ThreatIntel] Cache read failed: {exc}")
        return set()


def _save_cache(ips: Set[str]) -> None:
    os.makedirs(os.path.dirname(_CACHE_FILE), exist_ok=True)
    try:
        with open(_CACHE_FILE, "w", encoding="utf-8") as f:
            for ip in sorted(ips):
                f.write(ip + "\n")
    except Exception as exc:
        logger.warning(f"[ThreatIntel] Cache write failed: {exc}")


# --------------------------------------------------------------------------- #
# Rule file writer
# --------------------------------------------------------------------------- #

def _write_rule_file(ips: FrozenSet[str]) -> None:
    os.makedirs(_RULES_DIR, exist_ok=True)
    rule = {
        "title": "Live Threat Intelligence Block List",
        "description": (
            "Automatically refreshed from Emerging Threats, Feodo Tracker, "
            "and AbuseIPDB.  Do not edit by hand — changes are overwritten on "
            "the next refresh cycle."
        ),
        "updated": datetime.now(timezone.utc).isoformat(),
        "ip_count": len(ips),
        "detection": {
            "ips": sorted(ips),
        },
    }
    try:
        with open(_INTEL_RULE_FILE, "w", encoding="utf-8") as f:
            yaml.dump(rule, f, default_flow_style=False, allow_unicode=True)
        logger.debug(f"[ThreatIntel] Wrote {len(ips)} IPs to {_INTEL_RULE_FILE}")
    except Exception as exc:
        logger.error(f"[ThreatIntel] Failed to write rule file: {exc}")


# --------------------------------------------------------------------------- #
# Utility
# --------------------------------------------------------------------------- #

def _looks_like_ip(value: str) -> bool:
    """Quick sanity check — rejects obvious non-IPs without full validation."""
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# Module-level singleton (imported by main.py)
# --------------------------------------------------------------------------- #
threat_intel_scheduler = ThreatIntelScheduler()
