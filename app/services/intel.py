"""Threat intelligence: free IP feeds with expiry, plus cached per-IP lookups.

Feeds (no key):   abuse.ch Feodo Tracker (botnet C2), Emerging Threats compromised IPs.
Lookups (key):    AbuseIPDB /check, AlienVault OTX /indicators/IPv4/general.
Every network call is optional: offline mode, missing keys, timeouts and HTTP 429 all
degrade to "use what is cached" instead of failing the request.
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db import IntelIndicator, IntelLookupCache, utcnow

log = logging.getLogger(__name__)

FEEDS = {
    "feodotracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "emergingthreats": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
}
TIMEOUT = httpx.Timeout(15.0)
USER_AGENT = "ForenSight-DFIR/1.0 (+https://github.com/adeelcybersec/forensight-dfir)"


def parse_ip_list(text: str) -> set[str]:
    ips = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            ips.add(str(ipaddress.ip_address(line)))
        except ValueError:
            continue  # CIDRs and junk lines are skipped
    return ips


def replace_feed(db: Session, source: str, ips: set[str], ttl_hours: int) -> int:
    now = utcnow()
    db.execute(delete(IntelIndicator).where(IntelIndicator.source == source))
    db.add_all(
        IntelIndicator(
            value=ip, source=source, fetched_at=now, expires_at=now + timedelta(hours=ttl_hours)
        )
        for ip in ips
    )
    return len(ips)


def refresh_feeds(
    db: Session, settings: Settings, client: httpx.Client | None = None
) -> dict[str, Any]:
    if settings.intel_offline:
        return {"status": "offline", "sources": {}}
    result: dict[str, Any] = {}
    own = client is None
    client = client or httpx.Client(timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
    try:
        for name, url in FEEDS.items():
            try:
                r = client.get(url)
                r.raise_for_status()
                result[name] = replace_feed(
                    db, name, parse_ip_list(r.text), settings.intel_ttl_hours
                )
            except httpx.HTTPError as exc:
                log.warning("feed %s failed: %s", name, exc)
                result[name] = f"failed ({type(exc).__name__}); previous data kept"
    finally:
        if own:
            client.close()
    return {"status": "ok", "sources": result}


def active_indicators(db: Session) -> dict[str, str]:
    """IP -> feed name for every indicator that has not expired."""
    now = utcnow()
    rows = db.execute(
        select(IntelIndicator.value, IntelIndicator.source).where(IntelIndicator.expires_at > now)
    )
    return {value: source for value, source in rows}


def feed_status(db: Session) -> list[dict[str, Any]]:
    out = []
    for source in sorted({s for (s,) in db.execute(select(IntelIndicator.source).distinct())}):
        rows = db.scalars(select(IntelIndicator).where(IntelIndicator.source == source)).all()
        out.append(
            {
                "source": source,
                "indicators": len(rows),
                "fetched_at": max(r.fetched_at for r in rows).isoformat() + "Z",
                "expires_at": max(r.expires_at for r in rows).isoformat() + "Z",
            }
        )
    return out


def _cached(db: Session, ip: str, provider: str, ttl_hours: int) -> dict[str, Any] | None:
    row = db.scalars(
        select(IntelLookupCache)
        .where(IntelLookupCache.indicator == ip, IntelLookupCache.provider == provider)
        .order_by(IntelLookupCache.id.desc())
        .limit(1)
    ).first()
    if row and row.fetched_at > utcnow() - timedelta(hours=ttl_hours):
        return {**row.data, "cached": True}
    return None


def _remote(
    db: Session, client: httpx.Client, ip: str, provider: str, url: str, headers: dict, params: dict
) -> dict[str, Any]:
    try:
        r = client.get(url, headers=headers, params=params)
        if r.status_code == 429:
            return {"error": "rate limited by provider; try later"}
        r.raise_for_status()
        body = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"lookup failed ({type(exc).__name__})"}
    if provider == "abuseipdb":
        d = body.get("data", {})
        data = {
            "abuse_confidence": d.get("abuseConfidenceScore"),
            "total_reports": d.get("totalReports"),
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "last_reported": d.get("lastReportedAt"),
        }
    else:
        data = {
            "pulse_count": (body.get("pulse_info") or {}).get("count"),
            "country": body.get("country_name"),
            "asn": body.get("asn"),
        }
    db.add(IntelLookupCache(indicator=ip, provider=provider, data=data))
    return data


def lookup_ip(
    db: Session, ip: str, settings: Settings, client: httpx.Client | None = None
) -> dict[str, Any]:
    addr = str(ipaddress.ip_address(ip))  # raises ValueError for invalid input
    feeds = active_indicators(db)
    result: dict[str, Any] = {
        "ip": addr,
        "is_private": ipaddress.ip_address(addr).is_private,
        "feed_match": feeds.get(addr),
        "providers": {},
    }
    if result["is_private"]:
        return result
    providers = []
    if settings.abuseipdb_api_key:
        providers.append(
            (
                "abuseipdb",
                "https://api.abuseipdb.com/api/v2/check",
                {
                    "Key": settings.abuseipdb_api_key.get_secret_value(),
                    "Accept": "application/json",
                },
                {"ipAddress": addr, "maxAgeInDays": "90"},
            )
        )
    if settings.otx_api_key:
        providers.append(
            (
                "otx",
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{addr}/general",
                {"X-OTX-API-KEY": settings.otx_api_key.get_secret_value()},
                {},
            )
        )
    own = client is None
    client = client or httpx.Client(timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
    try:
        for name, url, headers, params in providers:
            cached = _cached(db, addr, name, settings.intel_ttl_hours)
            if cached is not None:
                result["providers"][name] = cached
            elif settings.intel_offline:
                result["providers"][name] = {"error": "offline mode and no cached result"}
            else:
                result["providers"][name] = _remote(db, client, addr, name, url, headers, params)
    finally:
        if own:
            client.close()
    return result
