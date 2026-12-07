"""Context enrichment for M4 cases before the AI step.

- AbuseIPDB reputation for public source IPs, cached in SQLite (m4_ip_reputation).
- Asset criticality and patch status from an analyst-maintained config file.

Everything degrades gracefully: no API key, no network or a read-only DB never
breaks correlation or assessment; the payload just says what was not available.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from datetime import timedelta
from pathlib import Path

from m4_engine import ROOT, dt, jd, load_dotenv, now, ts

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def load_assets(settings):
    rel = (settings or {}).get("enrichment", {}).get("assets_file", "config/assets.json")
    path = Path(rel) if Path(rel).is_absolute() else ROOT / rel
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    assets = data.get("assets", []) if isinstance(data, dict) else []
    return [a for a in assets if isinstance(a, dict)]


def lookup_assets(entities, settings):
    hosts = set(entities.get("hosts", [])) | set(entities.get("dest_ips", []))
    names = set(entities.get("agent_names", []))
    found = []
    for asset in load_assets(settings):
        matched = sorted((hosts & set(asset.get("ips", []))) | (names & set(asset.get("hostnames", []))))
        if matched:
            found.append({"name": str(asset.get("name", "")), "matched_on": matched,
                          "criticality": str(asset.get("criticality", "unknown")),
                          "patch_status": str(asset.get("patch_status", "unknown")),
                          "owner": str(asset.get("owner", "")), "notes": str(asset.get("notes", ""))[:300]})
    return found


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _cache_get(conn, ip, hours):
    try:
        row = conn.execute("SELECT checked_at_utc,result_json FROM m4_ip_reputation WHERE ip=?", (ip,)).fetchone()
    except sqlite3.Error:
        return None
    if row and now() - dt(row["checked_at_utc"]) <= timedelta(hours=hours):
        result = json.loads(row["result_json"])
        result["cached"] = True
        return result
    return None


def _cache_put(conn, ip, result):
    try:
        with conn:
            conn.execute("INSERT INTO m4_ip_reputation(ip,checked_at_utc,result_json) VALUES(?,?,?) "
                         "ON CONFLICT(ip) DO UPDATE SET checked_at_utc=excluded.checked_at_utc,result_json=excluded.result_json",
                         (ip, ts(now()), jd(result)))
    except sqlite3.Error:
        pass  # read-only preview connection: lookup still returned, just not cached


def fetch_abuseipdb(ip, key, max_age_days=90, timeout=6):
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": int(max_age_days)})
    request = urllib.request.Request(f"{ABUSEIPDB_URL}?{query}",
                                     headers={"Key": key, "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = json.loads(response.read(256 * 1024))
    data = body.get("data", {}) if isinstance(body, dict) else {}
    score = data.get("abuseConfidenceScore")
    return {"status": "ok", "abuse_confidence_score": int(score) if isinstance(score, (int, float)) else None,
            "total_reports": data.get("totalReports"), "country_code": data.get("countryCode"),
            "usage_type": data.get("usageType"), "isp": str(data.get("isp") or "")[:120],
            "last_reported_at": data.get("lastReportedAt"), "is_whitelisted": data.get("isWhitelisted")}


def ip_reputation(conn, ip, settings, fetch=fetch_abuseipdb):
    cfg = (settings or {}).get("enrichment", {}).get("abuseipdb", {})
    if not cfg.get("enabled", True):
        return {"status": "disabled"}
    if not is_public(ip):
        return {"status": "skipped_non_public_ip"}
    cached = _cache_get(conn, ip, float(cfg.get("cache_hours", 24)))
    if cached:
        return cached
    load_dotenv({"ABUSEIPDB_API_KEY"})
    key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not key:
        return {"status": "not_configured"}
    try:
        result = fetch(ip, key, cfg.get("max_age_days", 90), float(cfg.get("timeout_seconds", 6)))
    except urllib.error.HTTPError as exc:
        return {"status": f"error_http_{exc.code}"}
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"status": f"error_{type(exc).__name__}"}
    result["checked_at_utc"] = ts(now())
    _cache_put(conn, ip, result)
    return result


def enrich_case(conn, entities, settings, fetch=fetch_abuseipdb):
    return {
        "source_ip_reputation": {ip: ip_reputation(conn, ip, settings, fetch) for ip in entities.get("src_ips", [])},
        "assets": lookup_assets(entities, settings),
        "note": "Enrichment is context from configuration and third-party reputation; it is not evidence of compromise.",
    }
