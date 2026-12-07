"""SOC-AI-BTL M1 | Evidence-preserving Wazuh Indexer collector.

Python 3.10+. Requires: requests, python-dotenv.

This program reads existing Wazuh alerts. It neither detects CVEs nor
modifies Wazuh detection rules. All times stored in SQLite are UTC.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
from pathlib import Path
import signal
import ssl
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from dotenv import load_dotenv

UTC = timezone.utc
LOG = logging.getLogger("soc.collector")
PROJECT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = PROJECT / "config" / "collector.json"
DEFAULT_DB = PROJECT / "data" / "soc_evidence.sqlite3"
STOP = False


def stop_gracefully(_signum: int, _frame: object) -> None:
    global STOP
    STOP = True


def utc_now() -> datetime:
    return datetime.now(UTC)


def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string")
    value = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("Timestamp must carry timezone, such as +07:00 or Z")
    return dt.astimezone(UTC)


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def get_nested(src: dict[str, Any], *names: str) -> Any:
    node: Any = src
    for name in names:
        if not isinstance(node, dict):
            return None
        node = node.get(name)
    return node


@dataclass(frozen=True)
class Group:
    name: str
    rules: tuple[str, ...]
    from_utc: datetime
    enabled: bool = True
    # Generic (behaviour) selection: rule.level >= min_level OR rule.groups in rule_groups.
    # Used when rules is empty, so new detections are collected without editing rule-ID lists.
    min_level: int | None = None
    rule_groups: tuple[str, ...] = ()
    exclude_rules: tuple[str, ...] = ()

    @property
    def generic(self) -> bool:
        return not self.rules

    def accepts(self, src: dict[str, Any]) -> bool:
        rule_id = str(get_nested(src, "rule", "id"))
        if self.rules:
            return rule_id in self.rules
        if rule_id in self.exclude_rules:
            return False
        level = get_nested(src, "rule", "level")
        groups = get_nested(src, "rule", "groups") or []
        by_level = self.min_level is not None and str(level).isdigit() and int(level) >= self.min_level
        by_group = bool(set(map(str, groups if isinstance(groups, list) else [groups])) & set(self.rule_groups))
        return by_level or by_group


@dataclass(frozen=True)
class Settings:
    index_pattern: str
    time_field: str
    poll_seconds: int
    settle_seconds: int
    overlap_seconds: int
    chunk_hours: int
    page_size: int
    groups: tuple[Group, ...]
    pagination_mode: str = "scroll"  # OpenSearch 2.x-compatible default


def load_settings(config_path: Path) -> Settings:
    with config_path.open("r", encoding="utf-8") as f:
        doc = json.load(f)
    groups = []
    for name, val in doc["groups"].items():
        if not name or not isinstance(val, dict):
            raise ValueError("Each group needs a name and object configuration")
        rules = tuple(sorted({str(r) for r in val.get("rule_ids", [])}))
        min_level = val.get("min_level")
        rule_groups = tuple(sorted({str(g) for g in val.get("rule_groups", [])}))
        exclude = tuple(sorted({str(r) for r in val.get("exclude_rule_ids", [])}))
        if any(not r.isdigit() for r in rules + exclude):
            raise ValueError(f"{name}: rule ids must be numeric strings")
        if not rules and min_level is None and not rule_groups:
            raise ValueError(f"{name}: needs rule_ids, or min_level / rule_groups for a generic group")
        if min_level is not None and not (0 <= int(min_level) <= 16):
            raise ValueError(f"{name}: min_level must be 0..16")
        groups.append(Group(name, rules, parse_time(val["backfill_from"]), bool(val.get("enabled", True)),
                            int(min_level) if min_level is not None else None, rule_groups, exclude))
    if not groups:
        raise ValueError("Define at least one detection group")
    out = Settings(
        index_pattern=doc.get("index_pattern", "wazuh-alerts-*"),
        time_field=doc.get("time_field", "timestamp"),
        poll_seconds=int(doc.get("poll_seconds", 60)),
        settle_seconds=int(doc.get("settle_seconds", 120)),
        overlap_seconds=int(doc.get("late_arrival_overlap_seconds", 21600)),
        chunk_hours=int(doc.get("chunk_hours", 12)),
        page_size=int(doc.get("page_size", 250)),
        groups=tuple(groups),
        pagination_mode=str(doc.get("pagination_mode", "scroll")).lower(),
    )
    if out.index_pattern != "wazuh-alerts-*" and not out.index_pattern.startswith("wazuh-alerts-"):
        raise ValueError("For M1 only wazuh-alerts-* index patterns are allowed")
    if out.pagination_mode not in ("scroll", "pit"):
        raise ValueError("pagination_mode must be scroll or pit")
    if out.time_field not in ("timestamp", "@timestamp"):
        raise ValueError("time_field must be timestamp or @timestamp")
    if not (10 <= out.poll_seconds <= 3600):
        raise ValueError("poll_seconds must be between 10 and 3600")
    if not (0 <= out.settle_seconds <= 86400 and 60 <= out.overlap_seconds <= 604800):
        raise ValueError("Invalid settle/overlap seconds")
    if not (1 <= out.chunk_hours <= 72 and 1 <= out.page_size <= 2000):
        raise ValueError("chunk_hours must be 1..72; page_size must be 1..2000")
    return out


def fingerprint(group: Group, settings: Settings) -> str:
    # New rule membership must NOT silently inherit a checkpoint from the old filter.
    doc = {
        "group": group.name, "rules": group.rules,
        "index": settings.index_pattern, "time_field": settings.time_field,
        "backfill_from_utc": iso(group.from_utc),
    }
    if group.generic:  # fixed rule-ID groups keep their historical fingerprint
        doc.update({"min_level": group.min_level, "rule_groups": group.rule_groups, "exclude": group.exclude_rules})
    return sha256(canonical_json(doc))


class VerifiedHostAdapter(HTTPAdapter):
    """Connect to localhost tunnel, but validate certificate against real DNS SAN.

    TLS SNI and hostname assertions are both set. This is NOT a TLS bypass.
    """
    def __init__(self, server_name: str = "", *,
                 ssl_context: ssl.SSLContext | None = None, **kwargs: Any) -> None:
        self.server_name = server_name
        self.verified_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        if self.verified_context is not None:
            kwargs["ssl_context"] = self.verified_context
        if self.server_name:
            kwargs["assert_hostname"] = self.server_name
            kwargs["server_hostname"] = self.server_name
        super().init_poolmanager(*args, **kwargs)


class Indexer:
    def __init__(self, base_url: str, ca_cert: Path, username: str, password: str,
                 tls_name: str = "", *, legacy_ca_compat: bool = False) -> None:
        parsed = urlparse(base_url)
        if parsed.scheme != "https" or parsed.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("Indexer URL must be local HTTPS through SSH tunnel (127.0.0.1/localhost)")
        if parsed.username or parsed.password or parsed.path not in ("", "/"):
            raise ValueError("Do not embed credentials or URL paths in the Indexer URL")
        if not ca_cert.is_file():
            raise FileNotFoundError(f"Missing CA certificate: {ca_cert}")
        if not username or not password:
            raise ValueError("Set WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD in .env")
        if tls_name and ("/" in tls_name or ":" in tls_name):
            raise ValueError("WAZUH_TLS_SERVER_NAME must be a DNS name from the certificate SAN")
        self.url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.trust_env = False  # Never route localhost tunnel via system proxies.
        self.session.auth = (username, password)
        self.session.verify = str(ca_cert.resolve())
        # Opt-in legacy CA compatibility for lab PKI that lacks RFC 5280
        # keyUsage. This relaxes ONLY OpenSSL's strict extension checks.
        # TLS is still mandatory; certificate chain and DNS name are verified.
        context = None
        if legacy_ca_compat:
            context = ssl.create_default_context(cafile=str(ca_cert.resolve()))
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
            if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                raise RuntimeError("Legacy CA mode must retain full TLS verification")
            LOG.warning("LAB_LEGACY_CA_COMPAT enabled: X509_STRICT extension checking relaxed; "
                        "TLS chain and hostname verification remain enabled")
        # Never transparently retry scroll POSTs: reusing a scroll ID after a
        # read timeout can skip or duplicate a page. A failed run replays
        # its entire incomplete time chunk using the durable checkpoint.
        retry = Retry(total=3, connect=3, read=0, status=0,
                      backoff_factor=0.6, allowed_methods=frozenset(("GET",)))
        self.session.mount("https://", VerifiedHostAdapter(tls_name, ssl_context=context,
                                                           max_retries=retry))

    def api(self, method: str, path: str, *, params: dict[str, str] | None = None,
            data: dict[str, Any] | None = None) -> dict[str, Any]:
        response = self.session.request(method, self.url + path,
                                        params=params, json=data, timeout=(5, 45))
        if response.status_code in (401, 403):
            raise PermissionError(f"Indexer HTTP {response.status_code} at {path}: check read-only role/credentials/PIT permissions")
        response.raise_for_status()
        obj = response.json()
        if not isinstance(obj, dict):
            raise RuntimeError("Indexer returned non-object JSON")
        if "error" in obj:
            raise RuntimeError(f"Indexer error: {obj['error']}")
        return obj

    def doctor(self, settings: Settings) -> None:
        # Search is a genuine permission+TLS+network test. It does NOT prove absence of write privilege.
        result = self.api("POST", f"/{settings.index_pattern}/_search", data={
            "size": 0, "query": {"match_all": {}}, "track_total_hits": False,
        })
        if result.get("timed_out") or get_nested(result, "_shards", "failed"):
            raise RuntimeError("Indexer search timed out or had failed shards")
        if int(get_nested(result, "_shards", "total") or 0) <= 0:
            raise RuntimeError("No searchable alert index shards; check wazuh-alerts-* exists and is readable")
        print("INDEXER_SEARCH_OK: secure HTTPS request through local SSH tunnel completed")
        print("NOTE: read-only role must also be verified in Indexer security role mappings")
        group = next((g for g in settings.groups if g.enabled), None)
        if group is not None:
            # Exercise the actual collector pagination API, not only basic _search.
            now = utc_now()
            for _hit in self.iterate(settings, group, now - timedelta(minutes=2), now):
                pass
            print(f"PAGINATION_API_OK: mode={settings.pagination_mode} (read-only test, last 2 minutes)")

    @staticmethod
    def _validate_page(result: dict[str, Any]) -> list[dict[str, Any]]:
        shards = result.get("_shards")
        if not isinstance(shards, dict) or result.get("timed_out") is True:
            raise RuntimeError("Indexer response missing shard status or timed out; checkpoint unchanged")
        total = shards.get("total")
        failed = shards.get("failed")
        successful = shards.get("successful")
        if (not isinstance(total, int) or not isinstance(failed, int)
                or failed != 0 or (isinstance(successful, int) and successful + int(shards.get("skipped", 0)) < total)):
            raise RuntimeError("Indexer search had incomplete/failed shards; checkpoint unchanged")
        hits = get_nested(result, "hits", "hits")
        if not isinstance(hits, list):
            raise RuntimeError("Invalid hits array returned by Indexer")
        for hit in hits:
            if (not isinstance(hit, dict) or not hit.get("_index")
                    or not hit.get("_id") or not isinstance(hit.get("_source"), dict)):
                raise RuntimeError("Malformed Indexer hit: _source/_index/_id missing")
        return hits

    @staticmethod
    def _query(settings: Settings, group: Group, start: datetime, end: datetime) -> dict[str, Any]:
        time_filter = {"range": {settings.time_field: {"gte": iso(start), "lt": iso(end)}}}
        if not group.generic:
            return {"bool": {"filter": [time_filter, {"terms": {"rule.id": list(group.rules)}}]}}
        should = []
        if group.min_level is not None:
            should.append({"range": {"rule.level": {"gte": group.min_level}}})
        if group.rule_groups:
            should.append({"terms": {"rule.groups": list(group.rule_groups)}})
        query = {"bool": {"filter": [time_filter, {"bool": {"should": should, "minimum_should_match": 1}}]}}
        if group.exclude_rules:
            query["bool"]["must_not"] = [{"terms": {"rule.id": list(group.exclude_rules)}}]
        return query

    def iterate(self, settings: Settings, group: Group,
                start: datetime, end: datetime) -> Iterable[dict[str, Any]]:
        if settings.pagination_mode == "pit":
            yield from self._iterate_pit(settings, group, start, end)
        else:
            yield from self._iterate_scroll(settings, group, start, end)

    def _iterate_scroll(self, settings: Settings, group: Group,
                        start: datetime, end: datetime) -> Iterable[dict[str, Any]]:
        """OpenSearch 1.x/2.x compatible consistent snapshot; clear context on exit.

        Scroll contexts are intentionally short lived (one chunk at a time).
        On a page failure, no checkpoint is advanced; dedup makes replay safe.
        """
        scroll_id = ""
        try:
            result = self.api("POST", f"/{settings.index_pattern}/_search",
                              params={"scroll": "2m", "allow_partial_search_results": "false"},
                              data={"size": settings.page_size, "_source": True,
                                    # Scroll forbids disabling track_total_hits on this Indexer.
                                    # Do not set it here; keep explicit false for non-scroll search/PIT.
                                    "sort": ["_doc"],
                                    "query": self._query(settings, group, start, end)})
            while True:
                if STOP:
                    raise InterruptedError("Collector stopped; unfinished time chunk will replay")
                new_id = result.get("_scroll_id")
                if isinstance(new_id, str) and new_id:
                    scroll_id = new_id  # OpenSearch can rotate scroll IDs.
                hits = self._validate_page(result)
                if hits and not scroll_id:
                    raise RuntimeError("Indexer returned hits without scroll ID; cannot fetch all pages")
                if not hits:
                    return
                yield from hits
                if len(hits) < settings.page_size:
                    return
                if not scroll_id:
                    raise RuntimeError("Missing scroll ID for next page")
                result = self.api("POST", "/_search/scroll",
                                  data={"scroll": "2m", "scroll_id": scroll_id})
        finally:
            if scroll_id:
                try:
                    self.api("DELETE", "/_search/scroll", data={"scroll_id": [scroll_id]})
                except (requests.RequestException, RuntimeError, PermissionError) as exc:
                    if not getattr(Indexer, "_scroll_clear_warned", False):
                        Indexer._scroll_clear_warned = True
                        LOG.warning("Could not clear scroll context (expires automatically; read-only role "
                                    "has no clear-scroll right, harmless; shown once): %s", exc)

    def _iterate_pit(self, settings: Settings, group: Group,
                     start: datetime, end: datetime) -> Iterable[dict[str, Any]]:
        """Optional PIT route; requires OpenSearch version supporting _shard_doc.

        Use the default scroll mode on Wazuh versions without _shard_doc.
        """
        pit_id = ""
        try:
            pit = self.api("POST", f"/{settings.index_pattern}/_search/point_in_time",
                           params={"keep_alive": "2m", "allow_partial_pit_creation": "false"})
            shards = pit.get("_shards", {})
            if isinstance(shards, dict) and int(shards.get("failed", 0)) > 0:
                raise RuntimeError("PIT creation failed on some shards")
            pit_id = pit.get("pit_id", "")
            if not pit_id:
                raise RuntimeError("Indexer did not return PIT ID")
            after = None
            while True:
                if STOP:
                    raise InterruptedError("Collector stopped; unfinished time chunk will replay")
                query = {"size": settings.page_size, "_source": True,
                         "track_total_hits": False, "pit": {"id": pit_id, "keep_alive": "2m"},
                         "sort": [{settings.time_field: {"order": "asc", "unmapped_type": "date"}},
                                  {"_shard_doc": "asc"}],
                         "query": self._query(settings, group, start, end)}
                if after is not None:
                    query["search_after"] = after
                result = self.api("POST", "/_search", data=query)
                hits = self._validate_page(result)
                pit_id = result.get("pit_id", pit_id)
                if not hits:
                    return
                yield from hits
                if len(hits) < settings.page_size:
                    return
                after = hits[-1].get("sort")
                if not isinstance(after, list) or not after:
                    raise RuntimeError("Missing search_after cursor from Indexer")
        finally:
            if pit_id:
                try:
                    self.api("DELETE", "/_search/point_in_time", data={"pit_id": [pit_id]})
                except (requests.RequestException, RuntimeError, PermissionError) as exc:
                    LOG.warning("Could not close PIT (expires automatically): %s", exc)


SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    source_index TEXT NOT NULL,
    source_doc_id TEXT NOT NULL,
    source_id TEXT NOT NULL UNIQUE,
    event_time_utc TEXT NOT NULL,
    ingested_at_utc TEXT NOT NULL,
    agent_id TEXT,
    rule_id TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    UNIQUE(source_index, source_doc_id)
);
CREATE INDEX IF NOT EXISTS idx_alert_event_time ON alerts(event_time_utc);
CREATE INDEX IF NOT EXISTS idx_alert_rule_time ON alerts(rule_id,event_time_utc);
CREATE TABLE IF NOT EXISTS alert_groups (
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    group_name TEXT NOT NULL,
    PRIMARY KEY(alert_id,group_name)
);
CREATE INDEX IF NOT EXISTS idx_alert_groups_name ON alert_groups(group_name);
CREATE TABLE IF NOT EXISTS collector_group_rules (
    group_name TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    PRIMARY KEY(group_name, rule_id)
);
CREATE TABLE IF NOT EXISTS checkpoints (
    group_name TEXT NOT NULL,
    filter_hash TEXT NOT NULL,
    cursor_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    PRIMARY KEY(group_name,filter_hash)
);
CREATE VIEW IF NOT EXISTS m2_events AS
SELECT a.id, a.source_id, a.source_index, a.source_doc_id,
       g.group_name AS case_group, a.event_time_utc, a.ingested_at_utc,
       a.agent_id, a.rule_id, a.raw_json, a.sha256
FROM alerts AS a JOIN alert_groups AS g ON a.id=g.alert_id;
CREATE VIEW IF NOT EXISTS m2_events_current AS
SELECT a.id, a.source_id, a.source_index, a.source_doc_id,
       g.group_name AS case_group, a.event_time_utc, a.ingested_at_utc,
       a.agent_id, a.rule_id, a.raw_json, a.sha256
FROM alerts AS a
JOIN alert_groups AS g ON a.id=g.alert_id
JOIN collector_group_rules AS r ON r.group_name=g.group_name
    AND r.rule_id=a.rule_id AND r.enabled=1;
"""


class EvidenceDB:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), timeout=30)
        self.conn.execute("PRAGMA busy_timeout=30000")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self.conn.commit()
        self.path = path

    def close(self) -> None:
        self.conn.close()

    def sync_group_rules(self, settings: Settings) -> None:
        """Keep M2 view aligned to CURRENT config, without deleting raw evidence."""
        with self.conn:
            self.conn.execute("DELETE FROM collector_group_rules")
            for group in settings.groups:
                self.conn.executemany(
                    "INSERT INTO collector_group_rules(group_name,rule_id,enabled) VALUES(?,?,?)",
                    [(group.name, rid, 1 if group.enabled else 0) for rid in group.rules],
                )

    def get_cursor(self, group: Group, settings: Settings) -> datetime:
        row = self.conn.execute(
            "SELECT cursor_utc FROM checkpoints WHERE group_name=? AND filter_hash=?",
            (group.name, fingerprint(group, settings)),
        ).fetchone()
        return parse_time(row[0]) if row else group.from_utc

    def checkpoint(self, group: Group, settings: Settings, cursor: datetime) -> None:
        with self.conn:
            self.conn.execute("""INSERT INTO checkpoints(group_name,filter_hash,cursor_utc,updated_at_utc)
                VALUES(?,?,?,?)
                ON CONFLICT(group_name,filter_hash) DO UPDATE SET
                cursor_utc=excluded.cursor_utc, updated_at_utc=excluded.updated_at_utc""",
                (group.name, fingerprint(group, settings), iso(cursor), iso(utc_now())))

    def save_batch(self, group: Group, hits: list[dict[str, Any]], time_field: str = "timestamp") -> tuple[int, int, int]:
        added, duplicates, labels = 0, 0, 0
        with self.conn:
            for hit in hits:
                idx, docid, src = str(hit["_index"]), str(hit["_id"]), hit["_source"]
                rule_id = get_nested(src, "rule", "id")
                raw_timestamp = src.get(time_field)
                if rule_id is None or raw_timestamp is None:
                    raise ValueError(f"Hit {idx}/{docid} lacks rule.id/timestamp; checkpoint not advanced")
                if not group.accepts(src):
                    raise RuntimeError(f"Out-of-filter hit {idx}/{docid}: rule={rule_id}, group={group.name}")
                raw = canonical_json(src)
                digest = sha256(raw)
                source_id = idx + "::" + docid
                event_time = iso(parse_time(str(raw_timestamp)))
                agent = get_nested(src, "agent", "id")
                cursor = self.conn.execute("""INSERT OR IGNORE INTO alerts
                    (source_index, source_doc_id, source_id, event_time_utc, ingested_at_utc,
                     agent_id, rule_id, raw_json, sha256) VALUES(?,?,?,?,?,?,?,?,?)""",
                    (idx, docid, source_id, event_time, iso(utc_now()),
                     str(agent) if agent is not None else None, str(rule_id), raw, digest))
                if cursor.rowcount == 1:
                    added += 1
                else:
                    duplicates += 1
                    # Never silently replace an existing evidence record with different content.
                    previous = self.conn.execute(
                        "SELECT sha256 FROM alerts WHERE source_index=? AND source_doc_id=?",
                        (idx, docid)).fetchone()
                    if previous is None or previous[0] != digest:
                        raise RuntimeError(f"SOURCE MUTATION detected: {idx}/{docid}; manual review required")
                row = self.conn.execute("SELECT id FROM alerts WHERE source_index=? AND source_doc_id=?",
                                        (idx, docid)).fetchone()
                cursor = self.conn.execute("INSERT OR IGNORE INTO alert_groups(alert_id,group_name) VALUES (?,?)",
                                           (row[0], group.name))
                labels += cursor.rowcount
        return added, duplicates, labels

    def verify(self) -> tuple[int, int]:
        checked, altered = 0, 0
        for row in self.conn.execute("SELECT source_id,raw_json,sha256 FROM alerts"):
            checked += 1
            if sha256(row[1]) != row[2]:
                altered += 1
                print("HASH_MISMATCH", row[0])
        return checked, altered

    def status(self) -> None:
        total = self.conn.execute("SELECT count(*) FROM alerts").fetchone()[0]
        print(f"SQLITE={self.path} | UNIQUE_ALERTS={total}")
        for name, count in self.conn.execute("SELECT group_name,count(*) FROM alert_groups GROUP BY group_name ORDER BY group_name"):
            print(f"GROUP={name} | EVENTS={count}")
        for name, filt, cursor, updated in self.conn.execute(
            "SELECT group_name,filter_hash,cursor_utc,updated_at_utc FROM checkpoints ORDER BY group_name"):
            print(f"CHECKPOINT group={name} filter={filt[:12]} cursor={cursor} updated={updated}")


def collect_window(client: Indexer, db: EvidenceDB, settings: Settings,
                   group: Group, start: datetime, end: datetime) -> tuple[int, int, int]:
    added, duplicates, labels = 0, 0, 0
    batch: list[dict[str, Any]] = []
    for hit in client.iterate(settings, group, start, end):
        batch.append(hit)
        if len(batch) >= settings.page_size:
            a, d, l = db.save_batch(group, batch, settings.time_field)
            added += a; duplicates += d; labels += l
            batch.clear()
    if batch:
        a, d, l = db.save_batch(group, batch, settings.time_field)
        added += a; duplicates += d; labels += l
    return added, duplicates, labels


def collect_range(client: Indexer, db: EvidenceDB, settings: Settings,
                  group: Group, start: datetime, end: datetime,
                  *, set_checkpoint: bool) -> tuple[int, int, int]:
    if end <= start:
        return (0, 0, 0)
    chunk_size = timedelta(hours=settings.chunk_hours)
    total = [0, 0, 0]
    cursor = start
    while cursor < end:
        if STOP:
            raise InterruptedError("Interrupted before completing range; checkpoint retains last completed window")
        chunk_end = min(cursor + chunk_size, end)
        a, d, l = collect_window(client, db, settings, group, cursor, chunk_end)
        total[0] += a; total[1] += d; total[2] += l
        if set_checkpoint:
            db.checkpoint(group, settings, chunk_end)
        print(f"GROUP={group.name} WINDOW=[{iso(cursor)}, {iso(chunk_end)}) "
              f"NEW={a} DUP={d} LABELS={l} "
              f"CHECKPOINT={iso(chunk_end) if set_checkpoint else 'unchanged (manual backfill)'}", flush=True)
        cursor = chunk_end
    return tuple(total)


def poll_once(client: Indexer, db: EvidenceDB, settings: Settings, groups: Iterable[Group]) -> bool:
    healthy = True
    upper = utc_now() - timedelta(seconds=settings.settle_seconds)
    for group in groups:
        if STOP:
            return False
        try:
            checkpoint = db.get_cursor(group, settings)
            start = max(group.from_utc, checkpoint - timedelta(seconds=settings.overlap_seconds))
            if checkpoint > upper:
                raise ValueError(f"{group.name}: checkpoint is in the future, verify system time")
            a, d, l = collect_range(client, db, settings, group, start, upper, set_checkpoint=True)
            if STOP:
                return False
            print(f"SUMMARY GROUP={group.name} NEW={a} DUP={d} LABELS={l} CHECKPOINT={iso(db.get_cursor(group, settings))}", flush=True)
        except (requests.RequestException, RuntimeError, ValueError, PermissionError, InterruptedError) as exc:
            healthy = False
            LOG.error("Group %s failed, checkpoint remains at last completed window: %s", group.name, exc)
            # Other groups can still run; failed one resumes on next polling cycle.
    return healthy


def build_client() -> Indexer:
    load_dotenv(PROJECT / ".env", override=False)
    path = Path(os.environ.get("WAZUH_CA_CERT", "certs/root-ca.pem"))
    if not path.is_absolute():
        path = PROJECT / path
    return Indexer(
        os.environ.get("WAZUH_INDEXER_URL", "https://127.0.0.1:9201"),
        path,
        os.environ.get("WAZUH_INDEXER_USER", ""),
        os.environ.get("WAZUH_INDEXER_PASSWORD", ""),
        os.environ.get("WAZUH_TLS_SERVER_NAME", ""),
        legacy_ca_compat=os.environ.get("WAZUH_LEGACY_CA_COMPAT", "").strip().lower() in
            ("1", "true", "yes"),
    )


def main(argv: list[str] | None = None) -> int:
    global STOP
    STOP = False
    signal.signal(signal.SIGINT, stop_gracefully)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop_gracefully)
    parser = argparse.ArgumentParser(description="M1 Wazuh alert collector (read-only)")
    parser.add_argument("mode", choices=("doctor", "poll", "backfill", "status", "verify"))
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--once", action="store_true", help="Poll once instead of every 60s")
    parser.add_argument("--group", help="Required group name for manual backfill")
    parser.add_argument("--from", dest="from_time", help="ISO-8601 incl timezone")
    parser.add_argument("--to", dest="to_time", help="ISO-8601 incl timezone")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = load_settings(args.config)
    if args.mode == "doctor":
        build_client().doctor(settings)
        return 0
    if args.mode in ("status", "verify") and not args.db.is_file():
        raise FileNotFoundError(f"No existing evidence database at {args.db}; collect alerts first")
    db = EvidenceDB(args.db)
    try:
        if args.mode == "status":
            db.status()
            return 0
        if args.mode == "verify":
            n, failed = db.verify()
            print(f"EVIDENCE_HASH_VERIFICATION CHECKED={n} FAILED={failed}")
            if n == 0:
                LOG.warning("EMPTY_DB: no evidence to verify; this is not an M1 acceptance PASS")
                return 2
            return 1 if failed else 0
        client = build_client()
        db.sync_group_rules(settings)  # M2 only sees CURRENT rule/group membership.
        if args.mode == "backfill":
            if not args.group or not args.from_time or not args.to_time:
                parser.error("backfill requires --group, --from, and --to")
            group = next((g for g in settings.groups if g.name == args.group), None)
            if group is None:
                parser.error(f"No group {args.group!r} in configuration")
            start, end = parse_time(args.from_time), parse_time(args.to_time)
            if start >= end or end > utc_now() + timedelta(seconds=5):
                parser.error("Require --from < --to <= current time")
            collect_range(client, db, settings, group, start, end, set_checkpoint=False)
            db.status()
            return 0
        groups = tuple(g for g in settings.groups if g.enabled)
        if not groups:
            raise ValueError("No enabled groups")
        while not STOP:
            healthy = poll_once(client, db, settings, groups)
            if args.once:
                return 0 if healthy else 1
            for _ in range(settings.poll_seconds):
                if STOP:
                    break
                time.sleep(1)
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (requests.RequestException, OSError, RuntimeError, ValueError, PermissionError, InterruptedError) as exc:
        LOG.error("COLLECTOR_FAILED: %s", exc)
        sys.exit(1)
