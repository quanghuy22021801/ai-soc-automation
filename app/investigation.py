"""SOC AI BTL - M2 deterministic investigation engine.

Reads only M1's m2_events_current VIEW. Never changes alerts,
alert_groups, or checkpoints. All evidence attribution requires human review.
No GPT / SOAR calls and no CVE-specific correlation branches.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT = Path(__file__).resolve().parents[1]
DEFAULT_DB = PROJECT / "data" / "soc_evidence.sqlite3"
DEFAULT_CONFIG = PROJECT / "config" / "investigation.json"
UTC = timezone.utc


def stable_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def as_datetime(value: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError("Timestamp must be ISO-8601 text")
    obj = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if obj.tzinfo is None:
        raise ValueError("Timezone missing on event timestamp")
    return obj.astimezone(UTC)


def utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def first(raw: dict[str, Any], *paths: str) -> str:
    for path in paths:
        node: Any = raw
        for segment in path.split("."):
            node = node.get(segment) if isinstance(node, dict) else None
            if node is None:
                break
        if node is not None and node != "" and not isinstance(node, (list, dict)):
            return str(node).strip()
    return ""


def string_or_empty(value: Any) -> str:
    return str(value).strip() if value is not None else ""


@dataclass(frozen=True)
class M2Config:
    window_minutes: int
    max_span_minutes: int
    max_events: int
    rule_map: dict[str, dict[str, Any]]
    default_weight: int


def load_config(path: Path) -> M2Config:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    rules = cfg.get("rule_map", {})
    if not isinstance(rules, dict):
        raise ValueError("rule_map must be a dictionary")
    for rid, definition in rules.items():
        if not str(rid).isdigit() or not isinstance(definition, dict):
            raise ValueError("rule_map must use numeric rule ID keys and object definitions")
        if not isinstance(definition.get("behavior", ""), str):
            raise ValueError("rule_map behavior must be a string")
        weight = definition.get("weight", 0)
        if not isinstance(weight, int) or not 0 <= weight <= 30:
            raise ValueError("rule_map weight must be in 0..30")
        mitre = definition.get("mitre", [])
        if not isinstance(mitre, list) or any(not isinstance(x, str) for x in mitre):
            raise ValueError("MITRE list must contain strings")
    config = M2Config(
        window_minutes=int(cfg.get("correlation_window_minutes", 15)),
        max_span_minutes=int(cfg.get("max_incident_span_minutes", 60)),
        max_events=int(cfg.get("max_events_per_run", 50000)),
        rule_map=rules,
        default_weight=int(cfg.get("default_rule_weight", 6)),
    )
    if not 1 <= config.window_minutes <= config.max_span_minutes <= 1440:
        raise ValueError("Invalid correlation window or incident maximum span")
    if not 1 <= config.max_events <= 1000000:
        raise ValueError("Invalid max_events_per_run")
    if not 0 <= config.default_weight <= 30:
        raise ValueError("Invalid default_rule_weight")
    return config


@dataclass(frozen=True)
class Event:
    case_group: str
    source_id: str
    event_time_utc: str
    when: datetime
    ingested_at_utc: str
    agent_id: str
    rule_id: str
    rule_level: int
    raw_sha256: str
    user_name: str
    srcip: str
    dstip: str
    request_id: str
    process_guid: str
    image: str
    uri: str
    behavior: str
    mitre: tuple[str, ...]
    rule_weight: int
    activity_type: str = "unclassified"

    def keys(self) -> tuple[str, ...]:
        """Strong correlation within same group. Agent alone is NOT enough."""
        keys: list[str] = []
        if self.request_id:
            keys.append("rid:" + self.request_id.casefold())
        if self.agent_id and self.process_guid:
            keys.append("proc:" + self.agent_id + ":" + self.process_guid.casefold())
        if self.agent_id and self.user_name:
            keys.append("usr:" + self.agent_id + ":" + self.user_name.casefold())
        if self.agent_id and self.srcip:
            keys.append("src:" + self.agent_id + ":" + self.srcip.casefold())
        return tuple(keys)


def normalize(row: sqlite3.Row, cfg: M2Config) -> Event:
    raw_text = row["raw_json"]
    expected_hash = row["sha256"]
    if digest(raw_text) != expected_hash:
        raise RuntimeError(f"M1_HASH_MISMATCH: {row['source_id']} (M2 aborted without writing)")
    raw = json.loads(raw_text)
    if not isinstance(raw, dict):
        raise ValueError(f"M1 record {row['source_id']} is not a JSON object")
    rule_id = string_or_empty(row["rule_id"])
    raw_rule = first(raw, "rule.id")
    if raw_rule and raw_rule != rule_id:
        raise RuntimeError(f"M1_RULE_MISMATCH: {row['source_id']}")
    timestamp = as_datetime(row["event_time_utc"])
    as_datetime(row["ingested_at_utc"])
    level_text = first(raw, "rule.level")
    try:
        level = max(0, min(15, int(level_text or 0)))
    except ValueError:
        level = 0
    definition = cfg.rule_map.get(rule_id, {})
    return Event(
        case_group=row["case_group"], source_id=row["source_id"],
        event_time_utc=utc_text(timestamp), when=timestamp,
        ingested_at_utc=row["ingested_at_utc"],
        agent_id=string_or_empty(row["agent_id"]), rule_id=rule_id,
        rule_level=level, raw_sha256=expected_hash,
        user_name=first(raw, "data.win.eventdata.user", "win.eventdata.user", "data.user", "user", "data.srcuser"),
        srcip=first(raw, "data.srcip", "srcip", "data.src_ip", "data.win.eventdata.sourceIp", "data.remote_addr"),
        dstip=first(raw, "data.dstip", "dstip", "data.dst_ip", "data.win.eventdata.destinationIp"),
        request_id=first(raw, "data.rid", "data.request_id", "data.requestId", "rid", "request_id"),
        process_guid=first(raw, "data.win.eventdata.processGuid", "win.eventdata.processGuid", "data.process_guid"),
        image=first(raw, "data.win.eventdata.image", "win.eventdata.image", "data.image"),
        uri=first(raw, "data.uri", "data.url", "uri", "url"),
        behavior=str(definition.get("behavior") or "unmapped_detection"),
        mitre=tuple(definition.get("mitre", [])),
        rule_weight=int(definition.get("weight", cfg.default_weight)),
    )


def load_m1_events(conn: sqlite3.Connection, cfg: M2Config, group_name: str | None) -> list[Event]:
    exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name='m2_events_current'").fetchone()
    if not exists:
        raise RuntimeError("M1_VIEW_MISSING: m2_events_current; install M1 Collector first")
    sql = ("SELECT case_group,source_id,event_time_utc,ingested_at_utc,agent_id,"
           "rule_id,raw_json,sha256 FROM m2_events_current")
    args: tuple[Any, ...] = ()
    if group_name:
        sql += " WHERE case_group=?"
        args = (group_name,)
    sql += " ORDER BY case_group,event_time_utc,source_id"
    cur = conn.execute(sql, args)
    records = []
    for row in cur:
        if len(records) >= cfg.max_events:
            raise RuntimeError("M2_EVENT_LIMIT: increase max_events_per_run after capacity review")
        records.append(normalize(row, cfg))
    # M1 view may yield one event in multiple groups, each deliberately a separate classification.
    return records


def correlate(events: list[Event], cfg: M2Config) -> list[list[Event]]:
    """Build candidate incidents. Never correlate solely by shared rule or host."""
    clusters: list[list[Event]] = []
    by_group: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        by_group[event.case_group].append(event)
    window = timedelta(minutes=cfg.window_minutes)
    span = timedelta(minutes=cfg.max_span_minutes)
    for group, arr in sorted(by_group.items()):
        arr.sort(key=lambda ev: (ev.when, ev.source_id))
        parent = list(range(len(arr)))
        bounds = [(ev.when, ev.when) for ev in arr]
        last_by_key: dict[str, int] = {}

        def find(i: int) -> int:
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        def join(a: int, b: int) -> bool:
            ra, rb = find(a), find(b)
            if ra == rb:
                return True
            lo, hi = min(bounds[ra][0], bounds[rb][0]), max(bounds[ra][1], bounds[rb][1])
            if hi - lo > span:
                return False
            if ra > rb:
                ra, rb = rb, ra
            parent[rb] = ra
            bounds[ra] = (lo, hi)
            return True

        for i, ev in enumerate(arr):
            for key in ev.keys():
                prior = last_by_key.get(key)
                if prior is not None and ev.when - arr[prior].when <= window:
                    join(prior, i)
                last_by_key[key] = i
        grouped: dict[int, list[Event]] = defaultdict(list)
        for i, ev in enumerate(arr):
            grouped[find(i)].append(ev)
        clusters.extend(grouped.values())
    clusters.sort(key=lambda es: (es[0].case_group, es[0].event_time_utc, es[0].source_id))
    return clusters


def score_incident(events: list[Event]) -> tuple[int, str, str]:
    distinct: dict[str, Event] = {}
    for ev in events:
        distinct.setdefault(ev.rule_id, ev)
    max_level = max(ev.rule_level for ev in events)
    weights = min(25, sum(ev.rule_weight for ev in distinct.values()))
    diversity = 8 if len(distinct) >= 2 else 0
    frequency = min(10, max(0, len(events) - 1) * 2)
    risk = min(100, max_level * 4 + weights + diversity + frequency)
    band = "CRITICAL" if risk >= 85 else "HIGH" if risk >= 65 else "MEDIUM" if risk >= 35 else "LOW"
    explanation = stable_json({
        "interpretation": "triage_priority_only_not_confirmed_impact",
        "max_wazuh_rule_level": max_level,
        "max_rule_level_points": max_level * 4,
        "distinct_rule_count": len(distinct),
        "rule_weight_points": weights,
        "rule_diversity_points": diversity,
        "event_frequency_points": frequency,
        "score": risk,
        "review_required": True,
    })
    return risk, band, explanation


M2_SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS m2_runs (
    run_id INTEGER PRIMARY KEY,
    created_at_utc TEXT NOT NULL,
    config_sha256 TEXT NOT NULL,
    source_events INTEGER NOT NULL,
    incident_count INTEGER NOT NULL,
    filtered_group TEXT
);
CREATE TABLE IF NOT EXISTS m2_normalized_events (
    case_group TEXT NOT NULL,
    source_id TEXT NOT NULL,
    event_time_utc TEXT NOT NULL,
    agent_id TEXT,
    rule_id TEXT NOT NULL,
    rule_level INTEGER NOT NULL,
    user_name TEXT,
    srcip TEXT,
    dstip TEXT,
    request_id TEXT,
    process_guid TEXT,
    image TEXT,
    uri TEXT,
    behavior TEXT NOT NULL,
    mitre_json TEXT NOT NULL,
    activity_type TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL,
    PRIMARY KEY(case_group,source_id)
);
CREATE TABLE IF NOT EXISTS m2_incidents (
    incident_id TEXT PRIMARY KEY,
    case_group TEXT NOT NULL,
    first_event_utc TEXT NOT NULL,
    last_event_utc TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    risk_score INTEGER NOT NULL,
    triage_band TEXT NOT NULL,
    risk_reason_json TEXT NOT NULL,
    summary TEXT NOT NULL,
    review_status TEXT NOT NULL DEFAULT 'PENDING_ANALYST_REVIEW',
    created_at_utc TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS m2_incident_evidence (
    incident_id TEXT NOT NULL REFERENCES m2_incidents(incident_id),
    case_group TEXT NOT NULL,
    source_id TEXT NOT NULL,
    correlation_basis TEXT NOT NULL,
    PRIMARY KEY(incident_id,case_group,source_id),
    FOREIGN KEY(case_group,source_id) REFERENCES m2_normalized_events(case_group,source_id)
);
CREATE TABLE IF NOT EXISTS m2_run_incidents (
    run_id INTEGER NOT NULL REFERENCES m2_runs(run_id),
    incident_id TEXT NOT NULL REFERENCES m2_incidents(incident_id),
    PRIMARY KEY(run_id,incident_id)
);
CREATE INDEX IF NOT EXISTS idx_m2_events_case_time ON m2_normalized_events(case_group,event_time_utc);
CREATE INDEX IF NOT EXISTS idx_m2_incidents_case_time ON m2_incidents(case_group,first_event_utc);
"""


def incident_id(events: list[Event]) -> str:
    values = {ev.source_id for ev in events}
    return "INC-" + digest(stable_json([events[0].case_group, sorted(values)]))[:20].upper()


def build(conn: sqlite3.Connection, cfg: M2Config, cfg_text: str, group: str | None) -> tuple[int, int, int]:
    events = load_m1_events(conn, cfg, group)
    if not events:
        raise RuntimeError("M2_INPUT_EMPTY: no matching rows in M1 m2_events_current; "
                           "run Collector poll after new CVE alert, or test offline fixtures")
    clusters = correlate(events, cfg)
    run_at = utc_text(datetime.now(UTC))
    conn.executescript(M2_SCHEMA)
    # Persist atomically, and NEVER change M1 alerts/checkpoints. Incidents are
    # append-only by evidence fingerprint, so future M3 reviews are not overwritten.
    with conn:
        cur = conn.execute(
            "INSERT INTO m2_runs(created_at_utc,config_sha256,source_events,incident_count,filtered_group) "
            "VALUES(?,?,?,?,?)",
            (run_at, digest(cfg_text), len(events), len(clusters), group),
        )
        run_id = cur.lastrowid
        for event in events:
            conn.execute("""INSERT INTO m2_normalized_events
                (case_group,source_id,event_time_utc,agent_id,rule_id,rule_level,user_name,srcip,
                dstip,request_id,process_guid,image,uri,behavior,mitre_json,activity_type,raw_sha256)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(case_group,source_id) DO UPDATE SET
                    behavior=excluded.behavior, mitre_json=excluded.mitre_json,
                    rule_level=excluded.rule_level""",
                (event.case_group,event.source_id,event.event_time_utc,event.agent_id,event.rule_id,
                 event.rule_level,event.user_name,event.srcip,event.dstip,event.request_id,
                 event.process_guid,event.image,event.uri,event.behavior,stable_json(event.mitre),
                 event.activity_type,event.raw_sha256))
        for cluster in clusters:
            identity = incident_id(cluster)
            risk, band, rationale = score_incident(cluster)
            summary = (f"{cluster[0].case_group}: {len(cluster)} Wazuh alert(s), "
                       f"{len({e.rule_id for e in cluster})} distinct rule(s); analyst review required")
            conn.execute("""INSERT INTO m2_incidents
                (incident_id,case_group,first_event_utc,last_event_utc,event_count,risk_score,
                 triage_band,risk_reason_json,summary,review_status,created_at_utc,updated_at_utc)
                VALUES(?,?,?,?,?,?,?,?,?,'PENDING_ANALYST_REVIEW',?,?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    risk_score=excluded.risk_score, triage_band=excluded.triage_band,
                    risk_reason_json=excluded.risk_reason_json, summary=excluded.summary,
                    updated_at_utc=excluded.updated_at_utc
                WHERE m2_incidents.review_status='PENDING_ANALYST_REVIEW'""",
                (identity,cluster[0].case_group,min(e.event_time_utc for e in cluster),
                 max(e.event_time_utc for e in cluster),len(cluster),risk,band,rationale,
                 summary,run_at,run_at))
            # Existing incident state deliberately NOT overwritten, including analyst review.
            for event in cluster:
                conn.execute("""INSERT OR IGNORE INTO m2_incident_evidence
                    (incident_id,case_group,source_id,correlation_basis)
                    VALUES(?,?,?,?)""", (identity,event.case_group,event.source_id,
                                           "shared_agent_context_and_signal_or_single_event"))
            conn.execute("INSERT INTO m2_run_incidents(run_id,incident_id) VALUES(?,?)", (run_id,identity))
    return int(run_id), len(events), len(clusters)


def status(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='m2_runs'").fetchone() is None:
        print("M2_NOT_INITIALIZED: no investigation run completed")
        return
    latest = conn.execute("SELECT run_id,created_at_utc,source_events,incident_count,filtered_group FROM m2_runs ORDER BY run_id DESC LIMIT 1").fetchone()
    if latest is None:
        print("M2_NO_RUNS")
        return
    print(f"M2_LAST_RUN={latest[0]} TIME={latest[1]} EVENTS={latest[2]} INCIDENTS={latest[3]} GROUP={latest[4] or 'ALL'}")
    for row in conn.execute("""SELECT i.incident_id,i.case_group,i.event_count,i.risk_score,i.triage_band,i.review_status
        FROM m2_incidents i JOIN m2_run_incidents ri ON ri.incident_id=i.incident_id
        WHERE ri.run_id=? ORDER BY i.case_group,i.first_event_utc""", (latest[0],)):
        print("INCIDENT=" + row[0] + " GROUP=" + row[1] + f" EVENTS={row[2]} SCORE={row[3]} BAND={row[4]} REVIEW={row[5]}")


def show(conn: sqlite3.Connection, key: str) -> None:
    row = conn.execute("SELECT * FROM m2_incidents WHERE incident_id=?", (key,)).fetchone()
    if row is None:
        raise ValueError(f"Unknown incident ID: {key}")
    print("INCIDENT:", row[0])
    print("GROUP:", row[1], "TIME:", row[2], "->", row[3])
    print("EVENTS:", row[4], "TRIAGE_SCORE:", row[5], "BAND:", row[6])
    print("RISK_EXPLANATION:", row[7])
    print("SUMMARY:", row[8])
    print("REVIEW_STATUS:", row[9])
    for ev in conn.execute("""SELECT e.event_time_utc,e.rule_id,e.agent_id,e.srcip,e.user_name,
            e.behavior,e.activity_type,e.source_id FROM m2_normalized_events e
        JOIN m2_incident_evidence x ON x.case_group=e.case_group AND x.source_id=e.source_id
        WHERE x.incident_id=? ORDER BY e.event_time_utc,e.source_id""", (key,)):
        print("EVIDENCE:", stable_json({"event_time_utc":ev[0],"rule_id":ev[1],"agent_id":ev[2],
              "srcip":ev[3],"user":ev[4],"behavior":ev[5],"activity_type":ev[6],"source_id":ev[7]}))


def cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SOC-AI-BTL M2: evidence-based investigation engine")
    parser.add_argument("mode", choices=("run", "status", "show"))
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--group", help="Optional M1 case group, e.g. CASE04_FUTURE")
    parser.add_argument("--incident", help="Incident ID for show")
    args = parser.parse_args(argv)
    if not args.db.is_file():
        raise FileNotFoundError(f"M1 database not found: {args.db}")
    conn = sqlite3.connect(str(args.db), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        if args.mode == "run":
            text = args.config.read_text(encoding="utf-8")
            cfg = load_config(args.config)
            run_id, n, count = build(conn, cfg, text, args.group)
            print(f"M2_RUN_OK RUN={run_id} EVENTS={n} INCIDENTS={count} SOURCE=m2_events_current")
            print("NOTE: all incidents are triage candidates, not confirmed compromises")
            return 0
        if args.mode == "status":
            status(conn)
            return 0
        if not args.incident:
            parser.error("show requires --incident ID")
        show(conn,args.incident)
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        raise SystemExit(cli())
    except (ValueError, RuntimeError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"M2_ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
