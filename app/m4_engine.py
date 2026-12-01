"""M4 cross-source evidence overlay for existing M1 SQLite; original M1/M2/M3 tables stay untouched.

No attack execution, no synthetic alerts. Evidence must originate in M1 alerts and pass SHA-256 checks.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "data" / "soc_evidence.sqlite3"
DEFAULT_CONFIG = ROOT / "config" / "m4_profiles.json"
UTC = timezone.utc

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS m4_cases (
 case_id TEXT PRIMARY KEY, profile TEXT NOT NULL, agent_id TEXT NOT NULL,
 anchor_utc TEXT NOT NULL, first_event_utc TEXT NOT NULL, last_event_utc TEXT NOT NULL,
 evidence_hash TEXT NOT NULL, evidence_count INTEGER NOT NULL, state TEXT NOT NULL,
 updated_at_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS m4_cases_profile_anchor ON m4_cases(profile,anchor_utc);
CREATE TABLE IF NOT EXISTS m4_case_evidence (
 case_id TEXT NOT NULL REFERENCES m4_cases(case_id),
 source_id TEXT NOT NULL REFERENCES alerts(source_id),
 evidence_time_utc TEXT NOT NULL, role TEXT NOT NULL,
 sha256 TEXT NOT NULL, PRIMARY KEY(case_id,source_id)
);
CREATE TABLE IF NOT EXISTS m4_artifacts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL REFERENCES m4_cases(case_id),
 kind TEXT NOT NULL, filename TEXT NOT NULL, sha256 TEXT NOT NULL,
 imported_at_utc TEXT NOT NULL, UNIQUE(case_id,kind,sha256)
);
CREATE TABLE IF NOT EXISTS m4_assessments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL REFERENCES m4_cases(case_id),
 evidence_hash TEXT NOT NULL, created_at_utc TEXT NOT NULL,
 model TEXT NOT NULL, response_id TEXT NOT NULL UNIQUE, prompt_version TEXT NOT NULL,
 input_json TEXT NOT NULL, evidence_map_json TEXT NOT NULL, output_json TEXT NOT NULL,
 UNIQUE(case_id,evidence_hash)
);
CREATE TABLE IF NOT EXISTS m4_reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 assessment_id INTEGER NOT NULL REFERENCES m4_assessments(id),
 reviewed_at_utc TEXT NOT NULL, analyst TEXT NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('accepted','rejected')),
 note TEXT NOT NULL
);
"""


def jd(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(data):
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def now():
    return datetime.now(UTC)


def dt(value):
    if isinstance(value, datetime):
        result = value
    else:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError(f"Timestamp missing timezone: {value!r}")
    return result.astimezone(UTC)


def ts(value):
    return dt(value).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def nested(obj, key):
    cur = obj
    for part in key.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def matches(event, spec):
    for path, expectation in spec.get("match", {}).items():
        value = nested(event, path)
        if isinstance(expectation, dict):
            if "prefix" in expectation and not str(value or "").startswith(expectation["prefix"]):
                return False
            if "contains" in expectation and expectation["contains"] not in str(value or ""):
                return False
            if "in" in expectation and str(value) not in {str(x) for x in expectation["in"]}:
                return False
        elif str(value) != str(expectation):
            return False
    return True


def source_time(event, collected_time, role):
    # Wazuh data timestamps can lag; prefer original sensor timestamps when present.
    candidates = {
        "network": ("data.timestamp",),
        "http": ("data.timestamp_utc",),
        "asset": ("data.timestamp_utc",),
        "endpoint": (),
    }.get(role, ())
    for path in candidates:
        value = nested(event, path)
        if value:
            try:
                candidate = dt(value)
                if abs((candidate - dt(collected_time)).total_seconds()) <= 300:
                    return candidate
            except (ValueError, TypeError):
                pass
    return dt(collected_time)


def open_db(path, *, writable=False):
    path = Path(path)
    if not path.is_file():
        raise ValueError(f"Existing M1 SQLite not found: {path}")
    mode = "rw" if writable else "ro"
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode={mode}", uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    if writable:
        conn.executescript(SCHEMA)
    return conn


def load_profiles(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    profiles = data["profiles"]
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("At least one M4 detection profile is required")
    for profile in profiles:
        if not profile.get("name") or not any(x.get("anchor") for x in profile.get("sources", [])):
            raise ValueError("Each profile requires a name and anchor source")
    return profiles


def read_events(conn, profile, since, until):
    ids = sorted({str(s["rule_id"]) for s in profile["sources"]})
    sql = "SELECT source_id,agent_id,rule_id,raw_json,sha256,event_time_utc FROM alerts WHERE rule_id IN (" + ",".join("?" for _ in ids) + ") AND event_time_utc>=? AND event_time_utc<=? ORDER BY event_time_utc,source_id"
    # Include lookback for asset inventory and sensor clock skew, but bound to 1 day.
    rows = conn.execute(sql, (*ids, ts(since-timedelta(hours=24)), ts(until+timedelta(minutes=5))))
    out = []
    for row in rows:
        if str(row["agent_id"]) != str(profile["agent_id"]):
            continue
        original = row["raw_json"]
        if digest(original) != row["sha256"]:
            raise ValueError("M1 SHA-256 mismatch: " + row["source_id"])
        event = json.loads(original)
        if not isinstance(event, dict):
            raise ValueError("M1 alert not a JSON object")
        for spec in profile["sources"]:
            if str(row["rule_id"]) != str(spec["rule_id"]) or not matches(event, spec):
                continue
            role = spec["role"]
            when = source_time(event, row["event_time_utc"], role)
            out.append({"source_id":row["source_id"],"sha256":row["sha256"],"role":role,
                        "time":when,"wazuh_time":dt(row["event_time_utc"]),"agent_id":str(row["agent_id"]),
                        "rule_id":str(row["rule_id"]),"event":event,"spec":spec})
            break
    return out


def cluster_network(events, gap_seconds):
    anchors = sorted((x for x in events if x["spec"].get("anchor")), key=lambda x:(x["time"],x["source_id"]))
    sessions = []
    for item in anchors:
        target = nested(item["event"], "data.dest_ip")
        if (sessions and item["time"]-sessions[-1][-1]["time"] <= timedelta(seconds=gap_seconds)
                and item["agent_id"]==sessions[-1][0]["agent_id"]
                and target==nested(sessions[-1][0]["event"],"data.dest_ip")):
            sessions[-1].append(item)
        else:
            sessions.append([item])
    return sessions


def choose_evidence(events, session, profile, ownership=None, session_index=None):
    first = session[0]["time"]
    last = session[-1]["time"]
    before = timedelta(seconds=int(profile.get("window_before_seconds",45)))
    after = timedelta(seconds=int(profile.get("window_after_seconds",180)))
    selected = {e["source_id"]:e for e in session}
    for item in events:
        if item["source_id"] in selected or item["role"] in ("asset", "network"):
            continue
        if ownership is not None and ownership.get(item["source_id"]) != session_index:
            continue
        if item["agent_id"]!=session[0]["agent_id"]:
            continue
        if first-before <= item["time"] <= last+after:
            selected[item["source_id"]] = item
    # Inventory is context only: latest snapshot BEFORE the attack and within 24h.
    assets = [e for e in events if e["role"]=="asset" and first-timedelta(hours=24) <= e["time"] <= first]
    if assets:
        asset = max(assets, key=lambda e:e["time"])
        selected[asset["source_id"]] = asset
    return sorted(selected.values(),key=lambda e:(e["time"],e["source_id"]))


def case_strength(selected):
    roles = {e["role"] for e in selected}
    if {"network", "http", "endpoint"} <= roles:
        return "MULTI_SOURCE_TRIAGE_READY"
    return "PARTIAL_EVIDENCE"


def correlate(conn, profiles, since, until):
    created = changed = 0
    for p in profiles:
        events = read_events(conn,p,since,until)
        sessions = [s for s in cluster_network(events,int(p.get("session_gap_seconds",75)))
                    if since <= s[0]["time"] <= until]
        # Each HTTP/process event can belong to at most one network session.
        # Inventory remains shared context; it is not counted as an attack action.
        ownership = {}
        for item in events:
            if item["role"] in ("network", "asset"):
                continue
            candidates=[]
            for i, session in enumerate(sessions):
                first,last=session[0]["time"],session[-1]["time"]
                if item["agent_id"]!=session[0]["agent_id"]:
                    continue
                before=timedelta(seconds=int(p.get("window_before_seconds",45)))
                after=timedelta(seconds=int(p.get("window_after_seconds",180)))
                if first-before <= item["time"] <= last+after:
                    distance=min(abs((item["time"]-net["time"]).total_seconds()) for net in session)
                    candidates.append((distance, i))
            if candidates:
                ownership[item["source_id"]]=min(candidates)[1]
        for i,session in enumerate(sessions):
            first = session[0]["time"]
            chosen = choose_evidence(events,session,p,ownership,i)
            # Match an existing stored anchor to avoid duplicate case IDs after later polling.
            old = conn.execute("SELECT case_id,anchor_utc FROM m4_cases WHERE profile=? AND agent_id=? AND anchor_utc>=? AND anchor_utc<=? ORDER BY anchor_utc LIMIT 1",
                (p["name"],str(p["agent_id"]),ts(first-timedelta(seconds=30)),ts(first+timedelta(seconds=30)))).fetchone()
            case_id = old["case_id"] if old else "M4-"+digest(p["name"]+"|"+session[0]["source_id"])[:20].upper()
            fingerprint = digest(jd(sorted((e["source_id"],e["sha256"],e["role"]) for e in chosen)))
            prior = conn.execute("SELECT evidence_hash FROM m4_cases WHERE case_id=?", (case_id,)).fetchone()
            state = case_strength(chosen)
            with conn:
                conn.execute("""INSERT INTO m4_cases(case_id,profile,agent_id,anchor_utc,first_event_utc,last_event_utc,evidence_hash,evidence_count,state,updated_at_utc)
                    VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET
                    first_event_utc=excluded.first_event_utc,last_event_utc=excluded.last_event_utc,
                    evidence_hash=excluded.evidence_hash,evidence_count=excluded.evidence_count,
                    state=excluded.state,updated_at_utc=excluded.updated_at_utc""",
                    (case_id,p["name"],str(p["agent_id"]),ts(dt(old["anchor_utc"]) if old else first),
                     ts(min(e["time"] for e in chosen)),ts(max(e["time"] for e in chosen)),
                     fingerprint,len(chosen),state,ts(now())))
                conn.execute("DELETE FROM m4_case_evidence WHERE case_id=?",(case_id,))
                conn.executemany("INSERT INTO m4_case_evidence(case_id,source_id,evidence_time_utc,role,sha256) VALUES(?,?,?,?,?)",
                    [(case_id,e["source_id"],ts(e["time"]),e["role"],e["sha256"]) for e in chosen])
            if prior is None: created += 1
            elif prior["evidence_hash"]!=fingerprint: changed += 1
            print(f"M4_CASE={case_id} STATE={state} ROLES={','.join(sorted(set(e['role'] for e in chosen)))} EVIDENCE={len(chosen)} NEW={'yes' if prior is None else 'no'} CHANGED={'yes' if prior and prior['evidence_hash']!=fingerprint else 'no'}")
    return created,changed


def extract_brief(event,spec):
    fields = {}
    for key in spec.get("expose",[]):
        value = nested(event,key)
        if value is not None:
            rendered = jd(value) if isinstance(value,(list,dict)) else str(value)
            fields[key] = rendered[:600]
    return fields


def build_payload(conn,case_id,profiles):
    case = conn.execute("SELECT * FROM m4_cases WHERE case_id=?",(case_id,)).fetchone()
    if case is None: raise ValueError("M4 case not found: "+case_id)
    profile = next((p for p in profiles if p["name"]==case["profile"]),None)
    if profile is None:raise ValueError("M4 profile missing for case")
    rows = conn.execute("""SELECT e.source_id,e.role,e.evidence_time_utc,e.sha256,a.raw_json,a.sha256 AS current_hash,a.event_time_utc,a.rule_id
        FROM m4_case_evidence e JOIN alerts a ON a.source_id=e.source_id
        WHERE e.case_id=? ORDER BY e.evidence_time_utc,e.source_id LIMIT 51""",(case_id,)).fetchall()
    if not rows or len(rows)>50 or len(rows)!=case["evidence_count"]:
        raise ValueError("Expected 1–50 linked evidence items")
    data = []; mapping={}
    for i,row in enumerate(rows,1):
        if digest(row["raw_json"])!=row["sha256"] or row["sha256"]!=row["current_hash"]:
            raise ValueError("Evidence SHA mismatch: "+row["source_id"])
        event=json.loads(row["raw_json"])
        spec=next((s for s in profile["sources"] if s["role"]==row["role"] and str(s["rule_id"])==str(row["rule_id"])),None)
        if spec is None or not matches(event,spec):
            raise ValueError("Correlated evidence no longer matches profile: "+row["source_id"])
        ref=f"E{i:02d}"
        data.append({"ref":ref,"role":row["role"],"rule_id":str(row["rule_id"]),
            "timestamp_utc":row["evidence_time_utc"],"wazuh_timestamp_utc":row["event_time_utc"],
            "observed_fields":extract_brief(event,spec),
            "evidence_class":"context_only" if spec.get("context_only") else "detection_or_telemetry"})
        mapping[ref]={"source_id":row["source_id"],"sha256":row["sha256"]}
    # Extra forensic artifacts are separate from M1 alerts; their hash and provenance are explicit.
    artifacts=[{"kind":r["kind"],"filename":Path(r["filename"]).name,"sha256":r["sha256"]}
        for r in conn.execute("SELECT kind,filename,sha256 FROM m4_artifacts WHERE case_id=? ORDER BY id",(case_id,))]
    payload={"scope":"investigation", "case_id":case_id,"profile":case["profile"],
        "correlation_status":case["state"],"evidence":data,
        "context":{"pfSense_clock":"unverified; do not correlate by its log timestamp",
                   "forensic_artifacts":artifacts,
                   "limitations":["Rule 100423 matches an OpenWire indicator, not all variants of CVE-2023-46604",
                                  "Process anomaly plus HTTP retrieval alone does not establish complete exploit attribution",
                                  "Container inventory is context, not exploit proof"]}}
    return payload,mapping,case


def attach_artifact(conn,case_id,source,kind,expected_sha=None):
    if conn.execute("SELECT 1 FROM m4_cases WHERE case_id=?",(case_id,)).fetchone() is None:
        raise ValueError("Unknown case ID")
    source=Path(source).resolve()
    if not source.is_file(): raise ValueError("Artifact file not found")
    if source.stat().st_size > 200*1024*1024: raise ValueError("Artifact exceeds 200 MB guardrail")
    h=hashlib.sha256()
    with source.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    sha=h.hexdigest()
    if expected_sha and sha.lower()!=expected_sha.lower():raise ValueError("Expected SHA-256 mismatch")
    dst=ROOT/"data"/"m4_artifacts"/case_id
    dst.mkdir(parents=True,exist_ok=True)
    target=dst/(sha[:12]+"-"+source.name)
    if source!=target.resolve():
        shutil.copy2(source,target)
    with conn:
        conn.execute("INSERT OR IGNORE INTO m4_artifacts(case_id,kind,filename,sha256,imported_at_utc) VALUES(?,?,?,?,?)",
                     (case_id,kind,str(target),sha,ts(now())))
    print(f"M4_ARTIFACT_IMPORTED CASE={case_id} KIND={kind} SHA256={sha} PATH={target}")


def cli(argv=None):
    p=argparse.ArgumentParser(description="M4 evidence-first multi-source correlation overlay")
    p.add_argument("mode",choices=("run","status","preview","attach"))
    p.add_argument("--db",type=Path,default=DEFAULT_DB)
    p.add_argument("--config",type=Path,default=DEFAULT_CONFIG)
    p.add_argument("--since",help="ISO8601 time with timezone; defaults to previous 24 hours")
    p.add_argument("--until",help="ISO8601 time with timezone")
    p.add_argument("--case",help="M4 case ID for preview/attach")
    p.add_argument("--path",type=Path,help="forensic evidence file (attach)")
    p.add_argument("--kind",default="supporting_artifact")
    p.add_argument("--sha256",help="optional independent expected hash")
    args=p.parse_args(argv)
    profiles=load_profiles(args.config)
    if args.mode in ("run","attach"):
        conn=open_db(args.db,writable=True)
    else:conn=open_db(args.db)
    try:
        if args.mode=="run":
            until=dt(args.until) if args.until else now()
            since=dt(args.since) if args.since else until-timedelta(hours=24)
            if since>=until:raise ValueError("--since must precede --until")
            created,changed=correlate(conn,profiles,since,until)
            print(f"M4_CORRELATION_OK NEW_CASES={created} CHANGED_CASES={changed}")
        elif args.mode=="status":
            for r in conn.execute("SELECT case_id,profile,anchor_utc,evidence_count,state,evidence_hash FROM m4_cases ORDER BY anchor_utc DESC LIMIT 20"):
                print(f"CASE={r['case_id']} PROFILE={r['profile']} ANCHOR={r['anchor_utc']} EVENTS={r['evidence_count']} STATUS={r['state']} FINGERPRINT={r['evidence_hash'][:12]}")
        elif args.mode=="preview":
            if not args.case:raise ValueError("--case is required")
            payload, mapping, _=build_payload(conn,args.case,profiles)
            print(json.dumps({"payload":payload,"evidence_map":mapping},ensure_ascii=False,indent=2))
        else:
            if not args.case or not args.path:raise ValueError("attach requires --case and --path")
            attach_artifact(conn,args.case,args.path,args.kind,args.sha256)
    finally:conn.close()

if __name__=="__main__":
    try:cli()
    except (ValueError,sqlite3.Error,OSError,KeyError,TypeError) as e:
        print(f"M4_ERROR: {e}",file=sys.stderr)
        sys.exit(2)
