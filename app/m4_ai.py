"""Groq AI for M4 cross-source cases. Reuses the existing verified M3 request/validation contract.

Stores assessments/reviews in new m4_* tables; NEVER overwrites old M3 assessments.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from m4_engine import DEFAULT_DB, DEFAULT_CONFIG, ROOT, build_payload, dt, load_profiles, now, open_db, ts, jd, digest

PROMPT_VERSION = "m4-multisource-groq-1"


def load_dotenv():
    path=ROOT/".env"
    if not path.is_file():return
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        stripped=raw.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:continue
        key,value=stripped.split("=",1)
        key=key.strip(); value=value.strip().strip('"').strip("'")
        if key in ("GROQ_API_KEY","GROQ_MODEL"):
            os.environ.setdefault(key,value)


def effective_hash(case, payload):
    art=payload.get("context",{}).get("forensic_artifacts",[])
    return digest(jd({"m1_evidence_hash":case["evidence_hash"],"artifacts":art,"prompt":PROMPT_VERSION}))


def eligibility(case, payload, profile, allow_partial=False):
    roles={i["role"] for i in payload["evidence"]}
    ready=set(profile.get("minimum_roles_for_assessment",[]))<=roles
    age=(now()-dt(case["last_event_utc"])).total_seconds()
    settle=int(profile.get("assessment_settle_seconds",120))
    if age<settle:
        return False,"WAIT_SETTLE"
    if ready:
        return True,"READY_FULL"
    if allow_partial or age>=900:
        return True,"READY_PARTIAL_MISSING_"+"_".join(sorted(set(profile.get("minimum_roles_for_assessment",[]))-roles))
    return False,"WAIT_MISSING_ROLES_"+"_".join(sorted(set(profile.get("minimum_roles_for_assessment",[]))-roles))


def assess(conn,case_id,profiles,send=False,allow_partial=False):
    payload,mapping,case=build_payload(conn,case_id,profiles)
    profile=next(p for p in profiles if p["name"]==case["profile"])
    fingerprint=effective_hash(case,payload)
    old=conn.execute("SELECT id FROM m4_assessments WHERE case_id=? AND evidence_hash=?",(case_id,fingerprint)).fetchone()
    if old:
        print(f"M4_AI_SKIPPED_ALREADY_ASSESSED ID={old['id']} CASE={case_id} HASH={fingerprint[:12]}")
        return "duplicate"
    okay,status=eligibility(case,payload,profile,allow_partial=allow_partial)
    if not send:
        print(json.dumps({"case_id":case_id,"eligible":okay,"reason":status,"hash":fingerprint,"input":payload,"map":mapping},ensure_ascii=False,indent=2))
        return "preview"
    if not okay:
        print(f"M4_AI_WAIT CASE={case_id} REASON={status}")
        return "waiting"
    load_dotenv()
    key=os.getenv("GROQ_API_KEY","").strip()
    if not key:raise ValueError("GROQ_API_KEY required for unattended assessment; put it in local .env")
    model=os.getenv("GROQ_MODEL","openai/gpt-oss-120b").strip()
    # Reuse the existing Groq-compatible M3 client and its evidence-reference validation.
    from ai_triage import request_assessment
    response_id,returned_model,result=request_assessment(payload,model,key)
    try:
        with conn:
            cursor=conn.execute("""INSERT INTO m4_assessments(case_id,evidence_hash,created_at_utc,model,response_id,prompt_version,input_json,evidence_map_json,output_json)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (case_id,fingerprint,ts(now()),returned_model,response_id,PROMPT_VERSION,jd(payload),jd(mapping),jd(result)))
    except sqlite3.IntegrityError:
        print(f"M4_AI_SKIPPED_CONCURRENT CASE={case_id}")
        return "duplicate"
    print(f"M4_ASSESSMENT_OK ID={cursor.lastrowid} CASE={case_id} CLASSIFICATION={result['classification']} HASH={fingerprint[:12]}")
    return "created"


def show(conn, assessment_id):
    row=conn.execute("SELECT * FROM m4_assessments WHERE id=?",(assessment_id,)).fetchone()
    if not row:raise ValueError("Unknown M4 assessment")
    reviews=[dict(r) for r in conn.execute("SELECT reviewed_at_utc,analyst,decision,note FROM m4_reviews WHERE assessment_id=? ORDER BY id",(assessment_id,))]
    print(json.dumps({"id":row["id"],"case_id":row["case_id"],"model":row["model"],
        "created_at_utc":row["created_at_utc"],"classification":json.loads(row["output_json"]),
        "evidence_map":json.loads(row["evidence_map_json"]),"reviews":reviews},ensure_ascii=False,indent=2))


def cli(argv=None):
    p=argparse.ArgumentParser(description="M4 multi-source Groq assessment + human review")
    p.add_argument("mode",choices=("preview","assess","pending","status","show","review"))
    p.add_argument("--db",type=Path,default=DEFAULT_DB)
    p.add_argument("--config",type=Path,default=DEFAULT_CONFIG)
    p.add_argument("--case")
    p.add_argument("--assessment",type=int)
    p.add_argument("--send",action="store_true")
    p.add_argument("--allow-partial",action="store_true")
    p.add_argument("--decision",choices=("accepted","rejected"))
    p.add_argument("--analyst")
    p.add_argument("--note")
    args=p.parse_args(argv)
    conn=open_db(args.db,writable=args.mode in ("assess","pending","review"))
    try:
        if args.mode in ("preview","assess"):
            if not args.case:raise ValueError("--case required")
            assess(conn,args.case,load_profiles(args.config),send=(args.mode=="assess" and args.send),allow_partial=args.allow_partial)
        elif args.mode=="pending":
            if not args.send:raise ValueError("pending requires --send to call Groq")
            profiles=load_profiles(args.config)
            rows=conn.execute("SELECT case_id FROM m4_cases ORDER BY anchor_utc DESC LIMIT 100").fetchall()
            for row in rows:
                assess(conn,row["case_id"],profiles,send=True)
        elif args.mode=="status":
            for row in conn.execute("""SELECT c.case_id,c.state,c.evidence_count,a.id AS assessment_id,a.evidence_hash AS assessed_hash
              FROM m4_cases c LEFT JOIN m4_assessments a ON a.id=(SELECT MAX(a2.id) FROM m4_assessments a2 WHERE a2.case_id=c.case_id)
              ORDER BY c.anchor_utc DESC LIMIT 20"""):
                print(f"CASE={row['case_id']} STATUS={row['state']} EVIDENCE={row['evidence_count']} LATEST_ASSESSMENT={row['assessment_id']}")
        elif args.mode=="show":
            if args.assessment is None:raise ValueError("--assessment required")
            show(conn,args.assessment)
        else:
            if args.assessment is None or not args.decision or not (args.analyst or "").strip() or not (args.note or "").strip():
                raise ValueError("review requires --assessment --decision --analyst --note")
            with conn:
                conn.execute("INSERT INTO m4_reviews(assessment_id,reviewed_at_utc,analyst,decision,note) VALUES(?,?,?,?,?)",
                    (args.assessment,ts(now()),args.analyst.strip(),args.decision,args.note.strip()))
            print(f"M4_REVIEW_OK ASSESSMENT={args.assessment} DECISION={args.decision}")
    finally:conn.close()

if __name__=="__main__":
    try:cli()
    except (ValueError,sqlite3.Error,OSError,ImportError) as e:
        print(f"M4_AI_ERROR: {e}",file=sys.stderr)
        sys.exit(2)
