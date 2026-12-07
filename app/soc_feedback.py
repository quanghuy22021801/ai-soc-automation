"""Analyst feedback: verdict per case, few-shot examples for the AI, and quality metrics.

verdict: true_positive | false_positive | benign_true_positive | inconclusive
outcome: succeeded | failed | unknown (did the attack work, per the analyst)

Few-shot examples carry only validated facts (rules, roles, outcome signal, priority
inputs) plus the analyst's own note, never attacker-controlled text.
Metrics = MTTD/MTTR from m4_response plus false-positive rate and agent agreement.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from m4_engine import DEFAULT_DB, DEFAULT_SETTINGS, case_outcome, jd, load_settings, now, open_db, ts

VERDICTS = ("true_positive", "false_positive", "benign_true_positive", "inconclusive")
OUTCOMES = ("succeeded", "failed", "unknown")


def record(conn, case_id, verdict, analyst, note, outcome="unknown"):
    if verdict not in VERDICTS:
        raise ValueError("verdict must be one of " + ", ".join(VERDICTS))
    if outcome not in OUTCOMES:
        raise ValueError("outcome must be one of " + ", ".join(OUTCOMES))
    if not analyst.strip() or not note.strip():
        raise ValueError("analyst and note are required")
    case = conn.execute("SELECT evidence_hash FROM m4_cases WHERE case_id=?", (case_id,)).fetchone()
    if case is None:
        raise ValueError("Unknown case")
    with conn:
        cur = conn.execute("""INSERT INTO soc_feedback(case_id,verdict,outcome,analyst,note,evidence_hash,created_at_utc)
            VALUES(?,?,?,?,?,?,?)""", (case_id, verdict, outcome, analyst.strip()[:64], note.strip()[:500],
                                       case["evidence_hash"], ts(now())))
    print(f"SOC_FEEDBACK_RECORDED ID={cur.lastrowid} CASE={case_id} VERDICT={verdict} OUTCOME={outcome}")
    return cur.lastrowid


def latest(conn):
    """Latest feedback row per case."""
    try:
        return conn.execute("""SELECT f.* FROM soc_feedback f JOIN (SELECT case_id,MAX(id) AS id FROM soc_feedback GROUP BY case_id) l
            ON l.id=f.id ORDER BY f.id DESC""").fetchall()
    except sqlite3.OperationalError:  # table not created yet (read-only DB before first write)
        return []


def few_shot(conn, settings=None, limit=5, exclude_case=None):
    """Recent analyst-labelled cases as compact examples for the model."""
    out = []
    for row in latest(conn):
        if row["case_id"] == exclude_case:
            continue
        rules = [r["rule_id"] for r in conn.execute("""SELECT DISTINCT a.rule_id FROM m4_case_evidence e
            JOIN alerts a ON a.source_id=e.source_id WHERE e.case_id=? ORDER BY a.rule_id""", (row["case_id"],))]
        roles = [r["role"] for r in conn.execute("SELECT DISTINCT role FROM m4_case_evidence WHERE case_id=? ORDER BY role",
                                                 (row["case_id"],))]
        signal = case_outcome(conn, row["case_id"], settings)
        out.append({"case_id": row["case_id"], "rules": rules, "roles": roles,
                    "pipeline_outcome_signal": signal["verdict"], "http_statuses": signal["http_statuses"],
                    "admin_activity_excluded": len(signal["admin_activity"]),
                    "analyst_verdict": row["verdict"], "analyst_outcome": row["outcome"], "analyst_note": row["note"]})
        if len(out) >= limit:
            break
    return out


def metrics(conn):
    from m4_response import metrics as time_metrics
    result = time_metrics(conn)
    rows = latest(conn)
    counts = {v: 0 for v in VERDICTS}
    for r in rows:
        counts[r["verdict"]] += 1
    decided = counts["true_positive"] + counts["false_positive"] + counts["benign_true_positive"]
    agree = total = 0
    for r in rows:
        try:
            agent = conn.execute("SELECT output_json FROM soc_agent_runs WHERE case_id=? AND status='ok' ORDER BY id DESC LIMIT 1",
                                 (r["case_id"],)).fetchone()
        except sqlite3.OperationalError:
            agent = None
        if agent and r["outcome"] != "unknown":
            total += 1
            agree += json.loads(agent["output_json"]).get("verdict") == r["outcome"]
    result["summary"].update({
        "feedback_cases": len(rows), "verdict_counts": counts,
        "false_positive_rate": round(counts["false_positive"] / decided, 3) if decided else None,
        "agent_outcome_agreement": round(agree / total, 3) if total else None,
    })
    result["summary"]["note"] += (" false_positive_rate = FP / (TP + FP + benign TP) over cases with analyst feedback; "
                                  "agent_outcome_agreement compares the L2 agent verdict with the analyst outcome.")
    return result


def cli(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    p = argparse.ArgumentParser(description="Analyst feedback (verdict per case), few-shot examples and SOC metrics")
    p.add_argument("mode", choices=("record", "list", "fewshot", "metrics"))
    p.add_argument("--db", type=Path, default=DEFAULT_DB)
    p.add_argument("--settings", type=Path, default=DEFAULT_SETTINGS)
    p.add_argument("--case")
    p.add_argument("--verdict", choices=VERDICTS)
    p.add_argument("--outcome", choices=OUTCOMES, default="unknown")
    p.add_argument("--analyst", default="")
    p.add_argument("--note", default="")
    args = p.parse_args(argv)
    conn = open_db(args.db, writable=args.mode == "record")
    try:
        if args.mode == "record":
            if not args.case or not args.verdict:
                raise ValueError("record requires --case --verdict --analyst --note [--outcome]")
            record(conn, args.case, args.verdict, args.analyst, args.note, args.outcome)
        elif args.mode == "list":
            for r in latest(conn):
                print(f"CASE={r['case_id']} VERDICT={r['verdict']} OUTCOME={r['outcome']} BY={r['analyst']} AT={r['created_at_utc']} NOTE={r['note']}")
        elif args.mode == "fewshot":
            print(json.dumps(few_shot(conn, load_settings(args.settings)), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(metrics(conn), ensure_ascii=False, indent=2))
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, sqlite3.Error, OSError) as e:
        print(f"SOC_FEEDBACK_ERROR: {e}", file=sys.stderr)
        sys.exit(2)
