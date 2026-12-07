"""Response suggestions with mandatory analyst approval, plus MTTD/MTTR metrics.

This module NEVER executes a containment action. It only records suggestions
(block a source IP, isolate a container) as text with manual steps. An analyst
approves or rejects each one, then marks it done after doing it by hand.

MTTD = detected_at (case first created by the pipeline) - first evidence time.
MTTR = resolved_at (analyst closes the case) - detected_at.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sqlite3
import sys
from pathlib import Path

from m4_engine import DEFAULT_DB, DEFAULT_SETTINGS, SUCCESS_SIGNS, case_outcome, dt, load_settings, nested, now, open_db, ts


def _case_evidence(conn, case_id):
    rows = conn.execute("""SELECT e.role,a.raw_json FROM m4_case_evidence e JOIN alerts a ON a.source_id=e.source_id
        WHERE e.case_id=? ORDER BY e.evidence_time_utc""", (case_id,)).fetchall()
    return [(r["role"], json.loads(r["raw_json"])) for r in rows]


def _protected_ips(settings):
    from m4_enrich import load_assets
    ips = set(settings.get("response", {}).get("never_block", []))
    for asset in load_assets(settings):
        ips.update(asset.get("ips", []))
    return ips


def _service_containers(settings):
    """(ip, port) -> container name from the analyst-maintained asset inventory."""
    import re
    from m4_enrich import load_assets
    out = {}
    for asset in load_assets(settings):
        for port, name in (asset.get("services") or {}).items():
            if str(port).isdigit() and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", str(name)):
                for ip in asset.get("ips", []):
                    out[(str(ip), str(port))] = str(name)
    return out


def suggestions_for(conn, case_id, settings):
    """Deterministic playbook. Returns [(action, target, rationale, steps)]."""
    out = []
    evidence = _case_evidence(conn, case_id)
    protected = _protected_ips(settings)
    roles = {role for role, _ in evidence}
    sources, services, containers = set(), set(), set()
    for role, event in evidence:
        src = nested(event, "data.src_ip")
        dst, port = nested(event, "data.dest_ip"), nested(event, "data.dest_port")
        if role == "network" and src:
            try:
                sources.add(str(ipaddress.ip_address(str(src))))
            except ValueError:
                pass
            if dst and port and str(port).isdigit():
                services.add((str(dst), str(port)))
        name = nested(event, "data.container_name")
        if role == "asset" and name:
            containers.add(str(name).lstrip("/")[:100])
    for ip in sorted(sources):
        if ip in protected:
            continue
        scope = "IP nội bộ lab, xác minh không phải máy quản trị" if not ipaddress.ip_address(ip).is_global else "IP công cộng"
        out.append(("block_ip", ip,
                    f"Nguồn {ip} gửi lưu lượng khớp chữ ký tấn công ({scope}).",
                    f"Thủ công trên pfSense sau khi duyệt: tạo rule Block nguồn {ip} ở interface phía kẻ tấn công, "
                    f"ghi lại thời điểm và gỡ khi đóng case. Pipeline không tự chạy."))
    # Isolation only when there are signs of compromise; a failed attempt gets block_ip only.
    if case_outcome(conn, case_id, settings)["verdict"] not in SUCCESS_SIGNS:
        return out
    if not containers:  # assets.json "services": {"8081": "container-name"} names the published service
        mapped = _service_containers(settings)
        for dst, port in sorted(services):
            if (dst, port) in mapped:
                containers.add(mapped[(dst, port)])
    for name in sorted(containers):
        out.append(("isolate_container", name,
                    f"Container {name} có dấu hiệu bị khai thác (vai trò: {', '.join(sorted(roles))}).",
                    f"Thủ công trên Docker host sau khi duyệt: docker network disconnect <network> {name} "
                    f"(hoặc docker pause {name}). Không xóa container để giữ chứng cứ."))
    if not containers:
        for dst, port in sorted(services):
            out.append(("isolate_container", f"{dst}:{port}",
                        f"Dịch vụ {dst}:{port} là đích của lưu lượng tấn công; chưa có inventory container.",
                        f"Thủ công trên host {dst} sau khi duyệt: docker ps --filter publish={port} để xác định container, "
                        f"rồi docker network disconnect/pause container đó. Không xóa container."))
    return out


def propose(conn, settings, limit=100):
    created = 0
    for row in conn.execute("SELECT case_id FROM m4_cases ORDER BY anchor_utc DESC LIMIT ?", (limit,)).fetchall():
        current = suggestions_for(conn, row["case_id"], settings)
        wanted = {(a, t) for a, t, _, _ in current}
        # Withdraw untouched suggestions that new evidence no longer supports; decided ones stay as history.
        for old in conn.execute("SELECT id,action,target FROM m4_response_actions WHERE case_id=? AND status='proposed'", (row["case_id"],)).fetchall():
            if (old["action"], old["target"]) not in wanted:
                with conn:
                    conn.execute("DELETE FROM m4_response_actions WHERE id=? AND status='proposed'", (old["id"],))
                print(f"M4_RESPONSE_WITHDRAWN ID={old['id']} CASE={row['case_id']} ACTION={old['action']} TARGET={old['target']} (not supported by current evidence)")
        for action, target, rationale, steps in current:
            with conn:
                cur = conn.execute("""INSERT OR IGNORE INTO m4_response_actions
                    (case_id,action,target,rationale,suggested_steps,status,proposed_at_utc) VALUES(?,?,?,?,?,'proposed',?)""",
                    (row["case_id"], action, target, rationale, steps, ts(now())))
            if cur.rowcount:
                created += 1
                print(f"M4_RESPONSE_PROPOSED ID={cur.lastrowid} CASE={row['case_id']} ACTION={action} TARGET={target} STATUS=proposed")
    print(f"M4_RESPONSE_PROPOSE_OK NEW={created} (nothing executed; analyst approval required)")
    return created


def _mark_first_response(conn, case_id):
    conn.execute("UPDATE m4_case_meta SET first_response_at_utc=? WHERE case_id=? AND first_response_at_utc IS NULL",
                 (ts(now()), case_id))


def decide(conn, action_id, decision, analyst, note):
    if decision not in ("approved", "rejected"):
        raise ValueError("decision must be approved or rejected")
    if not analyst.strip() or not note.strip():
        raise ValueError("analyst and note are required")
    row = conn.execute("SELECT case_id,status FROM m4_response_actions WHERE id=?", (action_id,)).fetchone()
    if row is None:
        raise ValueError("Unknown response action")
    if row["status"] != "proposed":
        raise ValueError(f"Action already {row['status']}")
    with conn:
        conn.execute("UPDATE m4_response_actions SET status=?,decided_at_utc=?,analyst=?,note=? WHERE id=?",
                     (decision, ts(now()), analyst.strip(), note.strip(), action_id))
        _mark_first_response(conn, row["case_id"])
    print(f"M4_RESPONSE_DECIDED ID={action_id} DECISION={decision} (no action executed by the pipeline)")


def mark_done(conn, action_id, analyst, note):
    row = conn.execute("SELECT status FROM m4_response_actions WHERE id=?", (action_id,)).fetchone()
    if row is None or row["status"] != "approved":
        raise ValueError("Only an approved action can be marked done")
    if not analyst.strip() or not note.strip():
        raise ValueError("analyst and note are required")
    with conn:
        conn.execute("UPDATE m4_response_actions SET status='done',note=note||' | done: '||?,analyst=? WHERE id=?",
                     (note.strip(), analyst.strip(), action_id))
    print(f"M4_RESPONSE_DONE ID={action_id} (recorded as executed manually by {analyst.strip()})")


def close_case(conn, case_id, analyst, note):
    if not analyst.strip() or not note.strip():
        raise ValueError("analyst and note are required")
    if conn.execute("SELECT 1 FROM m4_cases WHERE case_id=?", (case_id,)).fetchone() is None:
        raise ValueError("Unknown case")
    with conn:
        conn.execute("INSERT OR IGNORE INTO m4_case_meta(case_id,kind,entities_json,mitre_json) VALUES(?,'profile','{}','[]')", (case_id,))
        _mark_first_response(conn, case_id)
        conn.execute("UPDATE m4_case_meta SET resolved_at_utc=? WHERE case_id=? AND resolved_at_utc IS NULL", (ts(now()), case_id))
    print(f"M4_CASE_CLOSED CASE={case_id} ANALYST={analyst.strip()}")


def metrics(conn):
    has_ingest = any(c[1] == "ingested_at_utc" for c in conn.execute("PRAGMA table_info(alerts)"))
    ingest = ("(SELECT MIN(a.ingested_at_utc) FROM m4_case_evidence e JOIN alerts a ON a.source_id=e.source_id "
              "WHERE e.case_id=c.case_id)") if has_ingest else "NULL"
    rows = conn.execute(f"""SELECT c.case_id,c.profile,c.first_event_utc,m.detected_at_utc,m.notified_at_utc,
        m.first_response_at_utc,m.resolved_at_utc,{ingest} AS first_ingested_utc
        FROM m4_cases c LEFT JOIN m4_case_meta m ON m.case_id=c.case_id
        ORDER BY c.anchor_utc DESC""").fetchall()
    out, mttd, mttr = [], [], []
    for r in rows:
        # M1 collection delay: first evidence copied into SQLite minus first event time.
        lag = (dt(r["first_ingested_utc"]) - dt(r["first_event_utc"])).total_seconds() if r["first_ingested_utc"] else None
        d = (dt(r["detected_at_utc"]) - dt(r["first_event_utc"])).total_seconds() if r["detected_at_utc"] else None
        rr = (dt(r["resolved_at_utc"]) - dt(r["detected_at_utc"])).total_seconds() if r["resolved_at_utc"] and r["detected_at_utc"] else None
        if d is not None: mttd.append(d)
        if rr is not None: mttr.append(rr)
        out.append({"case_id": r["case_id"], "profile": r["profile"], "mttd_seconds": d, "mttr_seconds": rr,
                    "m1_ingest_lag_seconds": lag,
                    "detected_at_utc": r["detected_at_utc"], "notified_at_utc": r["notified_at_utc"],
                    "first_response_at_utc": r["first_response_at_utc"], "resolved_at_utc": r["resolved_at_utc"]})
    summary = {"cases": len(out),
               "mean_mttd_seconds": round(sum(mttd) / len(mttd), 1) if mttd else None,
               "mean_mttr_seconds": round(sum(mttr) / len(mttr), 1) if mttr else None,
               "note": ("MTTD = case created by M4 minus first event; cases created before this feature show null, and the first "
                        "run after deployment includes the deployment gap. m1_ingest_lag_seconds = M1 collection delay. "
                        "MTTR = analyst close minus detection.")}
    return {"summary": summary, "cases": out}


def cli(argv=None):
    if hasattr(sys.stdout, "reconfigure"):  # Vietnamese text on a cp1252 pipe must not crash the stage
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    p = argparse.ArgumentParser(description="M4 response suggestions (analyst approval required, never auto-run) and MTTD/MTTR")
    p.add_argument("mode", choices=("propose", "list", "decide", "done", "close", "metrics"))
    p.add_argument("--db", type=Path, default=DEFAULT_DB)
    p.add_argument("--settings", type=Path, default=DEFAULT_SETTINGS)
    p.add_argument("--id", type=int)
    p.add_argument("--case")
    p.add_argument("--decision", choices=("approved", "rejected"))
    p.add_argument("--analyst", default="")
    p.add_argument("--note", default="")
    args = p.parse_args(argv)
    settings = load_settings(args.settings)
    conn = open_db(args.db, writable=args.mode in ("propose", "decide", "done", "close"))
    try:
        if args.mode == "propose":
            propose(conn, settings)
        elif args.mode == "list":
            sql = "SELECT * FROM m4_response_actions" + (" WHERE case_id=?" if args.case else "") + " ORDER BY id DESC LIMIT 50"
            for r in conn.execute(sql, (args.case,) if args.case else ()):
                print(f"ID={r['id']} CASE={r['case_id']} ACTION={r['action']} TARGET={r['target']} STATUS={r['status']}\n  WHY: {r['rationale']}\n  STEPS: {r['suggested_steps']}")
        elif args.mode == "decide":
            if args.id is None or not args.decision:
                raise ValueError("decide requires --id --decision --analyst --note")
            decide(conn, args.id, args.decision, args.analyst, args.note)
        elif args.mode == "done":
            if args.id is None:
                raise ValueError("done requires --id --analyst --note")
            mark_done(conn, args.id, args.analyst, args.note)
        elif args.mode == "close":
            if not args.case:
                raise ValueError("close requires --case --analyst --note")
            close_case(conn, args.case, args.analyst, args.note)
        else:
            print(json.dumps(metrics(conn), ensure_ascii=False, indent=2))
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, sqlite3.Error, OSError) as e:
        print(f"M4_RESPONSE_ERROR: {e}", file=sys.stderr)
        sys.exit(2)
