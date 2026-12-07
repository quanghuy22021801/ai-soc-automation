"""On-call notification (Telegram) with a deterministic priority.

Priority comes from rule level, asset criticality/patch status, multi-source
correlation, IP reputation and prompt-injection indicators. The AI verdict can
only RAISE priority, never lower it, so a manipulated or failed AI response
cannot silence a high-priority case.

Rules:
- priority <= notify_min_priority (default P2): notify, whatever the AI says
  (if there is no AI verdict yet, wait notify_without_ai_after_seconds first).
- lower priority: notify only when the AI classifies the case as suspicious.
- one message per case, channel and priority; later messages only on escalation.
- channels are plugins (app/integrations: telegram, thehive), enabled in soc.json.
Missing keys for a channel: skipped and logged, never fails.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

import integrations
from integrations.telegram import send_message as send_telegram  # noqa: F401  (backwards-compatible name)

from m4_engine import (DEFAULT_CONFIG, DEFAULT_DB, DEFAULT_SETTINGS, SUCCESS_SIGNS, build_payload, dt, load_dotenv,
                       load_profiles, load_settings, now, open_db, ts)

PRIORITIES = ["P1", "P2", "P3", "P4"]
CRITICALITY_POINTS = {"critical": 3, "high": 2, "medium": 1}


def deterministic_priority(payload, case):
    score, reasons = 0, []
    levels = [e["rule_level"] for e in payload["evidence"] if isinstance(e.get("rule_level"), int)]
    top = max(levels) if levels else 0
    if top >= 12: score += 3; reasons.append(f"rule level {top}")
    elif top >= 10: score += 2; reasons.append(f"rule level {top}")
    elif top >= 7: score += 1; reasons.append(f"rule level {top}")
    assets = payload.get("enrichment", {}).get("assets", [])
    if assets:
        crit = max(assets, key=lambda a: CRITICALITY_POINTS.get(a["criticality"], 0))
        pts = CRITICALITY_POINTS.get(crit["criticality"], 0)
        if pts: score += pts; reasons.append(f"asset {crit['criticality']}")
        if any(a["patch_status"] == "vulnerable" for a in assets):
            score += 1; reasons.append("asset chưa vá")
    if case["state"] in ("MULTI_SOURCE_TRIAGE_READY", "ENTITY_MULTI_ALERT") and len({e["rule_id"] for e in payload["evidence"]}) > 1:
        score += 1; reasons.append("tương quan nhiều nguồn")
    for ip, rep in payload.get("enrichment", {}).get("source_ip_reputation", {}).items():
        s = rep.get("abuse_confidence_score")
        if isinstance(s, int) and s >= 75: score += 2; reasons.append(f"AbuseIPDB {ip}={s}")
        elif isinstance(s, int) and s >= 25: score += 1; reasons.append(f"AbuseIPDB {ip}={s}")
    if payload.get("data_handling", {}).get("instruction_like_refs"):
        score += 1; reasons.append("dữ liệu chứa câu lệnh nhắm vào AI")
    priority = "P1" if score >= 6 else "P2" if score >= 4 else "P3" if score >= 2 else "P4"
    return priority, score, reasons


def combine(priority, classification, outcome=None, agent_verdict=None):
    # AI (L1 classification or L2 agent verdict) can only raise priority by one step.
    if (classification == "suspicious" or agent_verdict == "succeeded") and priority != "P1":
        priority = PRIORITIES[PRIORITIES.index(priority) - 1]
    # P1 is reserved for signs of success (HTTP 2xx on the exploit, process on the endpoint).
    # A failed or unconfirmed attempt is capped at P2, whatever the score or the AI says.
    if priority == "P1" and (outcome or {}).get("verdict") not in SUCCESS_SIGNS:
        priority = "P2"
    return priority  # AI can never lower the deterministic priority


def latest_agent(conn, case_id):
    try:
        row = conn.execute("SELECT output_json FROM soc_agent_runs WHERE case_id=? AND status='ok' ORDER BY id DESC LIMIT 1",
                           (case_id,)).fetchone()
    except sqlite3.OperationalError:  # agent never ran on this DB
        return None
    return json.loads(row["output_json"]) if row else None


def latest_assessment(conn, case_id):
    row = conn.execute("SELECT id,output_json FROM m4_assessments WHERE case_id=? ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
    return (row["id"], json.loads(row["output_json"])) if row else (None, None)


def format_message(case, payload, priority, reasons, assessment, actions, agent=None):
    ev = payload["evidence"]
    sigs = sorted({e["observed_fields"].get("data.alert.signature") or e["observed_fields"].get("rule.description") or f"rule {e['rule_id']}"
                   for e in ev})[:4]
    ent = payload.get("entities", {})
    lines = [f"[{priority}] SOC case {case['case_id']}",
             f"Profile: {case['profile']} | Trạng thái: {case['state']} | Evidence: {case['evidence_count']}",
             f"Thời gian: {case['first_event_utc']} → {case['last_event_utc']} (UTC)",
             f"Nguồn: {', '.join(ent.get('src_ips', [])) or '-'} → Đích: {', '.join(ent.get('dest_ips', []) or ent.get('hosts', [])) or '-'}",
             "Dấu hiệu: " + "; ".join(str(s)[:120] for s in sigs),
             "MITRE: " + (", ".join(f"{t['id']} {t['name']}" for t in payload.get("mitre_attack", [])) or "-"),
             "Kết quả: " + str(payload.get("outcome_signals", {}).get("verdict", "unknown"))
             + (f" (HTTP {', '.join(map(str, payload['outcome_signals']['http_statuses']))})" if payload.get("outcome_signals", {}).get("http_statuses") else ""),
             "Lý do ưu tiên: " + (", ".join(reasons) or "-")]
    if assessment:
        lines.append(f"AI: {assessment['classification']} — {assessment['summary'][:300]}")
    else:
        lines.append("AI: chưa có đánh giá (cảnh báo theo luật xác định)")
    if agent:
        lines.append(f"AI điều tra L2: {agent.get('verdict')} — {str(agent.get('summary', ''))[:300]}")
    for a in actions[:3]:
        lines.append(f"Đề xuất #{a['id']} [{a['status']}]: {a['action']} {a['target']}")
    lines.append("Không có hành động nào được tự động thực thi. Duyệt: python app/m4_response.py decide --id N ...")
    # Attacker-controlled fields (URL, user agent, command) are deliberately not included.
    return "\n".join(lines)[:3900]


def send_telegram(token, chat_id, text, silent, timeout=10):
    body = json.dumps({"chat_id": chat_id, "text": text, "disable_notification": bool(silent),
                       "disable_web_page_preview": True}).encode("utf-8")
    request = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=body,
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read(64 * 1024))
    except urllib.error.HTTPError as exc:
        raise ValueError(f"Telegram HTTP {exc.code}") from None  # never echo the URL: it contains the token
    except OSError as exc:
        raise ValueError(f"Telegram connection failed ({type(exc).__name__})") from None
    if not result.get("ok"):
        raise ValueError("Telegram API returned ok=false")


def evaluate(conn, case, profiles, settings, no_ai=False):
    """Return (decision, priority, reasons, text, assessment). decision: notify|wait|skip."""
    cfg = settings.get("priority", {})
    payload, _, _ = build_payload(conn, case["case_id"], profiles, settings)
    base, _, reasons = deterministic_priority(payload, case)
    _, assessment = latest_assessment(conn, case["case_id"])
    classification = assessment["classification"] if assessment else None
    agent = latest_agent(conn, case["case_id"])
    agent_verdict = (agent or {}).get("verdict")
    outcome = payload.get("outcome_signals", {})
    priority = combine(base, classification, outcome, agent_verdict)
    if classification == "suspicious":
        reasons = reasons + ["AI: suspicious"]
    if agent_verdict == "succeeded":
        reasons = reasons + ["AI điều tra L2: succeeded"]
    if outcome.get("verdict") not in SUCCESS_SIGNS:
        reasons = reasons + [f"chưa có dấu hiệu thành công ({outcome.get('verdict', 'unknown')}), tối đa P2"]
    threshold = cfg.get("notify_min_priority", "P2")
    actions = [dict(r) for r in conn.execute("SELECT id,action,target,status FROM m4_response_actions WHERE case_id=? ORDER BY id", (case["case_id"],))]
    text = format_message(case, payload, priority, reasons, assessment, actions, agent)
    if PRIORITIES.index(priority) <= PRIORITIES.index(threshold):
        if assessment is None and not no_ai:
            age = (now() - dt(case["last_event_utc"])).total_seconds()
            if age < int(cfg.get("notify_without_ai_after_seconds", 600)):
                return "wait", priority, reasons, text, assessment
        return "notify", priority, reasons, text, assessment
    if classification == "suspicious":
        return "notify", priority, reasons, text, assessment
    return "skip", priority, reasons, text, assessment


def pending(conn, profiles, settings, send=False, no_ai=False, sender=None):
    """Evaluate recent cases and page every enabled channel. sender overrides the Telegram
    transport (tests). Returns the number of messages sent."""
    cfg = settings.get("priority", {})
    max_age = float(cfg.get("notify_max_case_age_hours", 24))
    channels = integrations.enabled(settings)
    load_dotenv({k for c in channels for k in c.ENV_KEYS})
    sent = 0
    for case in conn.execute("SELECT * FROM m4_cases ORDER BY anchor_utc DESC LIMIT 100").fetchall():
        if (now() - dt(case["last_event_utc"])).total_seconds() > max_age * 3600:
            continue  # old cases (e.g. historical CASE04) are never paged on deploy
        decision, priority, reasons, text, _ = evaluate(conn, case, profiles, settings, no_ai)
        if decision != "notify":
            print(f"M4_NOTIFY_{decision.upper()} CASE={case['case_id']} PRIORITY={priority}")
            continue
        payload = None
        for channel in channels:
            name = channel.NAME
            prior = conn.execute("SELECT priority FROM m4_notifications WHERE case_id=? AND channel=?", (case["case_id"], name)).fetchall()
            if prior and min(PRIORITIES.index(r["priority"]) for r in prior) <= PRIORITIES.index(priority):
                print(f"M4_NOTIFY_ALREADY_SENT CASE={case['case_id']} PRIORITY={priority}" + ("" if name == "telegram" else f" CHANNEL={name}"))
                continue
            if not send:
                print(f"M4_NOTIFY_PREVIEW CASE={case['case_id']} PRIORITY={priority} CHANNEL={name}\n{text}")
                continue
            pcfg = integrations.plugin_cfg(settings, name)
            if not channel.configured(pcfg):
                print(f"M4_NOTIFY_SKIPPED_NOT_CONFIGURED CASE={case['case_id']} PRIORITY={priority} CHANNEL={name} ({channel.SETUP_HINT})")
                continue
            if payload is None:
                payload, _, _ = build_payload(conn, case["case_id"], profiles, settings, enrich=False)
            try:
                if name == "telegram" and sender is not None:
                    channel.send(case, priority, text, payload, pcfg, sender=sender)
                else:
                    channel.send(case, priority, text, payload, pcfg)
            except ValueError as exc:
                print(f"M4_NOTIFY_FAILED CASE={case['case_id']} CHANNEL={name} ERROR={exc}")
                continue
            with conn:
                conn.execute("INSERT OR IGNORE INTO m4_notifications(case_id,channel,priority,trigger,evidence_hash,sent_at_utc) VALUES(?,?,?,?,?,?)",
                             (case["case_id"], name, priority, ",".join(reasons)[:500], case["evidence_hash"], ts(now())))
                conn.execute("UPDATE m4_case_meta SET notified_at_utc=? WHERE case_id=? AND notified_at_utc IS NULL", (ts(now()), case["case_id"]))
            sent += 1
            print(f"M4_NOTIFY_SENT CASE={case['case_id']} PRIORITY={priority} CHANNEL={name}")
    print(f"M4_NOTIFY_OK SENT={sent}")
    return sent


def cli(argv=None):
    if hasattr(sys.stdout, "reconfigure"):  # Vietnamese text on a cp1252 pipe must not crash the stage
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    p = argparse.ArgumentParser(description="M4 on-call notification (Telegram) by priority")
    p.add_argument("mode", choices=("pending",))
    p.add_argument("--db", type=Path, default=DEFAULT_DB)
    p.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    p.add_argument("--settings", type=Path, default=DEFAULT_SETTINGS)
    p.add_argument("--send", action="store_true", help="actually send; default is preview")
    p.add_argument("--no-ai", action="store_true", help="AI disabled this cycle: do not wait for an AI verdict")
    args = p.parse_args(argv)
    conn = open_db(args.db, writable=True)
    try:
        pending(conn, load_profiles(args.config), load_settings(args.settings), send=args.send, no_ai=args.no_ai)
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, sqlite3.Error, OSError) as e:
        print(f"M4_NOTIFY_ERROR: {e}", file=sys.stderr)
        sys.exit(2)
