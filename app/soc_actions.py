"""Execute an analyst-APPROVED response action. Dry-run by default; every attempt is audited.

Rules (all must hold for a live change):
  1. the action row in m4_response_actions has status 'approved' (decided by a human analyst);
  2. config/soc.json response.execute_live is true;
  3. the operator passes --live on the command line.
Otherwise the plan is only recorded in soc_action_audit (mode dry_run). Nothing here is
called by the orchestrator: execution is always a manual, per-action command.

block_ip          -> pfSense-pkg-RESTAPI (pfrest) v2: add the IP to firewall alias
                     response.pfsense.alias_name (a block rule using that alias must exist).
                     Key: PFSENSE_API_KEY in .env (header X-API-Key).
isolate_container -> ssh (key-based, BatchMode) to response.docker_host.ssh_target and run
                     `docker pause <name>` or `docker network disconnect <network> <name>`.
                     argv list, no shell; names validated. The container is never removed.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import ssl
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from m4_engine import DEFAULT_DB, DEFAULT_SETTINGS, jd, load_dotenv, load_settings, now, open_db, ts

CONTAINER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
SSH_TARGET_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}@[A-Za-z0-9_.-]{1,253}")
ALIAS_RE = re.compile(r"[A-Za-z0-9_]{1,31}")


def _protected(settings):
    from m4_enrich import load_assets
    ips = set(settings.get("response", {}).get("never_block", []))
    for asset in load_assets(settings):
        ips.update(asset.get("ips", []))
    return ips


def plan(row, settings):
    """Validated description of what would run. Raises ValueError when the action cannot be executed."""
    cfg = settings.get("response", {})
    if row["action"] == "block_ip":
        try:
            ip = str(ipaddress.ip_address(row["target"]))
        except ValueError:
            raise ValueError("block_ip target is not an IP address") from None
        if ip in _protected(settings):
            raise ValueError(f"{ip} is protected (never_block / asset inventory)")
        pf = cfg.get("pfsense", {})
        alias = pf.get("alias_name", "SOC_BLOCKLIST")
        if not ALIAS_RE.fullmatch(alias):
            raise ValueError("invalid pfSense alias name")
        return {"type": "pfsense_alias_add", "base_url": pf.get("base_url", ""), "alias": alias, "address": ip,
                "verify_tls": bool(pf.get("verify_tls", True))}
    if row["action"] == "isolate_container":
        name = row["target"]
        if not CONTAINER_RE.fullmatch(name) or ":" in name:
            raise ValueError("isolate needs a container name (target is a host:port; find the container with docker ps first)")
        dh = cfg.get("docker_host", {})
        target = dh.get("ssh_target", "")
        mode = dh.get("isolate_mode", "pause")
        if mode == "disconnect":
            network = dh.get("network", "")
            if not CONTAINER_RE.fullmatch(network or ""):
                raise ValueError("isolate_mode=disconnect needs response.docker_host.network")
            remote = ["docker", "network", "disconnect", network, name]
        elif mode == "pause":
            remote = ["docker", "pause", name]
        else:
            raise ValueError("isolate_mode must be pause or disconnect")
        return {"type": "docker_isolate", "ssh_target": target, "mode": mode,
                "argv": ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", target, "--", *remote]}
    raise ValueError("unknown action " + str(row["action"]))


def _pf_request(method, url, key, verify, body=None, opener=urllib.request.urlopen):
    ctx = ssl.create_default_context()
    if not verify:  # lab self-signed certificate; explicit opt-out in soc.json
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"X-API-Key": key, "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with opener(req, timeout=15, context=ctx) as resp:
            return json.loads(resp.read(1024 * 1024))
    except urllib.error.HTTPError as exc:
        raise ValueError(f"pfSense API HTTP {exc.code}") from None
    except OSError as exc:
        raise ValueError(f"pfSense API connection failed ({type(exc).__name__})") from None


def run_pfsense(p, opener=urllib.request.urlopen):
    load_dotenv({"PFSENSE_API_KEY"})
    key = os.getenv("PFSENSE_API_KEY", "").strip()
    if not key or not p["base_url"].startswith("https://"):
        raise ValueError("needs response.pfsense.base_url (https://...) and PFSENSE_API_KEY in .env")
    base = p["base_url"].rstrip("/")
    aliases = _pf_request("GET", base + "/api/v2/firewall/aliases", key, p["verify_tls"], opener=opener).get("data", [])
    alias = next((a for a in aliases if a.get("name") == p["alias"]), None)
    if alias is None:
        raise ValueError(f"alias {p['alias']} not found on pfSense (create it and a block rule first)")
    addresses = list(alias.get("address") or [])
    if p["address"] in addresses:
        return f"{p['address']} already in alias {p['alias']}"
    # Object ids are array indexes in pfrest (they shift after deletes), so the alias list is
    # re-read right before every PATCH instead of caching the id.
    _pf_request("PATCH", base + "/api/v2/firewall/alias", key, p["verify_tls"],
                {"id": alias["id"], "address": addresses + [p["address"]], "apply": True}, opener=opener)
    try:  # explicit apply as well, in case the alias endpoint ignores the apply parameter
        _pf_request("POST", base + "/api/v2/firewall/apply", key, p["verify_tls"], {}, opener=opener)
    except ValueError as exc:
        if "HTTP 404" not in str(exc):
            raise
    return f"added {p['address']} to alias {p['alias']} (applied)"


def run_docker(p, runner=subprocess.run):
    if not SSH_TARGET_RE.fullmatch(p["ssh_target"] or ""):
        raise ValueError("needs response.docker_host.ssh_target as user@host (key-based SSH)")
    result = runner(p["argv"], shell=False, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise ValueError(f"docker command failed (exit {result.returncode}): {(result.stderr or '')[:200]}")
    return f"docker {p['mode']} ok: {(result.stdout or '').strip()[:100]}"


def execute(conn, action_id, operator, settings, live=False, opener=urllib.request.urlopen, runner=subprocess.run):
    if not operator.strip():
        raise ValueError("--operator is required")
    row = conn.execute("SELECT * FROM m4_response_actions WHERE id=?", (action_id,)).fetchone()
    if row is None:
        raise ValueError("Unknown response action")
    if row["status"] != "approved":
        raise ValueError(f"Action is '{row['status']}': only an analyst-approved action can be executed")
    p = plan(row, settings)
    live_allowed = bool(settings.get("response", {}).get("execute_live", False))
    mode = "live" if live and live_allowed else "dry_run"
    if mode == "dry_run":
        why = "not executed (dry-run" + ("; execute_live=false in soc.json" if live and not live_allowed else "") + ")"
        result = why
    else:
        try:
            result = run_pfsense(p, opener) if p["type"] == "pfsense_alias_add" else run_docker(p, runner)
        except ValueError as exc:
            result = "FAILED: " + str(exc)
    with conn:
        conn.execute("""INSERT INTO soc_action_audit(action_id,case_id,action,target,mode,operator,plan_json,result,created_at_utc)
            VALUES(?,?,?,?,?,?,?,?,?)""", (action_id, row["case_id"], row["action"], row["target"], mode,
                                           operator.strip()[:64], jd(p), result[:500], ts(now())))
        if mode == "live" and not result.startswith("FAILED"):
            conn.execute("UPDATE m4_response_actions SET status='done',note=COALESCE(note,'')||' | executed: '||? WHERE id=?",
                         (result[:200], action_id))
            conn.execute("UPDATE m4_case_meta SET first_response_at_utc=? WHERE case_id=? AND first_response_at_utc IS NULL",
                         (ts(now()), row["case_id"]))
    print(f"SOC_ACTION MODE={mode} ID={action_id} ACTION={row['action']} TARGET={row['target']} RESULT={result}")
    return mode, result


def cli(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    p = argparse.ArgumentParser(description="Execute an approved response action (dry-run unless execute_live and --live)")
    p.add_argument("mode", choices=("execute", "audit"))
    p.add_argument("--db", type=Path, default=DEFAULT_DB)
    p.add_argument("--settings", type=Path, default=DEFAULT_SETTINGS)
    p.add_argument("--id", type=int)
    p.add_argument("--operator", default="")
    p.add_argument("--live", action="store_true", help="really change pfSense/docker (also needs response.execute_live=true)")
    args = p.parse_args(argv)
    conn = open_db(args.db, writable=args.mode == "execute")
    try:
        if args.mode == "execute":
            if args.id is None:
                raise ValueError("execute requires --id --operator [--live]")
            execute(conn, args.id, args.operator, load_settings(args.settings), live=args.live)
        else:
            try:
                rows = conn.execute("SELECT * FROM soc_action_audit ORDER BY id DESC LIMIT 50").fetchall()
            except sqlite3.OperationalError:
                rows = []
            for r in rows:
                print(f"AUDIT={r['id']} AT={r['created_at_utc']} MODE={r['mode']} ACTION_ID={r['action_id']} {r['action']} {r['target']} BY={r['operator']} RESULT={r['result']}")
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        cli()
    except (ValueError, sqlite3.Error, OSError) as e:
        print(f"SOC_ACTION_ERROR: {e}", file=sys.stderr)
        sys.exit(2)
