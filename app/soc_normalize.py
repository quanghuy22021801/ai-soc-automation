"""Normalise any Wazuh alert into one schema, driven by config (soc.json -> normalize).

A new log source needs only new field paths or a group->category entry in the
config; no code change. Free-text fields (url, command, user agent, raw log) are
returned separately so callers keep them marked as untrusted.

Schema (all optional except rule):
  ts, category (network|http|endpoint|auth|asset|alert), source, rule{id,level,description,groups},
  src_ip, src_port, dst_ip, dst_port, host, agent_name, agent_ip, user,
  process{exe,cmd,pid,ppid,uid,parent_exe,cwd}, url, http_method, http_status, user_agent,
  container, docker_action, signature, mitre[]
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

UNTRUSTED_KEYS = ("url", "user_agent", "process_cmd", "raw_log")

DEFAULT_FIELDS = {
    "src_ip": ["data.src_ip", "data.srcip", "data.flow.src_ip"],
    "src_port": ["data.src_port", "data.srcport"],
    "dst_ip": ["data.dest_ip", "data.dst_ip", "data.dstip", "data.flow.dest_ip"],
    "dst_port": ["data.dest_port", "data.dst_port", "data.dstport"],
    "user": ["data.srcuser", "data.dstuser"],
    "process_exe": ["data.audit.exe"],
    "process_cmd": ["data.audit.command"],
    "process_pid": ["data.audit.pid"],
    "process_ppid": ["data.audit.ppid"],
    "process_uid": ["data.audit.uid", "data.audit.euid"],
    "process_parent_exe": ["data.audit.parent_exe"],
    "process_cwd": ["data.audit.cwd"],
    "url": ["data.http.url", "data.url", "data.uri"],
    "http_method": ["data.http.http_method", "data.method"],
    "http_status": ["data.http.status", "data.status"],
    "user_agent": ["data.http.http_user_agent", "data.user_agent"],
    "container": ["data.container_name", "data.docker.Actor.Attributes.name", "data.Actor.Attributes.name"],
    "docker_action": ["data.docker.Action", "data.Action"],
    "signature": ["data.alert.signature"],
    "category_hint": ["data.alert.category"],
}
DEFAULT_CATEGORY_BY_GROUP = {"ids": "network", "suricata": "network", "web": "http", "accesslog": "http",
                             "audit": "endpoint", "sysmon": "endpoint", "authentication_failed": "auth",
                             "docker": "asset"}

# Apache/NGINX common & combined log (e.g. container stdout via Docker json log -> data.log).
ACCESS_LOG_RE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]{1,64}\] "([A-Z]{3,10}) (\S{1,8192}) [^"]{0,32}" (\d{3}) ')


def nested(obj: Any, key: str) -> Any:
    cur = obj
    for part in key.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def valid_ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _first(event: dict, paths: list[str]) -> Any:
    for path in paths:
        value = nested(event, path)
        if value not in (None, "", [], {}):
            return value
    return None


def _int(value: Any) -> int | None:
    return int(value) if str(value).strip().lstrip("-").isdigit() else None


def _text(value: Any, limit: int = 2000) -> str | None:
    if value is None:
        return None
    if isinstance(value, dict):  # auditd execve {"a0":..,"a1":..}
        value = " ".join(str(value[k]) for k in sorted(value) if k.startswith("a") and k[1:].isdigit())
    return str(value)[:limit]


def parse_access_log(line: Any) -> dict | None:
    match = ACCESS_LOG_RE.match(line) if isinstance(line, str) else None
    if not match:
        return None
    return {"src_ip": valid_ip(match.group(1)), "http_method": match.group(2),
            "url": match.group(3), "http_status": int(match.group(4))}


def mitre_ids(event: dict) -> list[str]:
    ids = []
    for path in ("rule.mitre.id", "data.alert.metadata.mitre_technique_id"):
        value = nested(event, path)
        for item in value if isinstance(value, list) else ([value] if value else []):
            item = str(item).replace("_", ".")
            if re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", item) and item not in ids:
                ids.append(item)
    return ids


def normalize(event: dict, cfg: dict | None = None, rule_roles: dict | None = None) -> dict:
    cfg = cfg or {}
    fields = {**DEFAULT_FIELDS, **cfg.get("fields", {})}
    by_group = {**DEFAULT_CATEGORY_BY_GROUP, **cfg.get("category_by_group", {})}
    groups = nested(event, "rule.groups") or []
    groups = [str(g) for g in (groups if isinstance(groups, list) else [groups])]
    rule_id = str(nested(event, "rule.id") or "")
    out: dict[str, Any] = {
        "ts": nested(event, "timestamp"),
        "rule": {"id": rule_id, "level": _int(nested(event, "rule.level")),
                 "description": _text(nested(event, "rule.description"), 300), "groups": groups},
        "agent_name": _text(nested(event, "agent.name"), 64), "agent_ip": valid_ip(nested(event, "agent.ip") or ""),
        "source": _text(nested(event, "location"), 200),
    }
    for key in ("src_ip", "dst_ip"):
        out[key] = valid_ip(_first(event, fields[key]) or "")
    for key in ("src_port", "dst_port", "http_status"):
        out[key] = _int(_first(event, fields[key]))
    for key in ("user", "url", "http_method", "user_agent", "container", "docker_action", "signature", "category_hint"):
        out[key] = _text(_first(event, fields[key]), 300 if key not in ("url", "user_agent") else 2000)
    if out["container"]:
        out["container"] = out["container"].lstrip("/")
    process = {
        "exe": _text(_first(event, fields["process_exe"]), 300),
        "cmd": _text(_first(event, fields["process_cmd"]) or nested(event, "data.audit.execve")),
        "pid": _int(_first(event, fields["process_pid"])), "ppid": _int(_first(event, fields["process_ppid"])),
        "uid": _text(_first(event, fields["process_uid"]), 16),
        "parent_exe": _text(_first(event, fields["process_parent_exe"]), 300),
        "cwd": _text(_first(event, fields["process_cwd"]), 300),
    }
    out["process"] = process if any(v is not None for v in process.values()) else None
    raw_log = nested(event, "data.log")
    access = parse_access_log(raw_log)
    if access:
        for key, value in access.items():
            if out.get(key) in (None, ""):
                out[key] = value
    out["raw_log"] = _text(raw_log) if raw_log is not None else None
    # Host = the asset the alert is about: the target of network traffic, else the reporting agent.
    out["host"] = out["dst_ip"] or out["agent_ip"] or (out["agent_name"] and re.sub(r"[^A-Za-z0-9_.-]", "", out["agent_name"])) or None
    role = (rule_roles or {}).get(rule_id, {}).get("role")
    if not role:
        role = next((by_group[g] for g in groups if g in by_group), None)
    if not role:
        role = ("endpoint" if out["process"] else "http" if access or out["http_status"] is not None and not out["signature"]
                else "network" if out["signature"] or out["dst_ip"] else "alert")
    out["category"] = role
    out["mitre"] = mitre_ids(event)
    return out


def trusted_view(norm: dict) -> dict:
    """The structured, validated part of a normalised alert (safe to show the model as facts)."""
    view = {k: v for k, v in norm.items() if k not in UNTRUSTED_KEYS and k != "process" and v not in (None, [], "")}
    if norm.get("process"):
        view["process"] = {k: v for k, v in norm["process"].items() if k != "cmd" and v is not None}
    return view


def untrusted_view(norm: dict) -> dict:
    view = {k: norm[k] for k in ("url", "user_agent", "raw_log") if norm.get(k)}
    if norm.get("process") and norm["process"].get("cmd"):
        view["process_cmd"] = norm["process"]["cmd"]
    return view
