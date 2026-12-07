"""Behaviour-based outcome of a case: did the attack succeed? CVE-agnostic.

Success signs (any of):
  - an attack request answered with HTTP 2xx;
  - a process run by a web-service user whose parent is the web server, or, when the
    parent is unknown, run on the attacked host within causal_window_seconds AFTER an
    attack request and not explained by an admin `docker exec`;
  - an outbound connection alert from the attacked host after the attack.
Admin activity (docker exec, sudo, exec before the attack) is reported but never counts.

Input: list of (role, normalized_alert, ref) as produced by soc_normalize.normalize.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone

SUCCESS_SIGNS = ("post_exploitation_signs", "outbound_after_attack", "possible_success_http_2xx")

DEFAULTS = {
    "attack_groups": ["ids", "attack", "web_attack", "exploit_attempt", "network_detection", "web"],
    "web_service_users": ["daemon", "www-data", "apache", "nginx", "httpd"],
    "web_service_uids": ["1", "33", "48"],
    "web_server_parents": ["httpd", "apache2", "nginx", "php-fpm", "java"],
    "admin_parents": ["runc", "containerd-shim", "containerd-shim-runc-v2", "sudo", "sshd", "docker", "dockerd"],
    "causal_window_seconds": 60, "docker_exec_window_seconds": 15,
    "outbound_window_minutes": 15, "outbound_min_level": 5, "outbound_groups": ["outbound"],
    "success_http_min": 200, "success_http_max": 299, "failed_http_min": 400,
}


def _dt(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc)
    text = str(value).replace("Z", "+00:00")
    if len(text) > 5 and text[-5] in "+-" and text[-3] != ":":  # +0000 -> +00:00
        text = text[:-2] + ":" + text[-2:]
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def _base(path):
    return str(path or "").rstrip("/").rsplit("/", 1)[-1].lower()


def _is_private(ip):
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return True


def is_attack(norm, cfg):
    groups = set(norm["rule"]["groups"])
    if groups & set(cfg.get("outbound_groups", [])):
        return False  # e.g. rule 100703: the protected host connecting out, never an inbound attack
    return norm["category"] in ("network", "http") and (
        bool(groups & set(cfg["attack_groups"])) or (norm["rule"]["level"] or 0) >= 7)


def classify_exec(norm, attack_times, docker_execs, cfg):
    """Return (counts_as_success, reason) for one endpoint process alert."""
    proc = norm.get("process") or {}
    parent = _base(proc.get("parent_exe"))
    uid, user = str(proc.get("uid") or ""), str(norm.get("user") or "").lower()
    web_user = uid in cfg["web_service_uids"] or user in cfg["web_service_users"]
    if parent and parent in cfg["admin_parents"]:
        return False, f"admin parent {parent}"
    when = _dt(norm["ts"])
    window = cfg["docker_exec_window_seconds"]
    for t, container in docker_execs:
        if abs((when - t).total_seconds()) <= window:
            return False, f"docker exec into {container or 'container'} at the same time (admin activity)"
    if parent:
        if parent in cfg["web_server_parents"] and web_user:
            return True, f"web-service user ran {_base(proc.get('exe'))} with parent {parent}"
        return False, f"parent {parent} is not a web server"
    if not web_user:
        return False, "process not run by a web-service user"
    after = [(when - t).total_seconds() for t in attack_times if (when - t).total_seconds() >= 0]
    if after and min(after) <= cfg["causal_window_seconds"]:
        return True, f"web-service user ran {_base(proc.get('exe'))} {int(min(after))}s after an attack request"
    if not after:
        return False, "process ran before any attack request (not caused by it)"
    return False, f"process ran {int(min(after))}s after the attack, outside the causal window"


def assess(items, cfg=None, profile_case=False):
    cfg = {**DEFAULTS, **(cfg or {})}
    candidates = [(ref, n) for role, n, ref in items if is_attack(n, cfg)]
    # Inbound attacks only: an alert whose source is itself an attacked host is that host
    # talking out (a success sign below), not a new attack on the destination.
    # Walk in time order: once a host has been attacked, its own connections are outbound,
    # even back to the attacker (reverse shell), so the attacker never becomes a "target".
    targets, attacks = set(), []
    for ref, n in sorted(candidates, key=lambda x: _dt(x[1]["ts"])):
        if n.get("src_ip") and n["src_ip"] in targets:
            continue
        attacks.append((ref, n))
        targets.add(n.get("dst_ip") or n.get("host"))
    attack_times = [_dt(n["ts"]) for _, n in attacks]
    victims = {n["host"] for _, n in attacks if n.get("host")} | {n["dst_ip"] for _, n in attacks if n.get("dst_ip")}
    docker_execs = [(_dt(n["ts"]), n.get("container")) for _, n, _ in items
                    if "exec_start" in str(n.get("docker_action") or "")]
    statuses = sorted({n["http_status"] for _, n in attacks if isinstance(n.get("http_status"), int)})
    signs, admin = [], []
    for role, n, ref in items:
        if role != "endpoint":
            continue
        if profile_case:  # legacy profile already constrains the process (e.g. cwd /opt/activemq)
            signs.append({"ref": ref, "sign": "post_exploitation_signs", "why": "process matched the case profile"})
            continue
        ok, why = classify_exec(n, attack_times, docker_execs, cfg)
        (signs if ok else admin).append({"ref": ref, "sign": "post_exploitation_signs" if ok else "excluded", "why": why})
    if attack_times:
        first = min(attack_times)
        for role, n, ref in items:
            if role != "network" or n.get("src_ip") not in victims or is_attack(n, cfg) and n.get("dst_ip") in victims:
                continue
            delta = (_dt(n["ts"]) - first).total_seconds()
            if (0 <= delta <= cfg["outbound_window_minutes"] * 60 and (n["rule"]["level"] or 0) >= cfg["outbound_min_level"]
                    and n.get("dst_ip") and not (n["dst_ip"] in victims)):
                signs.append({"ref": ref, "sign": "outbound_after_attack",
                              "why": f"attacked host {n['src_ip']} connected out to {n['dst_ip']} {int(delta)}s after the attack"})
    for ref, n in attacks:
        s = n.get("http_status")
        if isinstance(s, int) and cfg["success_http_min"] <= s <= cfg["success_http_max"]:
            signs.append({"ref": ref, "sign": "possible_success_http_2xx", "why": f"attack request answered HTTP {s}"})
    order = {s: i for i, s in enumerate(SUCCESS_SIGNS)}
    if signs:
        verdict = min((s["sign"] for s in signs), key=lambda s: order[s])
    elif statuses and all(s >= cfg["failed_http_min"] for s in statuses):
        verdict = "attempt_failed_http_4xx_5xx"
    elif attacks:
        verdict = "attempt_outcome_unknown"
    else:
        verdict = "unknown"
    roles = {role for role, _, _ in items}
    missing = []
    if "endpoint" not in roles:
        missing.append("endpoint/process telemetry (auditd/Sysmon) for the target service")
    if "http" not in roles and any(n["category"] == "network" for _, n in attacks):
        missing.append("web server access log of the target service")
    return {"verdict": verdict, "success_signs": signs, "admin_activity": admin,
            "http_statuses": statuses, "endpoint_evidence": any(s["sign"] == "post_exploitation_signs" for s in signs),
            "missing_sources": missing,
            "basis": "Behaviour rules computed by the pipeline (HTTP answer, process lineage/timing, outbound traffic); a hint, not proof."}
