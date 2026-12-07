"""TheHive 5 case-management stub (disabled by default).

When enabled in soc.json (integrations.thehive.enabled, url) and THEHIVE_API_KEY is
in .env, each paged case becomes a TheHive alert (POST /api/v1/alert). Only
validated facts are sent (case id, priority, entities, MITRE, outcome), never
attacker-controlled text. sourceRef = case id, so TheHive deduplicates repeats.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

NAME = "thehive"
ENV_KEYS = ("THEHIVE_API_KEY",)
SETUP_HINT = "set integrations.thehive.url in config/soc.json and THEHIVE_API_KEY in .env"
SEVERITY = {"P1": 4, "P2": 3, "P3": 2, "P4": 1}


def configured(cfg=None):
    return bool((cfg or {}).get("url")) and bool(os.getenv("THEHIVE_API_KEY", "").strip())


def build_alert(case, priority, payload):
    ent = payload.get("entities", {})
    observables = [{"dataType": "ip", "data": ip} for ip in ent.get("src_ips", []) + ent.get("dest_ips", [])]
    return {"type": "soc-ai", "source": "SOC-AI-BTL", "sourceRef": case["case_id"],
            "title": f"[{priority}] SOC case {case['case_id']}",
            "description": (f"Profile {case['profile']}, state {case['state']}, evidence {case['evidence_count']}.\n"
                            f"Outcome: {payload.get('outcome_signals', {}).get('verdict', 'unknown')}"),
            "severity": SEVERITY.get(priority, 2), "tags": [m["id"] for m in payload.get("mitre_attack", [])],
            "observables": observables}


def send(case, priority, text, payload, cfg=None, opener=urllib.request.urlopen):
    cfg = cfg or {}
    body = json.dumps(build_alert(case, priority, payload)).encode("utf-8")
    request = urllib.request.Request(cfg["url"].rstrip("/") + "/api/v1/alert", data=body, method="POST",
                                     headers={"Content-Type": "application/json",
                                              "Authorization": "Bearer " + os.getenv("THEHIVE_API_KEY", "").strip()})
    try:
        with opener(request, timeout=int(cfg.get("timeout_seconds", 10))) as response:
            response.read(64 * 1024)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"TheHive HTTP {exc.code}") from None
    except OSError as exc:
        raise ValueError(f"TheHive connection failed ({type(exc).__name__})") from None
