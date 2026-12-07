"""Notification / case-management plugins.

Each plugin module exposes NAME, ENV_KEYS, configured(cfg) -> bool and
send(case, priority, text, payload, cfg) -> None (raises ValueError on failure,
never echoes secrets). Plugins are enabled in soc.json -> integrations.<name>.enabled.
"""
from __future__ import annotations

import importlib

KNOWN = ("telegram", "thehive")


def enabled(settings: dict) -> list:
    """Enabled plugin modules in a stable order. Unknown names are ignored."""
    cfg = (settings or {}).get("integrations") or {"telegram": {"enabled": True}}
    out = []
    for name in KNOWN:
        if (cfg.get(name) or {}).get("enabled"):
            out.append(importlib.import_module(f"integrations.{name}"))
    return out


def plugin_cfg(settings: dict, name: str) -> dict:
    return ((settings or {}).get("integrations") or {}).get(name) or {}
