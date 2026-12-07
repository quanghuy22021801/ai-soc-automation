"""Standard logging for the SOC modules: one format, level from soc.json (log_level) or SOC_LOG_LEVEL.

Usage: LOG = soc_log.get(__name__). Output goes to stderr so stdout markers
(M4_CASE=..., M4_NOTIFY_OK ...) that the orchestrator parses stay unchanged.
"""
from __future__ import annotations

import logging
import os
import sys

FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
_configured = False


def setup(level: str | None = None) -> None:
    global _configured
    level = (os.environ.get("SOC_LOG_LEVEL") or level or "INFO").upper()
    root = logging.getLogger("soc")
    if not _configured:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(FORMAT))
        root.addHandler(handler)
        root.propagate = False
        _configured = True
    root.setLevel(getattr(logging, level, logging.INFO))


def get(name: str) -> logging.Logger:
    if not _configured:
        setup()
    return logging.getLogger("soc." + name.rsplit(".", 1)[-1])
