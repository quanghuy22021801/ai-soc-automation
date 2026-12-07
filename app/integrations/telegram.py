"""Telegram on-call channel. Keys: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID (.env, never printed)."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

NAME = "telegram"
ENV_KEYS = ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID")
SETUP_HINT = "add TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID to .env"


def send_message(token, chat_id, text, silent, timeout=10):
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


def configured(cfg=None):
    return all(os.getenv(k, "").strip() for k in ENV_KEYS)


def send(case, priority, text, payload, cfg=None, sender=None):
    (sender or send_message)(os.getenv("TELEGRAM_BOT_TOKEN", "").strip(), os.getenv("TELEGRAM_CHAT_ID", "").strip(),
                             text, silent=priority in ("P3", "P4"))
