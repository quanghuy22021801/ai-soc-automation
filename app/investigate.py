"""Stable M2 entrypoint: python app/investigate.py run|status|show."""
try:
    from app.investigation import cli
except ModuleNotFoundError:
    from investigation import cli

if __name__ == "__main__":
    import json
    import sqlite3
    import sys
    try:
        raise SystemExit(cli())
    except (ValueError, RuntimeError, OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        print(f"M2_ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
