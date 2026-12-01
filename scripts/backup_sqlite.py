"""Consistent SQLite online backup, including M1 WAL content."""
import sqlite3
from datetime import datetime
from pathlib import Path

root=Path(__file__).resolve().parents[1]
src=root/"data"/"soc_evidence.sqlite3"
if not src.is_file():
    raise SystemExit(f"DB not found: {src}")
dst=root/"data"/f"soc_evidence.before_m4_{datetime.now().strftime('%Y%m%d_%H%M%S')}.sqlite3"
with sqlite3.connect(src) as source, sqlite3.connect(dst) as target:
    source.backup(target)
print("SQLITE_BACKUP_OK",dst)
