# Setup and safe operation

## Offline review (recommended)

Use Python 3.13 for the verified environment. Run from the repository root; activate `.venv` first (`.venv\Scripts\Activate.ps1` on Windows, `source .venv/bin/activate` on Linux/macOS).

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Tests create synthetic temporary data and a small synthetic artifact under `data/` (ignored). No API key or running lab is needed. Do not present fixture output as live evidence.

## Connected lab prerequisites

- Read-only Wazuh Indexer credentials, trusted root CA, correct certificate SAN and an authorized SSH tunnel.
- Local `.env` copied from `.env.example`; never commit it. Use the actual environment's account and CA.
- A local SQLite working copy, with the matching topology, rule IDs and time ranges. Historical configs are examples, not portable defaults.
- For CASE04, inspect `config/collector.case04.example.json` and `config/m4_profiles.json`; the default `collector.json` is the earlier CASE02/03 profile. To use M4.7 with CASE04, back up your local config and explicitly replace `collector.json` with an adapted CASE04 config. The orchestrator uses defaults and does not pass a custom config path.

```bash
python app/collector.py doctor --config config/collector.case04.example.json
python app/collector.py verify
python app/investigate.py status
python app/m4_engine.py status
```

These commands require the applicable local lab state; `verify` alone is not a network test. For historical backfill, choose actual group and timezone-aware time bounds (`--group`, `--from`, `--to`). Use `m4_engine.py run --since ... --until ...` for historical sessions rather than its default recent window.

## Local analyst workbench

```powershell
python -m pip install -r requirements-workbench.txt
$env:SOC_WORKBENCH_DB = "data/soc_evidence.sqlite3"
python -m streamlit run app/workbench.py --server.address 127.0.0.1
```

M3.2 otherwise defaults to the validation database. The M4 page has its own database selector; choose the same intended local database. The UI source supports review and Markdown export; a live export artifact is not in the supplied evidence.

## AI and orchestration

Preview before sending (`ai_triage.py preview --incident <incident-id>` or `m4_ai.py preview --case <case-id>`). The M3 CLI reads the process environment or prompts for a key; M4 can read local `.env`. AI requests send selected fields to Groq, including potentially sensitive command arguments or network context. Use only authorized, sanitized lab data. `--send` calls the remote API. The orchestrator calls Groq unless `--no-ai` is supplied.

```bash
python app/m4_orchestrator.py run --once --no-collect --no-ai
```

This uses an existing local database; it is not a fresh live validation and can update correlation tables. The Windows scripts require an attended test and a configured SSH target/key before registering the optional logon task. Do not disable TLS verification; legacy CA compatibility only relaxes strict extension validation, and modern PKI should be preferred.
