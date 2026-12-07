# Verification

## Phase 1 rerun — 7 December 2026

Python 3.14.0. Command: `python -m unittest discover -s tests -v`. **106 tests run, 106 passed.** New suites: `test_phase1.py` (normalisation, behaviour outcome, generic collector, correlation and noise rules, reverse connection, offline end-to-end incl. the P1 path, L2 agent with a fake Groq, dry-run/live actions with fakes, feedback, plugins, Groq 429 deferral) and `test_m5_features.py` (enrichment, notification, response proposals, metrics). No network, no live DB.

## Current offline rerun — 30 November 2026

Python 3.13.5, requests 2.32.5. Command: `python -m unittest discover -s tests -v`.

**41 tests run, 41 passed, 0 skipped.** This is a fresh rerun of the original snapshot tests; [console output](offline-test-output.txt) is sanitized only for the local repository path. The original archive recorded 40 passes and 1 skip in a different environment.

| Test area | What the existing suite checks |
|---|---|
| M1 | 555 synthetic alerts across pages, duplicate replay, checkpoints, interrupted batches, hash mutation |
| M2 | Normalization, grouping boundaries, correlation, idempotency, review preservation, integrity errors |
| M4 | Session separation, exclusion of old/unrelated events, hash rejection, artifact identity, mocked Groq deduplication |
| Indexer transport | PIT/Scroll pagination and cleanup, partial shard errors, TLS chain and hostname checks, legacy CA handling |

The M4 test fixture is not the seven-alert live case. No live Indexer/Groq, actual PCAP content, PowerShell Task Scheduler or Streamlit UI validation was performed in this rerun. The original suite does not establish standalone M3/UI integration coverage.
