# AI-SOC Automation

**Evidence-linked alert collection, multi-source investigation and human-reviewed AI triage.**

Python · Wazuh Indexer · SQLite · Groq · Streamlit · PowerShell

Built as an extension of the SOC Home Lab to reduce repetitive alert handling while preserving analyst control. This is a controlled lab project, not a production SOAR platform.

## Results at a glance

| Capability | Verified result |
|---|---|
| Alert collection | 16 unique alerts, 16 SHA-256 checks, 0 failures in the later lab backfill |
| Incident generation | Single-source live candidate: score 46 / MEDIUM; earlier validation kept separate |
| AI triage | Evidence enrichment changed `insufficient_evidence` to `suspicious`; analyst accepted the assessment |
| Multi-source correlation | 7 alert references across 4 evidence roles for ActiveMQ; reviewed `suspicious` assessment |
| Repeat handling | Observed successful polling/correlation cycles and skipped unchanged assessments |
| Live end-to-end (Phase 1) | Fresh CASE06 attack → 1 case, 4 evidence items, outcome `failed`, L2 agent `failed`, Telegram P2, only `block_ip` proposed |
| Offline verification | **106/106 tests passed** (Python 3.14.0); Groq mocked and no live Indexer access |

![Pipeline architecture](docs/architecture.svg)

## Explore the implementation

| Module | Source | Evidence & results |
|---|---|---|
| M1 Collector | [collector.py](app/collector.py) | [Collection and integrity](docs/collector/README.md) |
| M2 Investigation | [investigation.py](app/investigation.py) | [Incident generation](docs/investigation/README.md) |
| M3 / M3.2 | [ai_triage.py](app/ai_triage.py), [workbench.py](app/workbench.py) | [AI triage and analyst workbench](docs/ai-triage/README.md) |
| M4 | [m4_engine.py](app/m4_engine.py), [m4_ai.py](app/m4_ai.py) | [Correlation and review](docs/correlation/README.md) |
| M4.7 | [m4_orchestrator.py](app/m4_orchestrator.py) | [Orchestration and deduplication](docs/automation/README.md) |
| Phase 1 core | [soc_behavior.py](app/soc_behavior.py), [soc_agent.py](app/soc_agent.py), [soc_actions.py](app/soc_actions.py), [soc_feedback.py](app/soc_feedback.py) | [Generic detection, L2 agent, approval-gated response](docs/phase1/README.md) |

## Reproduce offline

```bash
python -m venv .venv
# Activate the environment, then:
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

[Testing results](docs/testing.md) · [Setup and safe operation](docs/setup.md) · [Evidence index](docs/evidence-index.csv) · [Source provenance](docs/source-provenance.md)

## Scope

Lab profiles are intentionally specific to the recorded topology; the code does not claim universal CVE detection. Real credentials, live SQLite, original PCAP binaries and private lab data are not distributed. Analyst acceptance is not incident closure. A fresh CASE06 incident was accepted end to end on 7 December 2026; a live pfSense block, a successful-exploitation run, reboot/logon and post-remediation validation remain pending. Response actions never run without analyst approval and default to dry-run. The companion `soc-home-lab` repository contains the incident case studies.
