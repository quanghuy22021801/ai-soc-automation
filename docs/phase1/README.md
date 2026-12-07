# Phase 1 — CVE-agnostic SOC core (December 2026)

Phase 1 turns the M4.7 pipeline from fixed, per-case profiles into a general alert path that
still keeps every decision evidence-linked and every change analyst-approved.

## What changed

| Area | Implementation | Key point |
|---|---|---|
| Collection | `GENERIC_BEHAVIOR` group in [collector.py](../../app/collector.py) | Any alert with `rule.level >= 7` or an attack/auth/docker group; no rule-ID list to maintain |
| Normalised schema | [soc_normalize.py](../../app/soc_normalize.py) | One field map in [soc.json](../../config/soc.json) for Suricata, access log, auditd, pfSense, Windows/Sysmon |
| Correlation | `correlate_entities` in [m4_engine.py](../../app/m4_engine.py) | Source IP / host / user keys; reverse connections join the attack case; noise (docker, dpkg, SCA, firewall drops *from* own assets) never opens a case |
| Outcome | [soc_behavior.py](../../app/soc_behavior.py) | Success only on evidence: 2xx to an attack, web-service user exec within 60 s (or web-server parent), or outbound from the victim. `docker exec`, `sudo` and exec before the attack are excluded |
| L2 agent | [soc_agent.py](../../app/soc_agent.py) | Groq tool calling with read-only tools (alert query, process lookup, threat intel), bounded steps, validated verdict schema, every step logged |
| Response | [soc_actions.py](../../app/soc_actions.py) | `block_ip` (pfSense REST API alias) and `isolate_container` (SSH forced command, `docker pause`). Runs only when approved **and** `execute_live=true` **and** `--live`; otherwise dry-run. Every attempt audited |
| Feedback | [soc_feedback.py](../../app/soc_feedback.py) | Analyst verdicts, few-shot examples for the model, MTTD/MTTR, false-positive rate, agent agreement |
| Plugins | [integrations/](../../app/integrations) | Telegram on-call; TheHive stub (off by default) |

Priority rule: the AI can only raise priority; P1 requires a success sign.

## Verified on the live lab (6–7 December 2026)

| Check | Result |
|---|---|
| CASE06 path traversal from the attacker zone (HTTP 404) | One case, 4 evidence items (Suricata 100601 + 2 ET alerts, container access log 100602); outcome `attempt_failed_http_4xx_5xx`; L2 agent `failed` (high confidence); Telegram **P2**; only `block_ip` proposed, no isolation |
| Outbound rule (Suricata sid 1099001 → Wazuh 100703) | Alert received; standalone case stayed `unknown` / P2 with no actions |
| pfSense firewall log via rsyslog | Block events decoded (87702) and attached by source IP |
| Self-monitoring | Wazuh Indexer OOM kill (rule 5108) raised as its own case |
| Response plumbing (read-only checks) | pfSense REST API alias/rule read OK; SSH isolation key refuses unknown commands and passes `docker pause` |
| Groq free-tier 429 | Deferred to the next cycle without marking the cycle degraded |

Not yet exercised live: the pfSense alias write (`--live`) and a successful-exploitation (P1)
run; the P1 path is covered by offline tests only, by design.

Lab deployment steps (Vietnamese, per machine): [lab-deployment-vi.md](../lab-deployment-vi.md).
Experiment set for the report (3 CVEs: Apache, ActiveMQ, GeoServer CVE-2024-36401; full SOC flow): [experiments/README-vi.md](../experiments/README-vi.md).
