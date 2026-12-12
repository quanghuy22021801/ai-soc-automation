# Changelog

## TC1–TC3 on the OCI Wazuh — 11 December 2026

- Deployment bundle `deploy/oci-tc1-tc3/` for the new SIEM 10.99.0.1: Wazuh rule file (100601–100604, 100700–100703; IDs the pipeline already uses, none in the reserved 1099xx range), wazuh-logtest samples, VM/agent/Kali scripts and a Vietnamese run-and-evidence guide (H01–H32).
- Rules 100603/100702 match only `audit.type` SYSCALL: reloading the audit rules logs CONFIG_CHANGE with the same key and raised false level-12 alerts.
- Rule 100705: pfSense drop from the attacker zone to the server zone (upstream 87701 is `no_log`), so an approved block leaves evidence in the case.
- `RUNBOOK-TC1-TC3.md`: step-by-step run with evidence H01–H32 and a source checklist (auditd web-user rules added as a prep step).
- TC2 uses labelled sample logs (`soc_replay: TC2`) instead of a real exploit; its block/isolate actions run for real after approval.
- New rule 100604 (prompt-injection text in the User-Agent) and roles/MITRE for 100700–100703 in `config/soc.json`; `soc.json`/`assets.json` synced with the lab PC (never_block 10.99.0.1, 10.99.0.2, 146.235.20.37).
- `tests/test_oci_tc1_tc3.py`: alerts built from the bundle's rules and samples; TC1 = P2 block only, TC2 = P1 block + isolate, TC3 = P2 with the injection flag. 118 offline tests.

## Phase 1 SOC core — 7 December 2026

- Generic collection (`GENERIC_BEHAVIOR`), normalised schema and one main config (`config/soc.json`).
- Entity correlation as the default path: dedup, non-anchor groups/rules, reverse-connection linking, firewall drops from own assets kept as context only.
- CVE-agnostic outcome assessment: P1 only on success evidence; `docker exec`, `sudo` and pre-attack execs excluded.
- L2 Groq agent with read-only tools and a validated verdict; Groq 429 defers to the next cycle.
- Approval-gated response (pfSense alias block, container pause over a restricted SSH key), dry-run by default, audited.
- Analyst feedback, few-shot examples, MTTD/MTTR and false-positive metrics; Telegram/TheHive plugins.
- M4 upgrade (5 December): MITRE mapping, asset/IP enrichment, prompt-injection hardening, on-call notification.
- Start_M4.ps1: benign Python stderr no longer becomes a terminating NativeCommandError.
- Vietnamese lab deployment guide; 106 offline tests; live CASE06 end-to-end check.

## Portfolio release — 30 November 2026

- Preserved M1–M4.7 application snapshot and original test suite.
- Added concise architecture, implementation notes and selected evidence briefs.
- Re-ran offline tests; 41 passed on Python 3.13.5.
- Excluded private data and credentials; documented operational gaps.
