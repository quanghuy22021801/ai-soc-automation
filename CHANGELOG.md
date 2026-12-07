# Changelog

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
