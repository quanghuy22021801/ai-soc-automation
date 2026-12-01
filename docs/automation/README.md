# M4.7 | Repeat handling and orchestration

Run M1 polling, M4 correlation and eligible Groq assessment in sequence, skip unchanged fingerprints and stop the cycle on upstream failure.

[Technical brief (PDF)](technical-brief.pdf)

## O01 — Attended cycle after PowerShell fix

![O01: Attended cycle after PowerShell fix](evidence/O01-attended-cycle-after-powershell-fix.png)

The log shows successful no-collection/no-AI dry runs followed by an attended cycle with M1 and M4; unchanged assessment #1 is skipped. Scroll cleanup warnings remain visible.

## O02 — Repeated cycle and duplicate suppression

![O02: Repeated cycle and duplicate suppression](evidence/O02-repeated-cycle-and-duplicate-suppression.png)

The log shows M4_CYCLE=OK in successive cycles, no changed cases and M4_AI_SKIPPED_ALREADY_ASSESSED ID=2. This is repeated handling of existing evidence, not proof of a fresh end-to-end incident.

## Limitations

Scheduled task registration code is included but reboot/logon verification, tunnel recovery and fresh incident acceptance remain pending. The orchestrator does not perform remediation.
