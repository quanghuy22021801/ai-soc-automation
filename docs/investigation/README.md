# M2 | Structured investigation

Generate a candidate incident from verified M1 events, normalize behavior and preserve evidence links for triage.

[Technical brief (PDF)](technical-brief.pdf)

## I01 — Incident generation

![I01: Incident generation](evidence/I01-incident-generation.png)

M2_RUN_OK reports one event and one incident for CASE04_LIVE; status shows score 46 MEDIUM and PENDING_ANALYST_REVIEW. The subsequent preview error is from using a placeholder incident ID, not a failed M2 run.

## Limitations

The candidate score is heuristic, not a measured probability of compromise. One source is insufficient for full attribution; M4 adds multi-source context.
