# M3 / M3.2 | AI triage and analyst workbench

Use restricted evidence fields, local reference mapping and structured response validation; keep analyst decisions separate from model output.

[Technical brief (PDF)](technical-brief.pdf)

## T01 — First live assessment

![T01: First live assessment](evidence/T01-first-live-assessment.png)

M3 assessment #1 returns insufficient_evidence for the single-source candidate. This demonstrates uncertainty rather than an automatic compromise verdict.

## T02 — Enriched assessment

![T02: Enriched assessment](evidence/T02-enriched-assessment.png)

The preview includes executable, working directory, PID/PPID and audit success; assessment #2 returns suspicious. The earlier indentation error is visible in the same capture and was followed by a successful run.

## T03 — Human review

![T03: Human review](evidence/T03-human-review.png)

Assessment #2 shows an accepted review and a note requiring network correlation. The analyst accepts the classification, not full exploit attribution.

## T04 — Earlier validation workbench

![T04: Earlier validation workbench](evidence/T04-earlier-validation-workbench.png)

The UI displays E01 mapped to source_id and SHA-256 in the separate validation dataset. This proves evidence traceability in the UI, not the later live assessment.

## Limitations

Validation and live assessment IDs are separate namespaces/datasets. Workbench export and live UI write were not independently demonstrated. AI output can be wrong; review is mandatory.
