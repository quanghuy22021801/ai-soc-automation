# M4 | Multi-source correlation and review

Join network, HTTP, endpoint and asset context in a time-bounded session, verify hashes and build an evidence-referenced payload.

[Technical brief (PDF)](technical-brief.pdf)

## M01 — Ready multi-source case

![M01: Ready multi-source case](evidence/M01-ready-multi-source-case.png)

The preview is READY_FULL / MULTI_SOURCE_TRIAGE_READY and distinguishes asset context E01 from network alerts E02–E03. Two network alerts with a shared flow are not independent sensors.

## M02 — HTTP and endpoint context

![M02: HTTP and endpoint context](evidence/M02-http-and-endpoint-context.png)

E04–E05 show HTTP GET status 200; E06 begins the endpoint role. The HTTP records corroborate retrieval but do not independently prove exploitation.

## M03 — Endpoint and evidence map

![M03: Endpoint and evidence map](evidence/M03-endpoint-and-evidence-map.png)

E06–E07 show Auditd process context; the preview contains a source_id/SHA-256 map and explicit limitations. Inventory is context and the pfSense clock is unverified.

## M04 — Initial M4 assessment

![M04: Initial M4 assessment](evidence/M04-initial-m4-assessment.png)

Assessment #1 returns suspicious with evidence references and next checks. The later assessment #2 and accepted analyst decision are recorded in the supplied console excerpts, not this screenshot.

## Final recorded assessment and review

The archived [preview](evidence/case04_preview_excerpt.json) links seven refs; [assessment #2](evidence/case04_orchestrator_assessment.txt) records `suspicious` and [analyst review](evidence/case04_marker_analyst_review.txt) records `accepted` on 18 November. These are console excerpts, not the live database.

## Limitations

Seven references represent four roles, not seven independent observations. Binary PCAP and raw live DB are absent. Hash registration is not packet decoding; no incident closure or remediation claim.
