# M1 | Collector and evidence integrity

Build a repeatable read-only Indexer collection path with canonical JSON hashes, group labels and resumable checkpoints.

[Technical brief (PDF)](technical-brief.pdf)

## C01 — Indexer health

![C01: Indexer health](evidence/C01-indexer-health.png)

INDEXER_SEARCH_OK and PAGINATION_API_OK confirm HTTPS search and Scroll access through the local tunnel. The warning shows relaxed X509_STRICT checking in legacy CA mode and a 403 on Scroll cleanup, not a failed search.

## C02 — Initial backfill

![C02: Initial backfill](evidence/C02-initial-backfill.png)

The status shows 6 unique alerts (5 validation, 1 live); verify reports CHECKED=6 FAILED=0. Manual backfill leaves the checkpoint unchanged.

## C03 — Expanded multi-source backfill

![C03: Expanded multi-source backfill](evidence/C03-expanded-multi-source-backfill.png)

The later backfill grows the local store to 16 unique alerts; CHECKED=16 FAILED=0. This count is the collector store, not the M4 case size.

## Limitations

The archive does not include live SQLite. Scroll cleanup 403 and legacy CA compatibility remain operational caveats. The successful hash checks establish consistency of stored JSON, not independent sensor truth.
