### Added: how often a decided finding is seen again

- A finding marked not a real issue, accepted or a duplicate now counts how many times scans saw it again since the decision, and when last. The finding API carries `decision_seen_count` and `decision_last_seen_at`, and the finding page shows "Seen again: 4 times since it was marked not a real issue".
- The count starts again at 0 with every new decision. It is kept by the existing sighting statements (no extra write per ingest).
- Migration `20261202033604_finding_decision_seen_counter`: two columns (the counter with a constant default: catalog change, no table rewrite) and a row trigger on status changes. No backfill: decided findings that exist before the upgrade start at 0.
- Docs: server/docs/architecture/deduplication.md ("Seen again after a decision")
