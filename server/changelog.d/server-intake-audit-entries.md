### Changed: every report intake has its audit entry

- The entries of report intake are stored together with what they record, or queued with it and written within seconds. A report that runs again after an interruption leaves one entry; an intake with no recorded end after an hour gets an entry that says so.
- Accepting or discarding a held report, and changing the policy for reports without a job, now fails when its audit entry cannot be stored. When the report was already stored, the answer is 409 `HELD_RESULT_STORED_NOT_CLOSED`: accept it again to close the item, nothing is stored twice.
- `GET /sensors/quarantined-results` has `applied` (`no`, `possibly`, `yes`): whether what the report contains is stored.
- New metric `openctem_audit_entries_late_total`.

Docs: server/docs/specs/intake-audit-entries.md, server/docs/architecture/durable-jobs.md, server/docs/architecture/sensor-result-binding.md, server/docs/architecture/audit-hash-chain.md, server/docs/operations/monitoring.md
