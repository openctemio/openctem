### Changed: writes to findings no longer maintain an unread index

- The index `idx_findings_fix_applied` (fix_applied findings by last update) is dropped. It was the only index on findings that read `updated_at`, which every update sets, so no update of a finding could stay inside its table page: each one also wrote to all of the table's indexes. Priority stamps, comment counts and scoring times now write about a third fewer buffers (2 000 findings: 37k dirtied buffers before, 12-17k after, on a 500k-finding dataset).
- Upgrade: the index is dropped concurrently (no lock that blocks reads or writes of findings); no data changes; the API keeps running.
- Docs: none (internal index; no behaviour, setting or API change)
