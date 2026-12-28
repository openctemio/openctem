### Fixed: "this is fixed" from a source no longer counts as seen again

- When a source reports a finding as fixed (`status: resolved`, `source_lifecycle.state: fixed` and `last_fixed_at`), the finding is no longer refreshed, opened again or created. Until now such a report made an old finding look recently seen.
- The receipt of the report counts these statements as "Reported fixed, source may not close findings". Nothing is closed by them. Tenable.sc works as before.
- Docs: server/docs/architecture/ingest-receipts.md
