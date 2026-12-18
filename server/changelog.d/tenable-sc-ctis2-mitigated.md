### Fixed: Tenable.sc mitigated results resolve findings again

- Since the Tenable.sc connector reports CTIS 2.0, a mitigated result arrives as `status: resolved` with `source_lifecycle.last_fixed_at` and no `tenable_state` property. The platform recognised only the property, so it ignored every mitigated result: findings Tenable.sc had marked fixed stayed open, and no Ready to close proposal was made. Ingest now reads the CTIS 2.0 form (and still the older property), and uses `last_fixed_at` as the mitigation time. The organization's closing mode decides as before: `auto` closes, `review` proposes, `off` keeps.
- Findings that stayed open this way resolve at the next sync whose window still covers their mitigation; a full sync reads mitigations of the last `full_mitigated_days` (default 30).
- Docs: server/docs/architecture/tenable-sc-connector.md
