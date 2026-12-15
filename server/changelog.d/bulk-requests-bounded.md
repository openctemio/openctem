### Changed: every list of ids in a request has a ceiling

- Request lists of ids (`asset_ids`, `finding_ids`, `ids`, `zone_ids` and the
  others) are read through one shared helper that trims them, removes
  duplicates and answers `400 TOO_MANY_IDS` above a named ceiling. The message
  and `details.params.max` name the ceiling. 45 request fields that had no
  ceiling now have one, among them linking assets and findings to a
  compensating control (500) and attacker profiles to a cycle (100).
- The ceilings follow what the console sends (one page of rows for a bulk
  bar, the by-filter routes for more), so the console is not affected.
  Existing ceilings keep their numbers; their answer is now the shared
  `TOO_MANY_IDS` error, except bulk dismiss, which keeps
  `BULK_DISMISS_TOO_LARGE`.
- A governance test fails when a handler reads an id list from a request
  without a ceiling.
- Docs: server/docs/architecture/api-conventions.md (section 4.3, Lists of ids)
