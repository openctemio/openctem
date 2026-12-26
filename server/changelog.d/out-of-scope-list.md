### Added: the API sorts, filters and counts what is out of scope, also with thousands of entries

- API: `GET /scope/exclusions` filters by `kinds`, `ends_within_days` and `covered`, and sorts by date added, end date or name. With `include=overview` it says how many entries end within 30 days and how many a wider entry already covers, and names the wider one.
- API: `GET /scope/exclusions/assets` counts the assets each entry takes out, within what the caller may see, with their open findings and those closed as out of scope. `GET /assets?excluded_by=` lists those assets.
- The number of assets shown before a new exclusion is saved is counted much faster in large inventories.
- When that count runs out of time, saving is refused with `503 SCOPE_EXCLUSION_MATCH_TIMEOUT` and a message that says so; nothing is saved. A preview and the counts of the list answer `503 SCOPE_EXCLUSION_COUNT_TIMEOUT`.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/specs/out-of-scope-list.md
