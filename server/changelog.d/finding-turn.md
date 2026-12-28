### Added: a finding says whose turn it is

- Findings carry `turn` in the list, on the single finding and in the MCP tools `list_findings` and `get_finding`: `check`
  (somebody decides whether it is real, or whether the reported fix holds), `fix`, `approver` (a status request waits),
  `platform` (a retest runs) or `none`. `turn=check,fix` filters the list, its filter language, the exports and
  `list_findings`, so a person or their AI agent can ask for what waits for a check. No list changes by itself.
  In the CSV export it is the last column.
- Docs: server/docs/architecture/finding-status-lifecycle.md

### Fixed: assigning many findings by filter sends one notice

- Assigning everything that matches a filter told the new assignee once for each hundred findings. They now get one notice
  with the whole number, also when the change stops early.
- Docs: server/docs/architecture/findings-bulk-by-filter.md
