### Fixed: a NULL in a nullable column no longer fails whole lists with a 500

- Reads that scanned a nullable column into a string, bool, number or time failed for the whole list as
  soon as one row held NULL. Rows like that come from older releases, restores and imports. The lists hit
  included approvals, capabilities, commands, groups, integrations, remediation campaigns, scan profiles,
  scanner templates, scope exclusions and targets, the secret store, tool categories, tools and asset state
  history. Such a NULL now reads as the empty value at all 125 read sites found. Background jobs that read
  these tables (command expiry, coverage readiness) no longer stop for every organization on one such row.
- Columns that gate access or a limit read NULL as the value that fails closed, not as empty: an API key
  whose rate limit was lost keeps the default limit (1000 an hour, never unlimited), a scope exclusion
  whose status was lost stays in force, and a group, identity provider, permission, scope rule or sensor
  key whose active flag was lost is off. A command whose state was lost takes no more log lines.
- A new CI gate (`server/tools/lint/nullscan`) fails a new read that scans a nullable column into a type
  that cannot hold NULL.
- Docs: server/tools/lint/nullscan/README.md
