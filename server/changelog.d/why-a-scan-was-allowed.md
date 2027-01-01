### Added: each scan run records why its targets were allowed or left out

- A run records the decision on its targets when it is created: in scope by an
  entry or an authorization letter, undecided, excluded or refused, with the
  rule and who approved it. Runs started by connectors record it too.
- `GET /api/v1/scan-runs/{id}/scope-decisions` returns it (`scans:read` and
  `scope:read` or `programs:read`). Counts are the full numbers; names are
  bounded, and names of assets outside the caller's data scope are left out.
- Approvers are named, never shown by e-mail address; one without a name is
  counted.
- A run whose record could not be stored says so. Older runs show what their
  scope snapshot holds.
- The scan run page shows it under "Why this was allowed": the totals first,
  each rule and the names on demand.
- **Upgrade note:** migration 20270101072348 adds the table
  `scan_run_scope_decisions`. No data changes.
- Docs: server/docs/specs/why-a-scan-was-allowed.md
