### Added: counts of the open findings by whose turn it is

- `GET /api/v1/findings/quick-views` has three new views: `waiting_check`, `waiting_fix` and `being_retested`, the open
  findings that wait for a check, wait to be fixed or have a retest running. Each counts exactly the list its `params` open.
- `count=capped` stops each count at 10,000 and marks it (`capped`, `informational_hidden_capped`). Without it the answer
  is unchanged.
- Docs: server/docs/architecture/findings-work-views.md
