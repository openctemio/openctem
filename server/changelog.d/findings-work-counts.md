### Added: counts of the open findings by whose turn it is

- `GET /api/v1/findings/quick-views` has three new views: `waiting_check`, `waiting_fix` and `being_retested`, the open
  findings that wait for a check, wait to be fixed or have a retest running. Each counts exactly the list its `params` open.
- `count=capped` stops each count at 10,000 and marks it (`capped`, `informational_hidden_capped`). Without it the answer
  is unchanged.
- My queue, My team, Due soon and your expiring accepted risks are counted from your own findings while you have up to
  10,000, so a person with few costs little however many findings the organization has.
- The `turn` filter of the findings list and the counts is faster on a large organization.
- Docs: server/docs/architecture/findings-work-views.md
