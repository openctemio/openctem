### Behaviour change: priorities count an asset that was reached from the internet

- A finding on an asset that a scan or another source reached from the internet now counts as reachable for
  its priority, also when the asset's exposure is not public. Lists, filters and the finding's page already
  used this rule. Priorities only become more urgent by it, and the reason says "the asset was reached from the internet".
- All open findings are ranked again once, in the background. Closed findings, priorities set by hand and past
  reports stay as they are.
- Due dates: the earlier of the old date and the new period counted from the day of the change. A finding
  without a due date gets one counted from that day, never one that has passed.
- Each organization gets one summary and no message per finding. When findings became P0 it is critical, says how
  many and links to the list of exactly these (new findings filter `p0_by_scoring_change`). The summary of a change
  to your own scoring settings has the same link.
- A scoring change sends an organization at most two summaries. After the second, each new P0 has its own message again.
- The end of Settings, Risk scoring shows what changed and which assets caused it, and links to the new P0 findings.
- **Upgrade note:** the migration step prints how many findings will move, before it changes anything. Migration
  `priority_queue_internet_flag` replaces a trigger on `assets`, `scoring_change_p0_findings` adds an empty table
  and a column with a default; no data changes and the API need not stop.
- **Dashboards after the upgrade:** a dashboard shows stored figures until its next scheduled refresh, one hour by
  default, so for that time it can still show the old priorities while the findings list has the new ones.
  "Refresh now" on the dashboard brings it up to date; one set to refresh only on request needs it.
- Docs: server/docs/architecture/scoring-versions.md
