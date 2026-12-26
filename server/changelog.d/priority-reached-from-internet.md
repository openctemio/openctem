### Behaviour change: priorities count an asset that was reached from the internet

- A finding on an asset that a scan or another source reached from the internet now counts as reachable for
  its priority, also when the asset's exposure is not public. Lists, filters and the finding's page already
  used this rule. Priorities only become more urgent by it, and the reason says "the asset was reached from the internet".
- All open findings are ranked again once, in the background. Closed findings, priorities set by hand and past
  reports stay as they are.
- Due dates: the earlier of the old date and the new period counted from the day of the change. A finding
  without a due date gets one counted from that day, never one that has passed.
- Each organization gets one summary, critical when a finding became P0, and no message per finding.
- Settings, Risk scoring shows what changed and which assets caused it.
- **Upgrade note:** the migration step prints how many findings will move, before it changes anything. Migration
  `priority_queue_internet_flag` replaces a trigger on `assets`; no data changes and the API need not stop.
- Docs: server/docs/architecture/scoring-versions.md
