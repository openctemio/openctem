### Fixed: a reopened or held finding moves the open count on the day it happens

- The net change of open findings (dashboard, weekly brief, Program health, Executive summary) follows a finding that was closed and is open again, or that was held for a check and released. Before, it was drawn as open since the day it was first found, so reopening ten old findings showed no change.
- The sentence names each part, only when there are any: "5 more open: 0 found, 0 fixed, 5 reopened".
- The CSV of the Executive summary has the change too (`open_change`).
- Upgrade: two migrations. One adds a small table that notes when a finding leaves the open count and comes back; one adds two columns to the daily dashboard figures. The API need not stop and no finding changes. When a finding came back before the upgrade is not known: a period that began earlier says from which date its change is complete.
- Docs: server/docs/architecture/dashboards.md, server/docs/architecture/dashboard-metrics.md
