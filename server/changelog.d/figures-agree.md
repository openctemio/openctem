### Fixed: the dashboard, Program health and the Executive summary give the same figures

- The dashboard no longer counts held findings as open. The Executive summary and the findings list already left them out.
- The net change under "New and fixed" and in the weekly brief counts every way to leave the open count. Accepted findings and false alarms leave it too, so the text says how many were found, fixed and closed another way instead of found minus fixed.
- Program health takes "more or fewer open than at the start" from the same daily figures as the dashboard. A member with a limited scope now gets it too.
- The stored daily count behind the open findings trend leaves out held findings, benchmark checks and private program assets, as every current figure does. Earlier days keep their count and the chart marks the day the count changed.
- With no asset marked as a crown jewel, the Executive summary (page, CSV and HTML) says so instead of showing 0.
- Not covered yet: a finding that is reopened, held or released moves the change on the day it was first found.
- Upgrade: two migrations. One replaces two database functions and queues the assets with an open held finding for a background recount; one adds a nullable column. The API need not stop and no finding changes.
- Docs: server/docs/architecture/dashboards.md, server/docs/architecture/dashboard-metrics.md
