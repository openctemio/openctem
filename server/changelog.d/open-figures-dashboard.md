### Changed: Dashboard widgets count the open findings to act on

- The widgets' open, flow and SLA figures and the "fix next" ranking leave informational findings out. A figure filtered or grouped by severity still shows them.
- A widget figure's link opens the findings list with the same findings the figure counts.
- `GET /dashboard/stats` adds `findings.open`, the open findings with informational and held findings apart; the existing fields keep their meaning.
- Docs: server/docs/architecture/dashboard-metrics.md
