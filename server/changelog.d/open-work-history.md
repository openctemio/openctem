### Added: The open-finding history keeps the work apart

- A stored day keeps how many open findings were not informational, and `GET /dashboard/risk-trend` returns it as `findings_open_work`, null for a day that has none. The stored open count is not changed.
- Docs: server/docs/architecture/dashboards.md
