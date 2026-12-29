### Fixed: a dashboard widget that fails keeps its last figure

- A widget that ran out of time lost its figure until the next refresh, an hour by default. It now
  keeps the last one and says when it is from once that is older than the refresh schedule. The
  dashboard tries again after about 5 minutes, then at growing distances.
- Docs: server/docs/architecture/dashboards.md
