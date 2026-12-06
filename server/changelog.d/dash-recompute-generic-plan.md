### Fixed: dashboard figures catch up several times faster after large changes

- The per-asset recompute of the dashboard facts no longer plans its statement again on every call. At 500k findings and 50k assets a claim of 200 dirty assets went from 2.9 s to 0.45 s, so the dirty queue drains faster after imports, SLA escalations and bulk changes, and the maintainer holds the database for less time.
- Upgrade: the migration only changes a setting of two functions; it takes no table lock and rewrites no data.
- Docs: server/docs/architecture/dashboards.md (facts maintainer, dirty queue)
