### Fixed: scans wait for a quarantined proxy pool instead of losing hosts

- When every enabled proxy of a sensor's pool is quarantined, its scan, retest and validate jobs now wait until the first quarantine ends (placement reason `egress_pool_quarantined`, shown on the run page with the pool and the time) instead of going out with no proxy and failing. They are still never sent direct.
- A proxy is no longer quarantined for transient faults: a job that ended with a few hosts as gaps, while the sensors' reports show the proxy carrying connections, lowers its score but does not take it out. A job the pool carried nothing for still quarantines it, and so do the per-connection reports of a proxy that really fails. On one test install a one-proxy pool had been quarantined about a hundred times in seven weeks this way, ending a third of its scans partial.
- Migration `20261218151010_proxy_endpoint_last_quarantined` adds a nullable column `proxy_endpoints.last_quarantined_at` and fills it for endpoints quarantined now (no lock beyond the column add; the API need not stop).
- Docs: server/docs/architecture/sensor-proxies.md, server/docs/architecture/placement.md

### Added: the proxies page shows recent job faults and quarantines

- Each pool card warns when jobs in the last 24 hours lost hosts to proxy faults ("10 of 30 jobs ..."), when a proxy was quarantined in that time and is back, and when the pool has only one enabled proxy and so no failover. A proxy's row says when it was last quarantined. The pool API returns `recent_jobs` and `health.last_quarantined_at`, for the caller's own organization only.
- Docs: server/docs/architecture/sensor-proxies.md

### Fixed: the "Proxy required" wording describes what is built

- The run page's explanation of a sensor set to scan direct no longer mentions an organization "proxy required" setting, which does not exist.
- Docs: server/docs/architecture/sensor-proxies.md
