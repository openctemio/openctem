### Changed: a scanner finding records the endpoint it proves

- A finding at a web path no crawl listed (for example a plugin's readme file a template scan matched) now records
  that path as an endpoint of the site, with the source "dast", so the Paths tab no longer shows folders with
  findings and 0 endpoints. The finding is linked to the endpoint and listed in its sheet.
- The URL comes from the sensor and is treated as untrusted: the platform sets the source; the endpoint lands only
  on the finding's own web origin, through the same scope, target, path exclusion and cap checks as crawled
  endpoints; findings about a parameter, paths with traversal, encoded slashes or other payload characters,
  not-found or failed answers and static files add nothing; no query name or value is stored; path discovery
  jobs add none (their endpoints need response evidence); an endpoint the site already lists is never changed by
  a finding, and no change event or alert is raised for it.
- `refingerprint -finding-endpoints` does the same for stored open findings (dry run by default, `-apply` to
  write) and writes a `web_endpoints.backfilled` audit entry per organization it changed. It adds data: run the dry
  run first.
- Docs: server/docs/architecture/web-surface.md
