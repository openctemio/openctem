### Changed: the Paths tab of a web origin shows the selected path, its endpoints and its findings

- The Paths tab no longer says "0 endpoints" beside a tree that counts 31 findings: on a site a scanner hit but no
  crawl recorded, the selected path now lists its open findings, and says that no crawl recorded an endpoint there.
- The tree names its two count columns (Endpoints, Findings), colours the findings count by the worst finding,
  draws a path with no child as a file, cuts long names in the middle, and can be widened (remembered per viewer).
- The pane beside it shows the selected path's full address with Copy, the endpoints under it (method, path,
  status, content type, technologies, findings, first and last seen, sortable) and the open findings under it.
- Every filter in force, the default "static files hidden" included, is a named chip with Clear filters; when
  the filters hide everything at a path the pane names them, with Clear filters and Show all paths. Export
  follows the selected path, the filters and the order.
- `GET /api/v1/assets/{id}/web-paths` takes `findings=true` without `here` (every finding counted under the
  node, after the filters, so the list matches the count) and `sort` (`path`, `method`, `status`, `findings`,
  `content_type`, `first_seen`, `last_seen`, `-` for descending). Same gates as before: `assets:read`, findings
  only with `findings:read` and under the findings visibility rules; another organization's asset or one
  outside the caller's data scope answers 404.
- Docs: server/docs/architecture/web-surface.md
