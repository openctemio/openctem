### Changed: Emerging threats answers "are we affected, where, and since when"

- The page has three tabs with a count each: Affects you (a confirmed or likely host), Can't tell (hosts run the product, no version is known) and Closed (with the reason and the date). The tiles count the open tab, and every figure opens a list of the same length.
- Each threat says since when it is known.
- The page, the detail, the dashboard widget and the mail digest use the same rule.
- The dashboard widget "Emerging threats affecting you" shows threats nobody can tell about yet in a row of their own.
- API: `GET /api/v1/emerging-threats` takes `view=affected|unsure|closed`; rows add `closed_at` and `state_reason`; `summary` adds `affected`, `unsure` and `closed`. Requests without `view` answer as before.
- Docs: server/docs/architecture/emerging-threat-alerts.md, server/docs/architecture/dashboards.md, server/docs/specs/emerging-threat-alerts.md
