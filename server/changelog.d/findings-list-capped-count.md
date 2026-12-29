### Changed: the findings list opens without counting every match

- The findings list shows "10,000+" when more than 10,000 findings match, so opening it no longer waits for a count of the whole organization. Up to 10,000 the number is exact, and paging, filters and bulk actions work as before.
- Sorting the findings list by severity, least severe first, now lists the oldest first inside each severity, and no longer reads every finding.
- API: `GET /findings` and `POST /findings/search` take `count=capped`; `total` then stops at 10,000 and `total_capped` says that more match. Without the parameter the answer is unchanged.
- AI applications: `list_findings` stops at 10,000 too and says so (`total_capped`, `total_note`, `left_out_capped`). `finding_stats` keeps the exact counts.
- Docs: server/docs/architecture/list-query-contract.md, server/docs/architecture/finding-practices.md, server/docs/architecture/mcp-server.md
