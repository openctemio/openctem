### Fixed: list pagers stop at the deepest page the server answers

- Every server-paged list in the web console (scans, scan runs and the others built on the shared table) now stops its pager at 10,000 rows: the count reads "10,000+" and Last page is off with the reason. Before, only the findings list did, and the others offered pages the server refuses with "narrow the filter".
- Docs: server/docs/architecture/list-query-contract.md
