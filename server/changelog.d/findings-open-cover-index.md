### Changed: the asset list, asset figures and attack-path graph count open findings from an index

- These pages counted the open findings of each asset by reading the findings themselves. They now read an index that holds the counted columns, so an asset with many findings no longer slows the page down.
- PostgreSQL now cleans up the findings table after 2% of its rows changed instead of 20%, so the counts stay fast on a large installation between two imports.
- **Upgrade note:** the upgrade builds one index on the findings table and waits until it is ready; a large table takes longer. Findings can be read and written while it builds. It needs free disk space for the index.
- Docs: none (same pages and figures; the index is described in server/docs/architecture/database-notes.md)
