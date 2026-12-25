### Fixed: a scan of a protected branch closes findings also right after a large first import

- After a first import, before the database has counted its tables, the statement that closes the findings of a protected branch could be stopped by the time limit. It now reads only the branches of each finding.
- Docs: none (speed only, the same findings close)
