### Changed: a vulnerability snapshot writes only what changed

- A snapshot of the vulnerability feed no longer rewrites every CVE and range row. A chunk the database already holds as published is skipped before it is read, and a chunk that changed writes only the records whose content changed. On one install, snapshots had rewritten 13.9 million range rows in a month (RFC-143 §14.3).
- Re-applying the vulnerability id alias map and the feed's product list writes only the entries that changed.
- Migrations:
  - `20261208090632` adds the chunk ledger (`vuln_catalog_chunks`, `vuln_catalog_pending_removals`);
  - `20261208090633` and `20261208090634` replace the range id index with the same index in byte order;
  - `20261208090635` and `20261208090636` add byte-order indexes on CVE ids and bundle product keys.
  All indexes are built and dropped concurrently, with no write lock. The first snapshot after the upgrade applies every chunk once.
- Docs: server/docs/architecture/feed-transfer.md (Chunk ledger)
