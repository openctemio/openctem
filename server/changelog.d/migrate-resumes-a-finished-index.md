### Fixed: an upgrade that was killed while it built an index goes on by itself

- PostgreSQL finishes `CREATE INDEX CONCURRENTLY` even when the migration container was killed. The
  next `openctem-migrate up` then failed with "relation already exists", every time, until the index
  was dropped by hand. It now keeps the finished index when it is the one the migration builds, and
  records the migration as applied.
- While PostgreSQL still builds the index, `up` says which index, on which table, and that it only
  has to be run again later.
- An index of the same name with another definition, on another table, or behind a constraint is never
  touched: the message says what to rename or drop.
- Docs: server/docs/deployment/safe-deploy-and-migrations.md,
  server/docs/rfcs/RFC-130-migration-applied-set.md
