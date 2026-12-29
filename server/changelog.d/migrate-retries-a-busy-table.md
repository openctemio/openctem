### Fixed: an upgrade waits for a busy table instead of stopping with a dirty database

- `openctem-migrate up` promised three tries when a table stays busy, but stopped at the first one
  for every migration with a function or a `DO` block in it: it took the `END;` of that body for the
  end of a transaction. It left the database marked dirty although nothing was applied, and then
  neither `up` nor the server would start. The runner now reads the file the way PostgreSQL does.
- It keeps trying for 16 minutes instead of about 30 seconds (new flag `-busy-table-wait`). A
  stopped server leaves its running statement in PostgreSQL, so the wait outlasts the longest time
  limit of the server's own statements (15 minutes). `-busy-table-wait 2m` gives up sooner. The output says at once which table is busy and which
  sessions hold it (process id, user, application, since when; never their query).
- When the table stays busy for all of that time, the message says what to do. The database is not
  marked dirty: run `up` again, or start the release you came from.
- Any migration that PostgreSQL refuses and rolls back completely leaves the database clean. It is
  marked dirty only when a part of the migration may have been applied (it commits on its own, or the
  run was killed or lost its connection at that moment), and the message names the commands that end that state.
- Two migrations that commit in steps inside a `DO` block or a `CALL` are recognised as such and are
  never tried again on their own.
- Upgrading from v0.37.0 or earlier: the upgrade runs the new release's `openctem-migrate`, so this
  holds for that upgrade already. A database an older runner left dirty after a lock timeout needs
  `openctem-migrate force -1` once, then `up`.
- Docs: server/docs/deployment/safe-deploy-and-migrations.md, server/docs/development/migrations.md,
  server/docs/operations/monitoring.md, server/docs/rfcs/RFC-130-migration-applied-set.md
