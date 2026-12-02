### Fixed: `backup.sh restore` works on a database with partitioned tables

- `server/deploy/backup.sh restore` ran `pg_restore --clean` over the running database, which fails on partitioned tables such as `asset_change_events` ("cannot drop inherited constraint"), so a restore of the Compose install could not complete. It now restores into a new database and swaps the names: a broken dump leaves the running database unchanged, and tables the backup does not have are gone.
- The previous database is kept as `<DB_NAME>_pre_restore_<UTC time>`; the restore prints the command to drop it. `DB_NAME` and `DB_SUPERUSER` must be plain names (letters, digits, `_`).
- **Upgrade note:** a restore needs free disk space for a second copy of the database until you drop the kept one.
- Docs: server/docs/deployment/backup-and-restore.md
