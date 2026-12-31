### Fixed: backup and restore use an external database

With `DB_HOST` naming a database outside the compose file, `backup.sh` dumped
the bundled, empty PostgreSQL and reported success. It now dumps, verifies and
restores the database the installation uses, and a dump without OpenCTEM tables
fails the run. Backups taken this way by an earlier release hold no data: take a
new one after upgrading.

Docs: server/docs/deployment/backup-and-restore.md
