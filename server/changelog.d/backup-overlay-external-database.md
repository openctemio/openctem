### Fixed: the backup overlay no longer backs up an empty database

With `DB_HOST` naming a database outside the compose file, the pgBackRest
overlay backed up the bundled, unused PostgreSQL. Its `backup` service now does
not start and says why.

Docs: server/docs/deployment/backup-and-restore.md
