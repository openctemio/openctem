### Fixed: every failed backup run is recorded as failed

- `./backup.sh` kept the exit code of the last good run in its status file when a run ended on an unreadable
  database dump, a backup directory that cannot be made, an old backup that cannot be removed, or a stop from
  outside. The Health page and the alert now learn of each of these at once.
- **Upgrade note:** no action. A backup that fails for one of these reasons now shows as failed and can raise the alert.
- Docs: server/docs/deployment/backup-and-restore.md
