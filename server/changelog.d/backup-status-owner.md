### Fixed: a good backup is no longer reported as failed

- `./backup.sh` run by a user other than root could end "backup: FAILED" with a
  complete backup, because Docker had created `server/deploy/backup-status`
  owned by root. `setup.sh` and `install.sh` now create it before the first start.
- When only the status cannot be written, the run now ends OK with a warning
  that says so.
- **Upgrade note:** an existing installation may still have the root-owned
  directory. Run the `sudo chown` command the backup (or `./install.sh`) prints,
  once.
- Docs: server/docs/deployment/backup-and-restore.md
