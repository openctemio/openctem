### Added: backups can be encrypted with the recovery passphrase

- New backups of the Compose deployment can be encrypted with one answer at install
  (`--encrypt-backups` when unattended) or later with `./openctem backup-encryption on`; `off`
  and `status` go with it. It is an option and off at first. The host needs no extra tool.
- A restore needs the backup and the passphrase, nothing else. Without the passphrase an encrypted
  backup cannot be restored. Backups made before a change stay readable.
- `./backup.sh verify` and `restore` recognise both kinds, ask for the passphrase or take
  `--passphrase-file`, and refuse a wrong passphrase or a damaged volume archive before any service
  stops.
- Each run and the installer's summary say in one line whether backups are encrypted, in place of
  the warning on every run. `BACKUP_AGE_RECIPIENT` and `BACKUP_AGE_IDENTITY` work as before.
- **Upgrade note:** no action. Backups stay unencrypted until you turn it on.
- Docs: server/docs/deployment/backup-and-restore.md, server/docs/deployment/recovery-kit.md,
  server/docs/deployment/docker.md, server/README.md
