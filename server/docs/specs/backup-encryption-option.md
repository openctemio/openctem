# Encrypt backups, as an option

- Status: Agreed
- Design: none

## Problem

A backup holds the database, the uploaded files and every key of the installation. Encrypting it today takes a key pair
made by hand, a tool on the host and a variable set for every run, so few installations do it. Solved when one answer at
install, or one command later, encrypts new backups, and a restore needs only the backup and the recovery passphrase.

## Requirements

- **R1.** Encryption is off unless somebody turns it on. The installer asks once, the default is no, and the question
  can be skipped with Enter. Without a terminal, or with `--yes`, backups stay unencrypted unless `--encrypt-backups` is
  given.
- **R2.** After that nothing asks or warns again. The installer's summary and each backup run say in one plain line
  whether backups are encrypted; the summary also names the command that turns it on.
- **R3.** `./openctem backup-encryption on` turns it on for new backups. It says before the passphrase is asked that an
  encrypted backup cannot be restored without the recovery passphrase, and that nobody can reset it.
- **R4.** Turning on ends with a proof: a sample is encrypted and opened again with the passphrase. If that fails,
  nothing changes.
- **R5.** `./openctem backup-encryption off` turns it off for new backups, without a question. `status` says which it
  is.
- **R6.** Every encrypted backup carries what its own restore needs besides the passphrase. Backups made before a change
  (unencrypted, or with an earlier passphrase) stay readable.
- **R7.** `verify` and `restore` recognise both kinds by themselves. A wrong passphrase is refused before any service is
  stopped or anything is replaced.
- **R8.** While encryption is on, a backup that cannot be encrypted fails. It never falls back to unencrypted files, and
  no unencrypted copy reaches the disk.
- **R9.** An installation that sets `BACKUP_AGE_RECIPIENT` keeps exactly what it has: that key is used, and
  `BACKUP_AGE_IDENTITY` opens the backup.
- **R10.** Backup directories are 0700 and files 0600, encrypted or not. The docs say that an unencrypted backup holds
  the installation's secrets and belongs in a protected place.
- **R11.** The passphrase is never on a command line, in the environment, in a log or on the screen. The host needs no
  extra tool.

## Acceptance scenarios

1. **Enter** (R1, R2): given a new install at a terminal, when the question is answered with Enter, then backups are not
   encrypted and the summary says so in one line with the command.
2. **Yes at install** (R1, R4): when the answer is yes, then the recovery passphrase already typed is used, nothing more
   is asked, and the first backup holds no readable file but `VERSION` and `KEY`.
3. **Unattended** (R1): given `--yes`, then unencrypted. Given `--encrypt-backups` with `--recovery-passphrase-file`,
   then encrypted. Given `--encrypt-backups` without a passphrase, then it stops before anything is written and names
   the option.
4. **Second run of the installer** (R2): then it does not ask again and keeps what is set.
5. **On later** (R3, R4): given unencrypted backups, when it is turned on, then the next backup is encrypted and the
   older ones restore as before, without a passphrase.
6. **Off again** (R5, R6): when it is turned off, then the next backup is unencrypted and the encrypted ones still
   restore with the passphrase.
7. **New passphrase** (R6): when it is turned on again with another passphrase, then each backup opens with the
   passphrase that was in force when it was made.
8. **Restore** (R7): given an encrypted backup, when it is restored at a terminal, then the passphrase is asked once.
   Given no terminal, then `--passphrase-file` is needed and the refusal names it.
9. **Wrong passphrase** (R7): then it is refused and every service still runs.
10. **Damaged or shortened file** (R7): then the restore is refused, and the running database is unchanged.
11. **Encryption fails during a backup** (R8): then the run exits with an error, the status file says so, and no
    unencrypted file is left.
12. **Release without the command** (R4): given an image that cannot encrypt, when it is turned on, then the refusal
    says to upgrade first and nothing changes.
13. **Own key** (R9): given `BACKUP_AGE_RECIPIENT`, then that key is used whatever the option says, and no `KEY` is
    written.
14. **Upgrade to a new directory** (R6): given it is on, when the installer moves the settings, then it stays on.
15. **File rights** (R10): given a loose umask, then an unencrypted backup is still 0700 and 0600.

## Permissions and isolation

- Who may do it: whoever can write to the deployment directory on the host. The console and the API have no part in it.
- What could be abused, and what stops it:
  - A copied backup: unreadable without the passphrase. It holds the sealed key, so whoever has a copy can guess the
    passphrase on their own machines for as long as they like. scrypt slows each guess; the passphrase, at least 12
    characters, is the whole protection.
  - Changing the passphrase protects new backups only. A copy made before still opens with the old one. The docs say
    both.
  - A copied host: the host keeps the public half and the sealed secret half only, so it cannot read its own old
    encrypted backups. Its running data and `.env` are readable there as before; encryption does not protect against
    that.
  - Somebody with write access to the host can turn encryption off. `status`, the run's own line and the missing `KEY`
    show it.
- Audit: none; this happens on the host, outside the application.

## Data

- Migration: none.
- New file `backup-secrets/backup_encryption` (0600): the public key and the secret key sealed to the passphrase.
  Turning off removes it. Each encrypted backup holds a copy as `KEY`.
- Files keep the names they have today (`<name>.age`), in the standard age format, so they open without OpenCTEM too.

## Interface

- Installer, after the recovery kit questions: "Encrypt backups with this passphrase? If it is lost, they cannot be
  restored. y/N"
- Option `--encrypt-backups` (`OPENCTEM_INSTALL_ENCRYPT_BACKUPS=yes`).
- Summary, one of: "Backups: not encrypted, keep them in a protected place. To encrypt new ones: ./openctem
  backup-encryption on" or "Backups: encrypted with the recovery passphrase."
- `./openctem backup-encryption on [--passphrase-file FILE] | off | status`
- `./backup.sh verify [dir] [--passphrase-file FILE]`, `./backup.sh restore <dir> --yes [--passphrase-file FILE]`

## Out of scope

- A schedule for backups, and copying them to another machine.
- Encrypting backups that exist already.
- The Ansible kit, the Helm chart and the off-host repository, which have their own encryption.

## Open questions

| Question | Answer |
|---|---|
| On from the start? | No, an option (decided 2026-12-24) |
| A sealed key in every backup? | Yes (decided 2026-12-24) |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `server/deploy/install.test.sh`: question, flag, unattended, second run, summary |
| R3, R4, R5 | `server/deploy/backup.test.sh`: on, off, status, failed proof |
| R6, R7, R8, R9, R10 | `server/deploy/backup.test.sh`; `server/deploy/backup.restore.test.sh` with a real Postgres and the real command |
| R11 | `server/internal/tools/recoverykit`: seal and open, wrong passphrase, shortened input |
