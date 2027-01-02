# Off-host backups and point-in-time recovery (Docker Compose)

`deploy/backup.sh` writes a daily dump to the same host. That protects against a bad upgrade or a
deleted row, not against losing the disk or the host, and it can lose up to a day of data. The
optional overlay `deploy/docker-compose.backup.yml` adds:

- **WAL archiving**: every finished write-ahead-log segment goes to the repository, so the
  database can be recovered to any moment, not only to the last dump.
- **Full and differential backups** (weekly full, daily differential) taken from the running
  database, with retention.
- **A target of your choice**: S3-compatible storage (AWS S3, Cloudflare R2, MinIO, others),
  an SFTP host, or a local path (an external disk or a mounted share).

It is **off by default**: without the overlay the stack is unchanged. The tool is
[pgBackRest](https://pgbackrest.org) (MIT license); the choice is explained at the end.

| | |
|---|---|
| RPO | `BACKUP_ARCHIVE_TIMEOUT` (300 s by default: an idle segment is closed after at most 5 minutes) plus upload time: about 5 to 6 minutes. A busy database ships segments sooner. |
| RTO | download and unpack of the newest full and differential backup, plus WAL replay. Measured in the drill ([Drill](#drill)); it grows with database size and bandwidth, so time your own. |
| Scope | the database. Uploaded files, the job-signer volumes, the gateway CA and `.env` stay in `backup.sh`; keep running it. Point-in-time recovery does not replace those. The keys among them (and `cipher_pass`) are also in the [recovery kit](recovery-kit.md). |
| Retention | `BACKUP_RETENTION_FULL` full backups (4) and `BACKUP_RETENTION_DIFF` differential backups (7); WAL is kept for the oldest retained full backup. State this in your privacy policy: erased personal data stays in backups until it ages out. |

## Flow: `backup.sh` and its restore

```mermaid
sequenceDiagram
    autonumber
    actor O as Operator or cron
    participant B as server/deploy/backup.sh
    participant PG as postgres container
    participant V as Volumes api-data, gateway-data, signer-keys, signer-state
    participant OUT as BACKUP_DIR/UTC (0700, files 0600, KEEP 14)
    O->>B: ./backup.sh
    B->>PG: pg_dump -Fc --no-owner, checked with pg_restore --list through tee
    B->>V: tar each volume, .env into env.tar.gz, VERSION
    alt encryption is on, or BACKUP_AGE_RECIPIENT set
        B->>OUT: every file streamed through age (.age), no plaintext on disk
    else
        B->>OUT: unencrypted files, one plain line says so
    end
    B->>B: status file for the Health page, metrics textfile
    O->>B: ./backup.sh verify - newest dump into a throwaway postgres, row counts per table, volume tars
    O->>B: ./backup.sh restore DIR --yes (passphrase, or BACKUP_AGE_IDENTITY, for .age)
    B->>B: VERSION mismatch warning, stop gateway, web, console, api (and signer when it runs)
    B->>PG: pg_restore --no-owner --exit-on-error into a new database DB_NAME_restoring
    alt pg_restore failed
        B->>PG: drop DB_NAME_restoring, start the stack again on the unchanged database
    else
        B->>PG: rename the running database to DB_NAME_pre_restore_UTC, DB_NAME_restoring to DB_NAME
    end
    B->>PG: compose up -d --no-deps db-roles
    B->>V: wipe and untar api-data, gateway-data, signer-keys, signer-state
    B->>B: compose up -d (migrate runs for an older dump)
```

The bundled database's `pg_dump`, `pg_restore` and `psql` calls of this script
are left out of the slow-statement log
([database log](docker.md#database-log)).

### A database outside the compose file

`backup.sh` uses the database the installation uses. When `DB_HOST` names one
outside the compose file (a managed PostgreSQL), dump, verify and restore go to
it, with `DB_PORT`, `DB_SSLMODE` and the superuser (`DB_SUPERUSER`, else
`DB_USER`) from `.env`, from a container of the `db-roles` job. Restore creates
and renames databases, so that user needs `CREATEDB` and ownership of the
database. The client tools are those of `POSTGRES_VERSION`: set it to the
server's major version or newer, or the dump fails.

A dump that holds no OpenCTEM tables fails the run, and `restore` refuses such a
backup. Releases before this one dumped the bundled (empty) database when
`DB_HOST` named another one: a backup of theirs from such an installation holds
no data. Take a new one.

The `docker-compose.backup.yml` overlay covers the bundled PostgreSQL only; for
an external database use the provider's point-in-time recovery.

A backup run counts as failed until it is complete. However it ends before that
(a failed step, a refusal, a stop from outside), the status file gets exit code 1
and keeps the time of the last good backup. Only a run that is killed outright
(`kill -9`, a power cut) cannot write it; the age of the last good backup shows that.

The status file is in `server/deploy/backup-status`, which `setup.sh` and
`install.sh` create before the first start. An installation made earlier may
have it owned by root (Docker created it). A backup is then still complete: it
ends OK, warns that only its status could not be written, and prints the
`sudo chown` command that fixes it once. Until then the Health page does not see
new backups.

The restore never runs `pg_restore --clean` over the running database: that
fails on partitioned tables (a partition's inherited primary key cannot be
dropped on its own) and would keep tables the backup does not have. It restores
into a new database and swaps the names, so a broken dump leaves the running
database as it was. The previous database stays as
`<DB_NAME>_pre_restore_<UTC time>`; drop it once the restored stack works (the
restore prints the command). `DB_NAME` and `DB_SUPERUSER` must be plain names
(letters, digits, `_`).

The restore leaves `.env` alone (restore `env.tar.gz` by hand on a new host)
and stops the `signer` container, when it runs, before its volumes are
replaced. The
Ansible kit's `openctem-backup` adds a manifest signed with the host key
(`ssh-keygen -Y sign -n openctem-backup`), and `openctem-restore` verifies it,
refuses a version mismatch unless allowed, dumps the current database first
and restores secrets with `--with-secrets`. The Helm `backup-cronjob` dumps
the database only.

## Encrypting these backups

A backup holds the database, the uploaded files, the keys and `.env`, so it holds
every secret of the installation. The directory is 0700 and its files 0600. **An
unencrypted backup belongs in a protected place**, and so does every copy of it.

Encryption is an option, off at first. The installer asks once
(`--encrypt-backups` with `--recovery-passphrase-file` for an unattended install),
or turn it on later:

```bash
./openctem backup-encryption on      # asks for a passphrase of at least 12 characters
./openctem backup-encryption status
./openctem backup-encryption off
```

It applies to new backups. The ones you have stay as they are and restore as before,
and turning it off leaves encrypted ones encrypted. The host needs no extra tool.

- **Without the passphrase an encrypted backup cannot be restored**, and nobody can
  reset it. The recovery kit does not hold it. Keep it where you keep the
  [recovery kit](recovery-kit.md)'s passphrase; using the same one is simplest.
- **The passphrase is the whole protection.** Each encrypted backup carries its own
  key (`KEY`), sealed to the passphrase. Whoever has a copy can try passphrases on
  their own machines for as long as they like. Choose a long one: five or more random
  words, or one from a password manager.
- **A new passphrase protects new backups only.** Run `on` again to change it. A copy
  made before still opens with the old one.
- While it is on, a backup that cannot be encrypted fails; it is never written
  unencrypted.

`verify` and `restore` recognise both kinds and ask for the passphrase, or read the
first line of a file:

```bash
./backup.sh verify [dir] [--passphrase-file FILE]
./backup.sh restore <dir> --yes [--passphrase-file FILE]
```

A wrong passphrase or a damaged volume archive is refused before any service stops.
The files are in the standard [age](https://age-encryption.org) format, so age 1.3 or
later opens them without OpenCTEM, for example to read `.env` on a new host:

```bash
sed -n '/BEGIN AGE/,$p' KEY | age -d > key.txt      # asks for the passphrase
age -d -i key.txt env.tar.gz.age | tar -xz          # writes .env; delete key.txt after
```

To use an age key of your own instead, set `BACKUP_AGE_RECIPIENT` to its public key (or
a recipients file) wherever `backup.sh` runs, with the `age` command on the host.
`verify` and `restore` then need `BACKUP_AGE_IDENTITY`, the path of the identity file.
It wins over the option above.

## What is protected, and from whom

- Everything is encrypted with AES-256 **on this host, before upload**. Whoever reads the
  bucket, the SFTP host or the disk sees only ciphertext. The key is the file
  `backup-secrets/cipher_pass`, created by `install.sh` (0600) and carried in the
  [recovery kit](recovery-kit.md). **Losing it makes every backup unreadable: keep the kit
  off this host.** Do not store it in the same bucket.
- Credentials are **files** under `backup-secrets/` mounted read-only, never environment variables
  (an environment variable shows in `docker inspect` and process listings). The entrypoint
  copies them to an in-memory filesystem the database user can read, only inside the two backup containers.
- The key on the host can write and read the repository. Make it unable to delete (below) so that
  a compromised host cannot wipe the history; retention then runs from a lifecycle rule or a
  separate administrator key instead of from the host.
- A repository that is only on this host (`local` on the same disk) is not a backup against host loss.

## Turn it on

The overlay covers the bundled PostgreSQL only. With `DB_HOST` naming a
database outside the compose file the `backup` service does not start and says
so (`docker compose logs backup`): use your database provider's backups.

1. Choose a target and create its credentials (per-provider sections below).
2. Create the secrets directory next to the compose files (it is ignored by git):

   ```bash
   cd server/deploy
   install -d -m 0700 backup-secrets   # install.sh made it, with cipher_pass, on installs since the recovery kit
   [ -e backup-secrets/cipher_pass ] || openssl rand -base64 32 | tr -d '\n' > backup-secrets/cipher_pass
   printf '%s' '<access key id>'     > backup-secrets/s3_access_key      # target s3
   printf '%s' '<secret access key>' > backup-secrets/s3_secret_key      # target s3
   chmod 0600 backup-secrets/*
   ```

   If you created `cipher_pass` here, make a new recovery kit so it is kept off this host:
   `./openctem recovery-kit create`.

3. Put the target in `.env` (see each provider) and start with the overlay:

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.backup.yml up -d --build
   ```

   `COMPOSE_FILE=docker-compose.yml:docker-compose.backup.yml` in `.env` makes this the default for
   every later `docker compose` command (and for `backup.sh`).
   Enabling archiving restarts PostgreSQL once (a brief outage: do it in a maintenance window).
   The `postgres` image is rebuilt from the same PostgreSQL release plus pgBackRest.

   If your data directory was created by the Alpine image (`postgres:17-alpine`; the stack in
   this directory uses the Debian image), build on that one instead:
   `BACKUP_POSTGRES_IMAGE=postgres:17-alpine`, `BACKUP_IMAGE_TAG=17-alpine`, `BACKUP_PG_UID=70`.
   Never switch an existing data directory between the two flavours: the C library differs, and
   with it text sort order, which can corrupt indexes. `DRILL_POSTGRES_IMAGE=postgres:17-alpine
   deploy/backup/drill.sh` rehearses the Alpine build.

4. Watch the first run: `docker compose logs -f backup`. It creates the repository, checks
   archiving end to end, and takes the first full backup. `docker compose exec backup
   gosu postgres pgbackrest --stanza=openctem info` lists the backups.

Until the repository exists, PostgreSQL cannot archive and keeps the WAL in its data directory.
That is normal for the first minute; if it lasts, fix the target (logs of `backup`) quickly: a long
archive outage fills the disk. Alert on `pg_stat_archiver.failed_count` growing and on
`BackupStale` (the existing alert covers `backup.sh`).

Settings (`.env`; defaults in parentheses):

| Variable | Meaning |
|---|---|
| `BACKUP_TARGET` | `s3`, `sftp` or `local`. The overlay refuses to start with `none` or unset: leave the overlay out to keep backups off. |
| `BACKUP_RETENTION_FULL` (4), `BACKUP_RETENTION_DIFF` (7) | how many to keep |
| `BACKUP_TIME` (02:30), `BACKUP_FULL_DAY` (0 = Sunday) | daily start (UTC) and the weekday of the full backup |
| `BACKUP_ARCHIVE_TIMEOUT` (300) | seconds after which an idle WAL segment is closed (RPO) |
| `BACKUP_PROCESS_MAX` (2) | parallel upload/compression workers |
| `BACKUP_SECRETS_DIR` (`./backup-secrets`) | directory with the secret files |
| `BACKUP_POSTGRES_IMAGE`, `BACKUP_IMAGE_TAG`, `BACKUP_PG_UID` | base image, local image tag and the postgres user id (999 Debian, 70 Alpine) |
| `BACKUP_STANZA` (openctem) | repository name; one stack per repository path |

## Target: AWS S3

```env
BACKUP_TARGET=s3
BACKUP_S3_ENDPOINT=s3.eu-west-1.amazonaws.com
BACKUP_S3_REGION=eu-west-1
BACKUP_S3_BUCKET=my-openctem-backups
BACKUP_S3_PATH=openctem            # a folder inside the bucket
```

Create a private bucket (block public access, versioning on, optionally Object Lock) and an IAM user
used only by this host:

```json
{"Version":"2012-10-17","Statement":[
 {"Effect":"Allow","Action":["s3:ListBucket","s3:GetBucketLocation"],"Resource":"arn:aws:s3:::my-openctem-backups"},
 {"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::my-openctem-backups/openctem/*"}]}
```

This key cannot delete objects, so retention does not remove anything from the host: pgBackRest
expiry deletes by itself and will log errors. Choose one: either grant `s3:DeleteObject` (simple;
a rooted host can then wipe the bucket, so combine with versioning or Object Lock), or keep the
key write-only and prune with a bucket **lifecycle rule** (expire under `openctem/` after the
retention window plus a margin of one full-backup interval) and set `BACKUP_RETENTION_FULL` high
enough that the tool does not try. With Object Lock in compliance mode, a deleted object stays
until its retention ends. Use `BACKUP_S3_URI_STYLE=host` (default).

## Target: Cloudflare R2

```env
BACKUP_TARGET=s3
BACKUP_S3_ENDPOINT=<account id>.r2.cloudflarestorage.com
BACKUP_S3_REGION=auto
BACKUP_S3_BUCKET=my-openctem-backups
BACKUP_S3_URI_STYLE=path
```

Create the bucket, then an **R2 API token** limited to that bucket with *Object Read & Write*; its
access key id and secret go in `s3_access_key` and `s3_secret_key`. R2 charges no egress fee, which
makes restore drills cheap. Use a lifecycle rule for expiry, and bucket lock rules if your plan offers
them. Data stays in the jurisdiction you chose for the bucket.

## Target: MinIO (or another S3-compatible server)

```env
BACKUP_TARGET=s3
BACKUP_S3_ENDPOINT=minio.internal.example:9000
BACKUP_S3_BUCKET=openctem
BACKUP_S3_URI_STYLE=path
```

pgBackRest talks **TLS only** to S3. Give the server a certificate; for a private CA, put the CA
certificate in `backup-secrets/s3_ca.pem` (it is used automatically). `BACKUP_S3_VERIFY_TLS=n` exists
for a throwaway lab and must not be used in production. Use a MinIO user whose policy allows only
this bucket, and turn on object locking (it must be enabled when the bucket is created) for
immutability.

## Target: another host over SFTP

```env
BACKUP_TARGET=sftp
BACKUP_SFTP_HOST=backup.example.net
BACKUP_SFTP_PORT=22
BACKUP_SFTP_USER=openctem
BACKUP_SFTP_PATH=/srv/backups/openctem
BACKUP_SFTP_HOST_FINGERPRINT=<64 hex characters>
```

On the backup host create the user and the directory (it needs write access there only). Generate a
dedicated key **pair** on any machine, install the public half in the user's `authorized_keys`,
and put the private half in `backup-secrets/sftp_private_key` (PEM/OpenSSH; a passphrase, if any, in
`sftp_key_passphrase`). The host key is pinned, never trusted on first use: compute its fingerprint
from a channel you trust (the host's console, not the network path the backups will use):

```bash
ssh-keyscan -t ed25519 backup.example.net 2>/dev/null | awk '{print $3}' | base64 -d | sha256sum | cut -d' ' -f1
```

For immutability use a host or filesystem snapshots that the SFTP user cannot remove (for example
ZFS snapshots taken on the backup host), and an account restricted to its own directory.

## Target: a local path

```env
BACKUP_TARGET=local
BACKUP_LOCAL_PATH=/mnt/backup-disk/openctem   # a host directory, owned by uid 999
```

Without `BACKUP_LOCAL_PATH` a Docker volume on this host is used (useful only for a trial). For
protection against host loss the path must be a different disk or a network mount.

## Restore

The recovery is run by the `backup` service's image against the database volume, with the
database stopped. **Take a copy of the damaged data first if there is any chance it is still needed**
(`docker run --rm -v <project>_postgres-data:/d -v $PWD:/o alpine tar czf /o/pgdata-before-restore.tgz -C /d .`).

Latest state (disk lost, the host replaced):

```bash
docker compose stop gateway web console api postgres backup   # the services your stack runs
docker compose run --rm --no-deps backup restore --delta
docker compose up -d
```

`--delta` reuses files already in the data directory and replaces the changed ones; on an empty
volume it is a plain restore. On a new host: install the stack, put the same `backup-secrets/`
(the same `cipher_pass`) and the same `.env` in place (`APP_ENCRYPTION_KEY` decrypts stored
credentials; both come from the [recovery kit](recovery-kit.md#restore-on-a-new-host), or
`.env` from `backup.sh`'s `env.tar.gz`), then run the three commands above.
PostgreSQL replays WAL to the end of the archive on start.

With another `APP_ENCRYPTION_KEY` the server starts, but a saved proxy password
cannot be read: connections through that proxy are held, not sent directly
([outbound requests](../architecture/outbound-requests.md)). Enter the password
again in the console under System > Outbound connections.

### Point in time (undo a bad delete or migration)

Pick a moment just before the damage, in UTC, then:

```bash
docker compose stop gateway web console api postgres backup
docker compose run --rm --no-deps backup restore --delta \
  --type=time "--target=2026-10-20 14:02:00+00" --target-action=promote
docker compose up -d postgres      # replays WAL up to the target and opens
docker compose exec postgres psql -U "${DB_SUPERUSER:-openctem}" -d "${DB_NAME:-openctem}"   # look before you start the services
docker compose up -d
```

`--target-action=promote` opens the database as soon as the target is reached. Check the data
before starting the API. After any point-in-time restore the history forks: the next archived
segments start a new timeline, and the `backup` service takes a new full backup on its next run
(`docker compose exec backup gosu postgres pgbackrest --stanza=openctem backup --type=full` to do it now).
Rows written after the target time are gone for good unless you restore again to a later time.

## Drill

Do it monthly, and after changing the target or the key. A backup nobody restored is a hope.

0. **The recovery kit**: `./openctem recovery-kit verify <kit>` opens it with the passphrase and
   checks that its keys, CAs and `cipher_pass` are the ones this installation uses
   ([recovery kit](recovery-kit.md#restore-drill)). A backup without a matching kit cannot be read.

1. **Scratch restore of the real repository** (does not touch the live database): restore the
   newest state into a throwaway volume and start a database on it that does not archive:

   ```bash
   docker volume create drill-data
   docker compose run --rm --no-deps -v drill-data:/var/lib/postgresql/data backup restore \
     --type=time "--target=$(date -u +'%Y-%m-%d %H:%M:%S+00')" --target-action=promote
   docker compose run --rm --no-deps --name drill-pg -v drill-data:/var/lib/postgresql/data \
     -e POSTGRES_USER="${DB_SUPERUSER:-openctem}" --entrypoint bash postgres \
     -c '. /usr/local/bin/render-conf.sh; render_conf; exec docker-entrypoint.sh postgres -c archive_mode=off'
   # in another shell: compare row counts of a few tables with the live database, note the time it took
   docker rm -f -v drill-pg; docker volume rm drill-data
   ```

   The database starts with `archive_mode=off`, so the drill never writes into the repository.

2. `docker compose exec backup gosu postgres pgbackrest --stanza=openctem verify` reads every file in the
   repository and checks it against its checksum (the `backup` service also runs it after each
   full backup).

3. **Self-contained rehearsal** (a lab, no real credentials): `deploy/backup/drill.sh` starts a
   throwaway S3-compatible server and PostgreSQL in containers named `bkp-drill-*`, enables
   archiving, takes a base backup, writes rows, marks a time, writes more, restores to the marked time
   into a fresh container and compares row counts, then removes everything it created. It needs
   Docker, `openssl` and `bc`; all credentials are generated for the run.

Result of `drill.sh` on a development host (PostgreSQL 17, pgBackRest 2.59, an empty database plus
1500 rows, MinIO over TLS and, separately, an SFTP server): 8 WAL segments archived, 0 failed; with the
marker after 1200 of 1500 rows, the restore to the marker opened with exactly 1200 rows. Download and
unpack took about 1.3 s and the database was open and promoted 3.7 s after the restore started. A
real database is far larger: the RTO is dominated by bandwidth and WAL replay, so measure it with your own drill.

## Why pgBackRest

pgBackRest supports S3-compatible storage (including R2 and MinIO), Azure, Google Cloud Storage, SFTP
and POSIX paths, with parallel transfer and compression. It was chosen because:

- **Encryption is built in** (AES-256 with a passphrase) and covers backups and WAL.
- **Retention and expiry** are one policy (full and differential counts that also prune WAL).
- **Verification**: `check` proves archiving works end to end and `verify` checks every file in the
  repository; differential backups and delta restore are native.
- **Asynchronous parallel archiving** with a spool keeps a commit from waiting on the network.
- The package comes from the PostgreSQL project's own apt source in the official image: one
  `apt-get install`, no extra binary to pin. License: MIT.

The cost: a backup reads the database files, so the backup service shares the data volume and the
socket directory with PostgreSQL (it runs the same image).

The Ansible kit (`openctem-ansible`, role `backup`) has its own continuous archiving that ships age-encrypted,
signed WAL with rclone to a bucket that the host cannot delete from; use that for host-level installs.
This overlay is for Compose installs that manage their stack directly.
