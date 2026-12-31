# Safe Deploy & Database Migrations

Canonical, operator-actionable guide for deploying OpenCTEM without a
migration-ordering outage. Read this before any production upgrade.

## TL;DR

- The production API **does not auto-migrate**. On startup it runs a **fail-fast
  schema check** and *refuses to start* if the DB schema is behind the binary.
- Therefore: **apply migrations first, then roll the app.** Never start the new
  binary before its migrations are applied.
- Migrations ship as a **separate, same-versioned image**
  (`ghcr.io/openctemio/migrations:<VERSION>`, released with the API on the same tag).
- Keep `SKIP_SCHEMA_CHECK` **unset** (false) in production — it is the last-line
  safety net.
- Migrations run as the schema owner (`DB_MIGRATE_USER`, `openctem_migrator`);
  the API runs as a DML-only role. See [database-roles.md](database-roles.md).
- Write migrations to be **expand-contract** (backward compatible) so a rolling
  deploy — and a rollback — is always safe. CI blocks destructive migrations.

---

## Why this matters

The prod entrypoint is just `./server` (`Dockerfile` `production` target,
`ENTRYPOINT ["./server"]`). It does **not** apply migrations. Instead,
`internal/server/main.go` calls `verifySchemaUpToDate` (`internal/server/schema_check.go`):

- If any `migrations/*.up.sql` shipped in the binary is **not applied** (missing
  from `schema_migrations_applied`, whatever its version) → the server logs an
  actionable error naming them and **exits non-zero** ("refusing to start").
- If a migration failed midway (the database is dirty) or the database is
  older than the migration baseline → it refuses to start until you resolve it.
- A database **ahead** of the binary (a rollback) is fine.

This converts the *silent, total outage* — every request 500-ing on a
not-yet-created column — into an **obvious, safe refusal**. The cost: if you
start the new binary *before* applying migrations, it crash-loops. The fix is to
guarantee ordering (below), and keep the schema check on as the backstop.

```
        WRONG                                 RIGHT
  build+push new images                 build+push new images (app + migrations,
        │                                     same version)
  roll app ──► schema check fails ──►    apply migrations ──► verify version ──►
  crash-loop (refuses to start)          roll app ──► schema check passes ──► serve
```

---

## The canonical safe-deploy sequence

1. **Build & push both images at the same version.** The release pipeline
   (`.github/workflows/{release,docker-publish}.yml`) builds
   `…/api:<VERSION>` **and** `…/migrations:<VERSION>` from the same commit. Always
   deploy them as a matched pair.

2. **Back up the database.** Every upgrade starts from a backup you have
   restored once (`pg_dump -Fc`, or your provider's snapshot). A database
   older than the migration baseline cannot be upgraded by this release at all:
   see [Migration baseline](#migration-baseline-upgrading-an-older-database).

3. **Apply migrations and wait for completion.**

   ```bash
   # Local / VM (this tree's runner; the password in PGPASSWORD):
   go run ./cmd/openctem-migrate -path migrations -database "$DATABASE_URL" up

   # …or the migrations image directly:
   docker run --rm -e PGPASSWORD ghcr.io/openctemio/migrations:<VERSION> \
     -path=/migrations -database "$DATABASE_URL" up
   ```

   - **Kubernetes (Helm chart):** a migration **Job** hook
     (`templates/api-migrations-job.yaml`, `post-install,pre-upgrade`, weight
     -5, `api.migrations.hooks.enabled`, default on). On an upgrade it runs
     before the new pods; on a first install it runs after the release is
     created, so the API pods restart on the schema check until the Job
     completes. The chart has no init container.
   - **Docker Compose:** the one-shot `migrate` service in
     `server/deploy/docker-compose.yml` runs after `db-roles`; `db-grants` and
     then `api` wait on `condition: service_completed_successfully`.
   - **All-in-one image:** `openctem-supervise` runs the migrations before any
     other process, one replica at a time behind `pg_try_advisory_lock`
     (`MIGRATE_ON_START=false` skips it).
   - **systemd:** start `openctem-migrate.service` first; `openctem-server.service`
     has no ordering on it and relies on the schema check.

4. **Verify nothing is pending** before serving:

   ```bash
   docker run --rm -e PGPASSWORD ghcr.io/openctemio/migrations:<VERSION> \
     -path=/migrations -database "$DATABASE_URL" status    # "pending: 0"
   ```

5. **Roll the app.** The schema check now passes and the pods serve. If a pod
   ever comes up before migrations (mis-ordered deploy), it refuses to start —
   loud, not silent.

---

## Flow

```mermaid
sequenceDiagram
    autonumber
    participant D as Deployer (Compose, Ansible, Helm hook, supervise.sh)
    participant M as openctem-migrate (cmd/openctem-migrate, internal/migrate)
    participant DB as Postgres (schema owner)
    participant A as API server
    D->>M: up -path -database (PGPASSWORD of DB_MIGRATE_USER)
    M->>DB: pg_try_advisory_lock polled every 200 ms until -lock-timeout (15 s), else ErrLockTimeout
    M->>DB: CREATE IF NOT EXISTS schema_migrations, schema_migrations_applied
    M->>M: Load(dir), pending = shipped versions missing from schema_migrations_applied, lowest first
    loop each pending version
        M->>DB: markDirty(version)
        M->>DB: run the whole up file as one batch
        M->>DB: one tx - insert applied row, reset tracker
    end
    alt PostgreSQL refuses a file that runs as one transaction
        M->>DB: rolled back, the mark is cleared
        M-->>D: exit non-zero, the next up runs the file again
    else a file that commits on its own fails, or the runner dies
        M-->>D: exit non-zero, dirty stays, the next up refuses until force
    else
        M->>DB: unlock (fresh 5 s context)
        D->>A: start
        A->>DB: verifySchemaUpToDate - any shipped version unapplied or dirty: exit (SKIP_SCHEMA_CHECK bypasses)
    end
```

## Expand-contract: how to write deploy-safe migrations

Production is a **rolling deploy**: for a short window, **old app pods run against
the new schema**. A destructive change (dropping/renaming a column, an
incompatible type change, adding a `NOT NULL` column without a default) breaks
those still-running old pods → partial outage. It also makes **rollback unsafe**.

Split every breaking change across **two releases**:

| Release | Step | Example |
|---------|------|---------|
| **N** (expand) | Add the new shape — nullable column / new table / new index. Backward compatible. | `ADD COLUMN email_new TEXT;` backfill; app writes both old + new. |
| **N** (code) | Ship code that stops reading/writing the **old** shape. | Reads prefer `email_new`, dual-writes. |
| **N+1** (contract) | Remove the old shape once nothing running references it. | `DROP COLUMN email_old;` (annotate — see override). |

### Concrete add-then-remove example

Renaming `findings.owner` → `findings.owner_email` safely:

```sql
-- Release N  (000500_add_owner_email.up.sql) — EXPAND, additive, safe.
ALTER TABLE findings ADD COLUMN owner_email TEXT;              -- nullable, no NOT NULL
UPDATE findings SET owner_email = owner WHERE owner_email IS NULL;
-- (App in release N dual-writes owner + owner_email and reads owner_email.)
```

```sql
-- Release N+1 (000771_drop_owner.up.sql) — CONTRACT, destructive but now safe
-- because no running code references `owner` anymore.
-- expand-contract-ok: contract step; `owner` unused since v0.5.0 (replaced by owner_email)
ALTER TABLE findings DROP COLUMN owner;
```

**Rules of thumb**

- Add columns **nullable** (or `NOT NULL DEFAULT …`). Never `ADD COLUMN … NOT NULL`
  without a default, and don't `SET NOT NULL` in the same release you start
  writing the column.
- **Never rename** in place — add-new + backfill + switch reads + drop-old.
- **No in-place `ALTER COLUMN … TYPE`** on a hot column — add a new column of the
  new type, backfill, switch, drop.
- Widening a `CHECK` (adding allowed enum values) is safe; it's a common
  `DROP CONSTRAINT … / ADD CONSTRAINT …` pair and is **not** flagged.
- Build indexes with `CREATE INDEX CONCURRENTLY`; run big index/FK adds in a
  maintenance window (they take long locks — a *lock-duration* risk, not a
  data-compatibility one).

---

## CI guard: `scripts/check-migrations.sh`

A CI step (`Migration Safety` in `.github/workflows/api-ci.yml`, PRs only) scans the
**new/changed** `migrations/*.up.sql` in a PR and **fails** on deploy-breaking
operations:

| Flagged | Why it breaks a rolling deploy |
|---------|--------------------------------|
| `DROP TABLE` | Old pods still query the table |
| `DROP COLUMN` | Old pods still SELECT/INSERT the column |
| `ALTER COLUMN … TYPE` / `SET DATA TYPE` | In-place type rewrite breaks old pods mid-rollout |
| `RENAME` (column / table / constraint) | Old pods reference the old name |
| `ALTER COLUMN … SET NOT NULL` | Old writes with `NULL` fail |
| `ADD COLUMN … NOT NULL` without `DEFAULT` | Fails on existing rows / old inserts |
| `TRUNCATE` | Destroys data |

It is intentionally low-false-positive: additive changes and CHECK-widening pass.

The same step then runs the **lock-safety** rules (`tools/migcheck`) on the same
files: statements that hold a long lock on a populated table (an index built
without `CONCURRENTLY`, a constraint added without `NOT VALID` or validated in
the file that adds it, `SET NOT NULL` without a validated check, a column type
change, an unbatched `UPDATE`/`DELETE`). Tables a new file creates are exempt.
The rules, the safe shapes and the per-rule opt-out
(`-- lock-ok(<rule>): <reason>`) are in
[migrations.md, "Lock safety"](../development/migrations.md#lock-safety). The
`allow-destructive-migration` label does not waive them.

### Overriding the guard (only for a genuine contract step)

When the destructive change *is* the N+1 contract step (or is otherwise proven
safe), use **either**:

1. **In-file marker** (preferred — self-documenting, travels with the migration):

   ```sql
   -- expand-contract-ok: contract step; column unused since v0.5.0
   ```

   The reason after the colon is **required**.

2. **PR label** `allow-destructive-migration` — wires
   `ALLOW_DESTRUCTIVE_MIGRATION=true` into the CI job.

Run it locally:

```bash
scripts/check-migrations.sh                              # diff vs base branch (CI mode)
scripts/check-migrations.sh migrations/000500_*.up.sql   # scan specific files
```

---

## Backup, ledger and archive tables

A data migration sometimes keeps the rows it changes in a side table so that
its down migration can put them back (`<thing>_backup_<version>`,
`<thing>_ledger`, `<thing>_archive`, `<thing>_pre_<version>`). Such a table is
rollback data only: once the forward step is final, a later migration drops it
(migration 001481 dropped twelve of them). The pre-upgrade backup is where the
rows live after that.

`tests/unit/migration_ledger_tables_test.go` replays CREATE / RENAME / DROP TABLE
over the migration chain and fails when a table with such a name is left at the
end of it. Either add the drop migration in the same change, or add the table to
`ledgerTableAllowlist` in that test with an expiry date and a reason; when the
date passes the test fails again until the drop migration exists. Temporary
tables (`CREATE TEMP TABLE`) are not counted.

`tests/unit/table_usage_test.go` asks the same of every table: something in the
product must write it and something must read it. It looks in the SQL of the Go
code (not tests, the demo seed or tools) and of the functions and views the
migrations leave. A table that misses one is dropped, put to use, or listed in
`tableUsageAllowlist` with a reason and an end date.

## The migration runner: openctem-migrate

[RFC-130](../rfcs/RFC-130-migration-applied-set.md). The migrations image, the
all-in-one image, the binary install's `openctem-migrate.service` and the
deployment kit all run `openctem-migrate` with the arguments they always
passed (`-path … -database … up`).

- It records every applied migration in `schema_migrations_applied` and applies
  every shipped migration a database lacks, lowest version first. A migration
  merged after a higher-numbered one is applied, not skipped.
- **First run after the upgrade (takeover):** a database the earlier tool
  (golang-migrate) migrated has only `schema_migrations` at version V. The
  runner records as applied exactly the migrations of the release whose last
  migration is V (`migrations/released.json`, shipped next to the files) and
  runs every other one, including a migration merged later with a number
  below V. Nothing to do on a release install. A database no release matches
  (one a development build migrated, or one left dirty) is refused: check the
  schema, list every applied version one per line in a file, and run
  `openctem-migrate -assume-applied FILE … up`.
- From then on `schema_migrations` holds a fence version that no file has, so
  an **older migrations image refuses the database** ("no migration found for
  version 9223372036854775807") instead of migrating it. That is the same as
  before: an older migration job always refused a database a newer release had
  migrated. Roll back the app, not the migration job (see Rollback).
- Two runners never migrate at once: a shared advisory lock (also the earlier
  tool's), polled without blocking inside PostgreSQL.
- Every migration file runs with a PostgreSQL `lock_timeout`
  (`-statement-lock-timeout`, default `10s`; `0` waits forever), so a statement
  that waits for a table lock behind a long transaction fails fast instead of
  making every later query on that table queue behind it. A file that runs as
  one transaction applied nothing when that happens: the runner tries it again
  for 16 minutes (`-busy-table-wait`; at least 3 tries, with pauses that grow to
  10 seconds so that a server that still runs gets its turn). That outlasts the
  longest time limit of the server's own statements (15 minutes): a stopped
  server leaves its running statement in PostgreSQL, and a migration may have to
  wait for it. To hear of a busy table sooner, pass a shorter wait to
  `openctem-migrate` before `up` (`-busy-table-wait 2m`; `0` gives 3 tries). The output says at once which table
  is busy and which sessions hold it: process id, database user, application and,
  when the migration role may see it (`pg_read_all_stats`), since when. It never
  shows their query.
- After the last try the database is left **clean, not dirty**: a later `up`
  simply runs the file again, and the release you come from still starts. Let the
  other work finish, or have its user or a database administrator end the session
  (`SELECT pg_terminate_backend(PID)`), then run `up` again.
- The same holds for any other error of a file that runs as one transaction:
  PostgreSQL rolled all of it back, so the database stays clean and `up` runs the
  file again once the cause is gone.
- A file that commits on its own (a `COMMIT` statement, a `CALL` or a `DO` block
  with a `COMMIT` inside) may leave a part behind: it is not tried again, and its
  failure marks the database dirty. A file that builds or drops an index `CONCURRENTLY` runs
  without the timeout: it blocks no reads or writes while it waits, and it must
  wait for every older transaction. A file may still set its own
  `lock_timeout`.
- A `CREATE INDEX CONCURRENTLY` that is cut off, or that meets duplicate rows,
  leaves its index behind unfinished (PostgreSQL calls it invalid): no query
  uses it, and `IF NOT EXISTS` takes it for the finished one. A file that only
  builds an index is therefore recorded only when its index is valid, and an
  unfinished index of that name is dropped (`DROP INDEX CONCURRENTLY`) and built
  again. Such a file never needs `force`: whatever stopped it, run `up` again.
  When the migration container is killed, PostgreSQL goes on with the build:
  until it has ended, `up` stops after `-lock-timeout` and names the index being
  built; after that, `up` keeps the finished index and records the migration.
  The runner stops and says why, without dropping anything, when the name belongs
  to an index with another definition or on another table, when the index backs a
  constraint, or when another session is building an index on the same table. For a unique index over duplicate rows it names the index, the
  table and the columns, never the values.
- At its end, `up` warns about every unfinished index it finds in the schema,
  with the statement that repairs it. That does not fail the upgrade. The
  Migrations line of `server doctor` says the same.
- The app role can read but never write either table
  (`least-privilege-roles.sql`).

## Dirty-migration recovery

The database is marked **dirty** at a version when a part of its file may have
been applied: the file commits on its own, or the run was killed or lost its
connection while the file ran and PostgreSQL could not say that the transaction
was aborted. Both the runner and the app's schema check then
refuse to proceed. The error of the run that failed says which case it was and
names the commands below. A file that PostgreSQL refused and rolled back
completely leaves no mark: correct the cause and run `up` again.

To go back to the release you came from after an upgrade that stopped, start its
server: it needs its own migrations applied and no dirty mark. Migrations of the
newer release that did run are no obstacle ("database schema is ahead of this
binary" in its log).

A runner up to v0.37.0 also left the mark when nothing was applied, for example
after `canceling statement due to lock timeout`. If the file has no `COMMIT` and
no `CALL`, that error means that nothing of it is there: run `force -1`, then
`up` with the new release's migrations image.

A migration that only builds an index with `CREATE INDEX CONCURRENTLY` is the
exception: run `up` again, it starts that migration over by itself (see the
runner's rules above). Use the steps below for every other file.

Recover:

1. **Find the failed version and inspect** what partially happened:

   ```bash
   docker run --rm -e PGPASSWORD ghcr.io/openctemio/migrations:<VERSION> \
     -path=/migrations -database "$DATABASE_URL" version   # prints "<V> (dirty)"
   ```

2. **Fix the root cause.** Usually a **data violation** the migration's new
   constraint/FK/unique-index rejects. Find the offending rows with the
   migration's own condition and clean the data. If the file *partially*
   applied DDL outside a transaction, undo those objects by hand.

3. **Clear the flag, then re-run:**

   ```bash
   # V applied nothing (or you undid it): clear the flag, up runs V again
   docker run --rm -e PGPASSWORD ghcr.io/openctemio/migrations:<VERSION> \
     -path=/migrations -database "$DATABASE_URL" force -1
   # V is in fact complete (you finished it by hand): record it instead
   #   … force <V>

   docker run --rm -e PGPASSWORD ghcr.io/openctemio/migrations:<VERSION> \
     -path=/migrations -database "$DATABASE_URL" up
   ```

   > `force` never runs SQL: it clears the dirty flag and, for `force <V>`,
   > records V as applied. Record a migration only when its changes are really
   > in the database.
   >
   > If golang-migrate (an older release) left the database dirty, which
   > migrations below V it applied is unknown: `force` refuses until you list
   > them. Check the schema, write every applied version one per line to a
   > file (add V if it is complete) and run
   > `openctem-migrate -assume-applied FILE … force -1`.

`scripts/migrate.sh force <V>` wraps the same command for a local `.env` setup.

---

## Rollback

Because expand-contract migrations are **backward compatible**, rolling the
**app** back to the previous version is safe against the new schema — the old
code doesn't use the new columns, and (in an expand release) the old columns are
still present.

- **Roll the app image back; leave the schema forward.** This is the safe,
  default rollback. The prior binary passes its schema check (its migrations are
  a subset of what's applied — the check only fails when the DB is *behind*, not
  *ahead*).
- **Do not run the previous release's compose start-up on the upgraded
  database.** Its `db-check` job refuses it (and `migrate` would), so the stack
  does not start and nothing changes: going back there is a restore. See
  [database-roles.md](database-roles.md).
- **Never auto-roll a destructive (contract) migration `down`.** A `down` that
  re-drops/re-adds columns is itself a breaking change and can lose data. If you
  must revert schema, do it as a new, forward, expand-contract migration.
- If a bad release shipped a **contract** step, prefer fixing forward
  (re-add the removed shape additively) over running `down`.

This is exactly why the CI guard and the expand-contract discipline exist: they
keep *both* the deploy and the rollback boringly safe.

---

## Migration baseline: upgrading an older database

The migrations start from one baseline file, `migrations/NNNNNN_baseline.up.sql`
(RFC-053). It holds the schema and built-in rows that every earlier migration
produced, and a fresh database applies it and then the migrations above it.

- A database **at the baseline version or later** (every install that ran the
  last release before the baseline) never runs the baseline and upgrades as
  usual.
- A database **older than the baseline** is refused, and nothing is changed:
  `openctem-migrate` prints what to do, and the API refuses to start with the
  same message. Upgrade in two steps: back up, deploy the last release before
  the baseline (git tag `pre-baseline-NNNNNN`, which still ships every
  migration up to the baseline) and run its migrations, then deploy the new
  release.
- `down` cannot go below the baseline: its down migration refuses and drops
  nothing; the database stays as it was. Restore a backup instead.

Coming from v0.8.0 (migration 000224): follow
[Upgrading from v0.8.0 to v0.9.0](../operations/upgrade-v0.8-to-v0.9.md#4-database-migration-path),
which gives the exact commands for both steps.

The runbooks of individual migrations that the baseline replaced (for example
the asset tenant foreign keys of 000920-000922 and the assignee scrub of
001012) are in the tree at that tag.

---

## Related

- [Kubernetes Deployment](kubernetes.md) — init-container / pre-deploy-Job manifests
- [Docker Deployment](docker.md) — the one-shot `migrate` compose service
- [Migrations (development)](../development/migrations.md) — authoring migrations
- `scripts/migrate.sh`, `scripts/check-migrations.sh`, `scripts/squash-migrations.sh`
- `internal/server/schema_check.go` — the fail-fast schema check + `SKIP_SCHEMA_CHECK`

## How CI checks an upgrade

Every night and on every release branch, CI restores the previous release's schema with representative rows, applies
the migrations of the commit about to ship and checks that nothing is pending or dirty, the row counts of the key
tables, that the schema equals a fresh install's and that the API starts
([Upgrade test](../development/ci-cd.md#upgrade-test)). It does not replace your own rehearsal on a copy of
your data: your database has shapes the seed does not.
