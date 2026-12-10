# Seed data

Two kinds of seed live here:

- `seed_pentest_data.sh` and `migrations/seed/*.sql` (run by `seed -file ...`): small fixed
  datasets for local development.
- **The full-coverage synthetic seed** (`seed -profile full|volume|fill|report`, code in
  `server/cmd/seed`): fills every feature and every field of a disposable stack so the UI
  and the API can be reviewed against data that looks like production, edge cases
  included. This file describes it; [INVENTORY.md](INVENTORY.md) lists every module and
  table with what the seed reached.

## What it does

`seed -profile full` runs, in order:

1. **API steps** (validation, authorization and side effects run):
   - `people`: one person per role and edge-case name (Vietnamese, RTL, emoji, HTML-looking,
     120 characters, one letter). Each joins through an invitation, sign-up with its token,
     sign-in (2FA enrolment when the organization asks for it) and acceptance; three more
     invitations stay pending.
   - `assets-every-type`: one asset per type and sub-type of the registry
     (`GET /asset-types`), once with required fields only and once with every attribute,
     tags and an edge-case description.
   - `openapi-writes`: every tenant write operation (POST/PUT/PATCH) of the API's own
     contract (`GET /openapi.yaml`), first with the required fields, then with every field.
     Bodies come from the request schema; strings without an enumeration in the contract
     take the database CHECK vocabulary of the same column name; path ids come from objects
     created earlier or listed from the API. Operations that could lock the seed out or
     destroy data are never called (`opDenied` in `openapi.go`: deletes, suspensions,
     ownership, sessions, passwords and second factors, SSO/SCIM, key rotation,
     retention). Every answer is written to `api-ops.jsonl`; 5xx answers and refusals of
     the hand-written steps also go to `errors.jsonl`.
2. **Schema filler** (`fill.go`): every tenant table the API left empty gets rows written
   with SQL. Values follow the schema: types, CHECK enumerations (every value is used),
   `length()` limits, numeric ranges, regular expressions (a string is generated from the
   pattern), foreign keys (to the synthetic tenant's rows; self references nest), unique
   keys. Rows rotate through styles: maximum (every nullable column set, longest strings,
   2099 dates, 8-level JSON), minimum (NULLs and empty strings), and edge texts
   (Vietnamese, RTL, emoji and ZWJ sequences, `<script>` and template-injection-looking
   text, SQL-looking text, zero-width and combining characters, Markdown, 1970 and future
   dates). The database still checks every constraint and trigger; the application does
   not, so a filler row can hold a combination the API would never write. Treat a crash on
   such a row as a robustness finding, not a data-integrity bug.
   A table the API already reached but whose rows leave a column empty gets one maximal
   and one edge-case row on top (once: a rerun finds no empty column; `-no-top-up`
   turns it off).
   Never filled: the identity roots (tenants, users), credential and session material, and
   work queues (a worker would try to execute the row; `-fill-queues` overrides).
3. **Report** (`report.go`): rows per table for the synthetic tenants, columns that hold a
   value, the database size, the largest tables and `pg_stat_statements` entries slower
   than 100 ms on average (`coverage.json`, `coverage.md`).

`seed -profile volume` gives the volume tenant production-like row counts (scale 1:
50k assets, 30k services, 30k technologies, 1k scans, 5k scan runs, 500k findings, 20k
comments, 100k finding activities, 100k audit rows, 10k notifications; `-scale` multiplies).
It first runs the filler for that tenant (a few rows everywhere), then clones the full
tenant's rows of each large table: foreign keys are remapped to the volume tenant's own
rows (skewed, so a few assets carry most findings), unique columns get a suffix and
timestamps spread over two years. It stops when the host has less than 27 GB free.

`seed -profile probe` signs in as the volume tenant's owner and times every
parameterless read of the contract plus heavy list queries (`api-latency.jsonl`).
Per-endpoint rate limits answer 429 to a fast loop; the client waits and retries, so a
time near a whole second usually includes such a wait.

`-steps a,b` runs only the named API steps; `-skip-api` and `-skip-fill` skip a phase.

## Safety (threat model)

The seed writes synthetic data, so the risk is writing into a real organization or a
real database. Guards:

- the profiles that write (`full`, `fill`, `volume`, `catalog`) refuse a database that holds
  any organization other than the system tenant and `seedfull-*` ones (`databaseGuard`):
  use a disposable database, never one with real organizations;
- the tenants must be named `seedfull-*` (`CheckSlug`), and every member of the tenant
  the filler writes to must have an `@seedfull.example.com` address (`tenantGuard`);
- the database must be on a loopback address or a socket unless `-allow-remote-db`;
- every filler and volume row carries the synthetic tenant's id, or points at a row that
  does (child tables); foreign keys to `tenants` and `users` only take the synthetic
  tenant and its members. Platform-wide tables are only read;
- the filler never changes platform rows (no tenant, such as the built-in roles, or the system tenant):
  a table without its own `tenant_id` (a role's permissions, a framework's
  controls, a tool's capabilities) only points at the synthetic tenant's rows, and generated
  values never set a system, built-in, global or platform flag nor a platform scope
  (`scope = 'instance'`). `TestFillLeavesPlatformRowsAlone` fingerprints every platform row
  and the built-in roles' permissions before and after a full fill;
- data is synthetic: names under `example.com/.org/.net` and `.test` (RFC 2606), addresses
  in RFC 5737/3849 ranges, CVE ids in the unused 2099 range, no real people, companies or
  products; secrets are hashes of fixed strings;
- credentials of the seeded accounts are written to `<state>/credentials.json` (0600) and
  never printed; the error log masks credential-looking fields.

Runs are deterministic for a given `-seed` (values derive from the seed, the table, the
column and the row) and idempotent: the people, tenants and filler rows already present
are found and kept, the volume profile tops up to its targets.

## Running it

The seed talks to a running stack (tenant API, console API) and its database:

```bash
DATABASE_URL='postgres://postgres:...@127.0.0.1:5432/openctem?sslmode=require' \
SEED_BOOTSTRAP_OUT=/path/to/bootstrap-admin.out \
go run ./cmd/seed -profile full -state /path/to/state \
  -api http://127.0.0.1:8080/api/v1 -admin-api http://127.0.0.1:8081/api/v1
go run ./cmd/seed -profile volume -state /path/to/state   # after full
go run ./cmd/seed -profile report -state /path/to/state
python3 scripts/seeds/inventory.py /path/to/state/coverage.json /path/to/full-run/coverage.json > scripts/seeds/INVENTORY.md
```

`SEED_BOOTSTRAP_OUT` is the output of `bootstrap-admin -print-secrets` run with
`-email=platform.admin@seedfull.example.com -org-slug=seedfull-synthetic
-org-owner-email=owner@seedfull.example.com`: the seed reads the administrator's
temporary password and the first owner's set-password link from it once, then keeps its
own credentials in the state directory. The console API creates the volume and peer
tenants. Use a disposable stack with its own compose project, volumes and ports; the
database role must be able to write every table (the stack's superuser).

Turn on `pg_stat_statements` (`shared_preload_libraries=pg_stat_statements`) and
`log_min_duration_statement=500` on that database to get the slow-query part of the report.
