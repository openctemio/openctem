# Testing Guide

## Test Structure

```
pkg/domain/<context>/*_test.go       # domain unit tests, next to the code
internal/app/<context>/*_test.go     # service tests, next to the code
internal/infra/**/*_db_test.go       # repository and route tests against PostgreSQL
tests/unit/                          # cross-cutting unit tests (route authz coverage,
                                     # permission catalog sync, scope classification, ...)
tests/integration/                   # integration tests (PostgreSQL, Redis)
```

## Run Tests

```bash
make test           # everything; DB-backed tests skip unless TEST_DATABASE_URL is set
make test-db TEST_DATABASE_URL=...   # everything against a *_test database; nothing skips
make test-coverage  # with a coverage report
make test-load      # load tests for the platform queue

go test ./internal/app/scan/...       # one package
go test -run TestScopeEntry ./tests/unit/
```

Run Go from `server/` with `GOWORK=off` (CI does the same).

## Mocking

Tests mostly use small hand-written fakes that implement the repository
interfaces in `pkg/domain/<context>/repository.go`. Mocks generated with
mockgen are produced by `make generate` (`go generate ./...`).

## DB-backed tests

DB-backed tests get their connection string from `internal/testdb`, never from
`os.Getenv("DATABASE_URL")` directly: `DATABASE_URL` is also what the running
API uses, and the tests write and delete rows.

```go
dsn := testdb.URL()
if dsn == "" {
    t.Skip("DATABASE_URL not set; skipping DB-backed test")
}
db, err := sql.Open("postgres", dsn)
if err != nil {
    t.Fatal(err)
}
if err := db.Ping(); err != nil {
    testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
}
```

| `DATABASE_URL` | `OPENCTEM_TEST_DB_REQUIRED` | Result |
|---|---|---|
| unset | unset | DB-backed tests skip (plain unit run, `make test`) |
| unset | `1` | panic: the DB tests were asked for but have no database |
| names a database ending in `_test` or `_compat` | any | DB-backed tests run; with `1`, `testdb.Skipf` and `PrivateDatabase` fail instead of skipping |
| names any other database (e.g. the live `openctem`) | any | panic with the reason; the tests never get the URL |

`OPENCTEM_TEST_DB_ALLOW=<name>` accepts one exactly named database that does
not follow the naming rule. Tests that reason about a whole table use
`testdb.PrivateDatabase`, and tests that run DDL use `testdb.LockForDDL`.

A write that spans several statements runs in one transaction; its test
makes the last statement fail with `testdb.InjectFault(t, ctx, table, op,
column, value)` (a trigger, created through the migrator, that raises only
for the rows whose `column` equals `value`, dropped when the test ends) and
checks that the earlier statements rolled back. Match a value only this test
created, so packages writing the same table in parallel are not affected.

Locally, against a scratch database:

```bash
docker run -d --name pg-test -p 127.0.0.1:55432:5432 \
  -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_DB=app_test postgres:17-alpine
go run ./cmd/openctem-migrate -path migrations -database "postgres://postgres@localhost:55432/app_test?sslmode=disable" up
make test-db TEST_DATABASE_URL="postgres://postgres@localhost:55432/app_test?sslmode=disable"
```

### DDL goes through the schema owner's connection

The full suite in the merge queue connects as the least-privilege app role
(`DATABASE_URL`, roles from `deploy/postgres/least-privilege-roles.sql`): it
reads and writes rows and owns nothing. A local database is usually a
superuser, so a test that runs DDL on its ordinary connection passes locally
and then fails every merge group with `permission denied`. The rule:

| The test runs | Connection |
|---|---|
| `CREATE` / `ALTER` / `DROP` of a table, index, function, trigger, type, view, policy..., `GRANT`, `REVOKE`, `TRUNCATE` (except `epss_scores` and `kev_catalog`), a migration file | `testdb.OpenMigrator(t)` or `testdb.MigratorURL()` (the schema owner, `DATABASE_MIGRATE_URL`) |
| something only a superuser may do (`SET session_replication_role`, `CREATE EXTENSION`, `CREATE DATABASE`) | `testdb.OpenAdmin(t)` or `testdb.AdminURL()` (`DATABASE_ADMIN_URL`) |
| anything, on a database of its own | `testdb.PrivateDatabase` / `testdb.EmptyDatabase` |
| `CREATE TEMP TABLE` and other temporary objects | the ordinary connection (the app role may) |

Keep the code under test on the ordinary connection: only the setup step moves.
`TestDBTestsRunDDLThroughSchemaOwner` (`tests/unit/test_ddl_owner_test.go`)
reads the test sources and fails when a function runs DDL without reaching one
of those helpers (directly or through a helper of the same directory). A
function that is right as it is (a test asserting the app role is refused)
goes into `tests/unit/testdata/test_ddl_owner_allowlist.txt` with its reason;
that list only shrinks.

To run DB tests locally as CI does, bootstrap the roles before and after
migrating as the migrator, then point the three URLs at the three roles:

```bash
docker exec -i pg-test psql -U postgres -d app_test -X -v ON_ERROR_STOP=1 < deploy/postgres/least-privilege-roles.sql
go run ./cmd/openctem-migrate -path migrations -database "postgres://openctem_migrator@localhost:55432/app_test?sslmode=disable" up
docker exec -i pg-test psql -U postgres -d app_test -X -v ON_ERROR_STOP=1 < deploy/postgres/least-privilege-roles.sql
OPENCTEM_TEST_DB_REQUIRED=1 \
  DATABASE_URL="postgres://openctem_app@localhost:55432/app_test?sslmode=disable" \
  DATABASE_MIGRATE_URL="postgres://openctem_migrator@localhost:55432/app_test?sslmode=disable" \
  DATABASE_ADMIN_URL="postgres://postgres@localhost:55432/app_test?sslmode=disable" \
  go test -count=1 -run '^TestName$' ./tests/integration/
```

## Ingest query budget

`tests/integration/ingest_budget_test.go` imports the checked-in CTIS report
`tests/integration/testdata/ingest_budget/report.json` (28 findings: SAST, secrets
and CVEs) through the real ingest service, then re-imports it three times: unchanged,
with one finding gone, and with one new finding. It counts the SQL statements and
transactions of each phase (`internal/testdb/sqlcount` wraps the `lib/pq` driver:
every Exec, Query and prepared-statement run counts, a COPY counts once, BEGIN and
COMMIT are counted separately as transactions) and fails when a phase sends more than
its entry in `tests/integration/testdata/ingest_budget.json`. A change that turns a
per-report cost into a per-finding cost (an N+1) shows up here as a jump in the count,
long before it shows up as latency. The failure message lists the statements by kind
(SELECT, INSERT, UPDATE, ...).

The test waits for the goroutines an ingest leaves behind (the audit entry, the sensor
counters) before it reads the count, and gives each run CVE ids of its own so a catalog
row another test created cannot change the count.

When a change legitimately needs more statements, or saves some, regenerate the
budget from a migrated `*_test` database and review the diff of the budget file in the
pull request, with the reason:

```bash
make budgets-update TEST_DATABASE_URL=postgres://postgres@localhost:55432/app_test?sslmode=disable
```

A run under budget passes and logs that `make budgets-update` would lock the saving in.
The test runs in the normal DB-backed shards (it lives in `tests/integration`), so the
shard check needs no change.

## Golden Files

For complex output validation:
```go
func TestRiskCalculator(t *testing.T) {
    result := calculator.Calculate(input)

    golden := filepath.Join("testdata", "golden", "risk_score_output.json")
    if *update {
        os.WriteFile(golden, result, 0644)
    }

    expected, _ := os.ReadFile(golden)
    assert.JSONEq(t, string(expected), string(result))
}
```

## CI Testing

API CI's `Tests (Postgres + Redis)` job runs the whole suite against Postgres
and Redis service containers on every PR that touches `server/`, in the merge
queue and on pushes, with `OPENCTEM_TEST_DB_REQUIRED=1`. See
[ci-cd.md](./ci-cd.md#what-the-api-jobs-check).

