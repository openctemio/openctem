# tenantsql: no tenantless by-id statements

Decision D-11. A repository statement such as

```sql
DELETE FROM integrations WHERE id = $1
```

is safe only while every caller checks the tenant first. One handler that
forgets turns it into a cross-tenant IDOR. Every statement that selects,
updates or deletes a row of a **tenant-scoped table** (a base table with a
`tenant_id` column) by its primary key must carry a tenant predicate:

```sql
DELETE FROM integrations WHERE tenant_id = $1 AND id = $2
```

and the tenant comes from the authenticated context (the caller's tenant, or
the sensor key's tenant), never from the request body.

## What the check does

`TestNoNewTenantlessStatements` parses `internal/infra/postgres`, folds the SQL
each function sends to the driver (string literals, package constants,
no-argument query helpers such as `r.selectQuery()`, local variables built
with `:=`/`=`/`+=`, and `fmt.Sprintf` formats), and flags a statement when

1. it is a `SELECT`, `UPDATE`, `DELETE` or `WITH`,
2. its target table is listed in `tenant_tables.txt`,
3. it has an `id = $n` or `id = ANY($n)` predicate on that table, and
4. it has no tenant predicate (`tenant_id = …`, `tenant_id IN …`,
   `tenant_id IS NULL`, `… = x.tenant_id`).

The predicate must be in the statement's own WHERE (or its own join
conditions). The check judges each scope on its own text: the top-level
statement and every parenthesised subquery or CTE body. A `tenant_id` inside a
subquery does not protect the outer statement, and a subquery that reads a
tenant table by id needs its own predicate.

The check is deliberately syntactic. It will not see SQL assembled at run time
from values it cannot fold, and a join condition on `tenant_id` in the same scope counts as a
tenant predicate. It catches the common shape, the one this code base had
about 150 of.

## When a statement legitimately has no tenant

- **A platform job or controller** (a reaper, a scheduler claim, an outbox
  worker) that works across tenants: give it its own method whose name ends in
  `ForPlatform` or `Unscoped` (or contains `ForPlatformIn…`, `UnscopedIn…`),
  and call it only from that job. The name is the reviewable marker, so it
  needs no allowlist entry. `TestHandlersDoNotCallPlatformMethods` fails if an
  HTTP handler calls one.
- **Anything else** (a row whose tenant is NULL by design, a system catalog
  row): add `file:Func:table  reason` to `allowlist.txt`. The reason must say
  why the id alone is safe.

The allowlist only shrinks: the test also fails on an entry that no longer
matches a statement. Entries marked `D-11 baseline` predate the guard and are
being fixed area by area. `TestAllowlistOnlyShrinks` pins two ceilings in
`tenantsql_test.go`: `maxBaselineEntries` (the `D-11 baseline` lines) never
goes up, and `maxAllowlistEntries` goes up only together with a reviewed
permanent exception. Each equals the current count, so fixing a statement
means lowering the ceiling in the same change.

## System rows are bound to the system tenant

`TestNoFlagOnlySystemBranch` fails on an `OR` branch that shares a row with
every organization because of its system flag alone:

```sql
WHERE id = $2 AND (tenant_id = $1 OR is_system = true)
```

A platform system row (a starter scan profile or scan workflow) is a row whose
flag is set AND whose owner is the system tenant. Use the shared predicates in
`internal/infra/postgres/system_rows.go`:

```go
" WHERE id = $2 AND (tenant_id = $1 OR " + sqlSystemScanProfile + ")"
```

A tenant's own row that carries the flag then stays private to that tenant.
There is no allowlist for this rule.

## SQL in HTTP handlers

A handler should call a service, and the service a repository, so the tenant
predicate, validation, transactions and domain errors live in one place. Some
handlers still run SQL themselves. Two tests in this package keep that from
growing and keep it isolated while it is moved out:

- `TestHandlerSQLOnlyShrinks` counts, per file in
  `internal/infra/http/handler`, the calls that send a statement or open a
  transaction (`QueryContext`, `QueryRowContext`, `ExecContext`, `BeginTx`
  and their siblings) in files that import `database/sql` or another driver
  package. `handler_sql.txt` holds the baseline. A file that is not listed, or
  a count above its baseline, fails; a count below its baseline fails until
  the baseline is lowered, so the list only shrinks.
- `TestNoTenantlessHandlerStatements` runs the by-id check above over the
  handler SQL. Handlers get no allowlist and no platform-method exception.

Move one handler per pull request: the SQL goes into a repository in
`internal/infra/postgres` behind a domain interface, every method takes the
caller's tenant, and the handler maps `shared.ErrNotFound` to 404.
`attacker_profile_repository.go` is the worked example. A child table with
no `tenant_id` of its own reaches its rows only through its parent's tenant,
in the same statement (a join, `USING` or `EXISTS` on the parent), as in
`ctem_cycle_repository.go`.

## The table list

`tenant_tables.txt` is generated from the migrated schema.
`TestTenantTablesMatchSchema` runs on the Postgres CI tier and fails when it
drifts. To regenerate against a migrated scratch database whose name ends in
`_test`:

```bash
cd server
DATABASE_URL=postgres://…/openctem_test?sslmode=disable TENANTSQL_UPDATE=1 \
  GOWORK=off go test ./tools/lint/tenantsql -run TestTenantTablesMatchSchema
```

## Run it

```bash
cd server
GOWORK=off go test ./tools/lint/tenantsql/... -count=1
```

`tools/lint/getbyid` is the older, name-based sibling (it flags `GetByID`
methods without a `tenantID` parameter). This check looks at the SQL instead,
so it also covers `Update`, `Delete` and every other method name.
