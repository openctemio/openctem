# nullscan: no nullable column scanned into a type that cannot hold NULL

A repository read such as

```go
var description string
row.Scan(&id, &description) // SELECT id, description FROM scan_profiles
```

fails with `converting NULL to string is unsupported` as soon as one row has
NULL in `description`. On a list that is a 500 for the whole tenant. In a
background job (a scheduler, a reaper) it stops the job for every tenant.
Such rows come from older releases, restores, imports, manual fixes and other
writers than the API, so a reader must not assume only the API writes them.

## What the check does

`TestNoNewNullableScans` loads `internal/infra/postgres` with types and:

1. folds the SQL each function sends to the driver (the evaluator of
   `tools/lint/tenantsql`);
2. pairs each `Scan` call (`x.Scan(...)`, or a call through a
   `func(...any) error` value) with the SELECT statements of its function
   whose select list has as many items. A scan helper, meaning a function that
   scans but builds no SQL itself, such as `scanExclusion(row)`, is paired with
   every caller's statements;
3. flags a select item that is a plain column reference (`col`, `t.col`,
   `t.col::type`, with or without an alias) when the column is in
   `nullable_columns.txt`, or its table is on the outer side of a
   LEFT/RIGHT/FULL JOIN, and the destination's Go type cannot hold NULL
   (string, bool, a number, `time.Time` or a named type over one of them; a
   pointer, `sql.Null*`, `[]byte` and any `sql.Scanner` can).

A column that the statement's WHERE (a plain AND chain) restricts with
`IS NOT NULL` or a comparison is not flagged.

`TestNullableColumnsMatchSchema` keeps `nullable_columns.txt` equal to the
migrated schema (Postgres tier). After a migration changes nullability:

```sh
NULLSCAN_UPDATE=1 go test ./tools/lint/nullscan -run TestNullableColumnsMatchSchema
```

## Fixing a finding

- Scan with `scanNullAsZero(rows, &a, &b, ...)` (or
  `scanNullAsZero(scanFunc(scan), ...)` in a helper that receives
  `rows.Scan`): a NULL leaves the zero value, the same as a COALESCE to the
  empty string, 0 or false;
- or select `COALESCE(col, <default>)` when the zero value is wrong for the
  reader;
- or scan into a pointer or `sql.Null*` when NULL means something;
- or make the column `NOT NULL` in a migration (backfill first) and regenerate
  `nullable_columns.txt`.

`baseline.txt` lists accepted findings and only shrinks. It is empty.

## Limits

The check is syntactic about SQL. It does not see `SELECT *`, select lists
assembled at run time from values it cannot fold, or expressions other than a
plain column reference (`COALESCE`, `CASE`, function calls), and it skips
`INSERT/UPDATE ... RETURNING`. It catches the common shape, the one this code
base had 125 call sites of.
