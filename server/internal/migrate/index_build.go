package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/lib/pq"
)

// CREATE INDEX CONCURRENTLY commits in steps. A build that is cut off, or that
// meets duplicates, leaves its index behind marked invalid: nothing reads it,
// every write still pays for it, and CREATE INDEX ... IF NOT EXISTS takes it
// for the finished one. So a migration that builds an index this way first
// drops an unfinished one of its name, and is done only when the index is
// valid.

// indexBuildRe is a file whose only statement builds a named index
// concurrently. Such a file can leave nothing behind but its index, so it can
// always run again.
var indexBuildRe = regexp.MustCompile(`(?is)^\s*(CREATE\s+(?:UNIQUE\s+)?INDEX\s+)CONCURRENTLY\s+` +
	`(?:IF\s+NOT\s+EXISTS\s+)?(` + sqlName + `)(\s+ON\s+(?:ONLY\s+)?)(` + sqlName + `(?:\s*\.\s*` + sqlName + `)?)([\s(][^;]*);?\s*$`)

const sqlName = `(?:"[^".]+"|[a-z_][a-z0-9_$]*)`

// indexBuild is the statement of such a file, in parts.
type indexBuild struct {
	name   string // of the index, unquoted; "" when the file is anything else
	table  string // as written
	create string // CREATE [UNIQUE] INDEX
	on     string // ON [ONLY]
	rest   string // what follows the table
}

// parseIndexBuild reads the build of a file (without its line comments).
func parseIndexBuild(code string) indexBuild {
	m := indexBuildRe.FindStringSubmatch(code)
	if m == nil {
		return indexBuild{}
	}
	name := strings.ToLower(m[2])
	if q, quoted := strings.CutPrefix(m[2], `"`); quoted {
		name = strings.TrimSuffix(q, `"`)
	}
	return indexBuild{name: name, create: m[1], on: m[3], table: m[4], rest: m[5]}
}

// indexBuiltBy is the build of the up file of a version, empty when it is not
// shipped, cannot be read or does something else.
func indexBuiltBy(migs []Migration, version int64) (Migration, indexBuild) {
	for _, m := range migs {
		if m.Version != version {
			continue
		}
		body, err := os.ReadFile(m.UpPath)
		if err != nil {
			return m, indexBuild{}
		}
		return m, parseIndexBuild(stripLineComments(string(body)))
	}
	return Migration{}, indexBuild{}
}

// IndexBuildError: a migration that only builds an index did not finish it.
// Nothing else of the file can be left, so the next up runs it again.
type IndexBuildError struct {
	Stem, Index string
	Reason      string // a sentence for the operator, without any row's values
	Err         error  // nil when the runner stopped before the file
}

func (e *IndexBuildError) Error() string {
	return fmt.Sprintf("migration %s did not build the index %s: %s. Then run up again",
		e.Stem, e.Index, e.Reason)
}

func (e *IndexBuildError) Unwrap() error { return e.Err }

// indexState is what the database says about one index.
type indexState struct {
	oid        int64
	schema     string
	valid      bool
	ours       bool // it is on the table the migration names
	table      string
	columns    string
	constraint string // the constraint it backs, "" for none
	building   bool   // another session builds an index on its table
}

// otherBuildSQL: another session builds an index on the table i.indrelid. A
// role that may not see that session's table gets NULL, which counts.
const otherBuildSQL = `EXISTS (SELECT 1 FROM pg_stat_progress_create_index p
	WHERE p.datname = current_database() AND p.pid <> pg_backend_pid() AND (p.relid = i.indrelid OR p.relid IS NULL))`

// readIndex reads the index a build is about: the one of its name in the
// schema of its table (where PostgreSQL puts an index), or in schema when there
// is no such table. ok is false when there is none.
func readIndex(ctx context.Context, q queryer, schema string, b indexBuild) (st indexState, ok bool, err error) {
	err = q.QueryRowContext(ctx, `
		SELECT i.indexrelid::bigint, n.nspname, i.indisvalid, COALESCE(i.indrelid = to_regclass($3), false), i.indrelid::regclass::text,
		       (SELECT string_agg(pg_get_indexdef(i.indexrelid, k, true), ', ' ORDER BY k)
		          FROM generate_series(1, i.indnkeyatts) k),
		       COALESCE((SELECT min(conname) FROM pg_constraint WHERE conindid = i.indexrelid), ''),
		       `+otherBuildSQL+`
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relname = $2 AND n.oid = COALESCE((SELECT relnamespace FROM pg_class WHERE oid = to_regclass($3)),
		                                          (SELECT oid FROM pg_namespace WHERE nspname = $1))`, schema, b.name, b.table).
		Scan(&st.oid, &st.schema, &st.valid, &st.ours, &st.table, &st.columns, &st.constraint, &st.building)
	if errors.Is(err, sql.ErrNoRows) {
		return st, false, nil
	}
	if err != nil {
		return st, false, fmt.Errorf("read the index %s: %w", b.name, err)
	}
	return st, true, nil
}

// notOurs says why the runner leaves an index of the migration's name alone and
// what to do about it, "" when the index is the migration's to judge.
func (st indexState) notOurs() string {
	switch {
	case !st.ours:
		return fmt.Sprintf("the name is taken by an index on another table, %s, which was not touched. Rename or drop that index", st.table)
	case st.constraint != "" && st.valid:
		return fmt.Sprintf("an index of that name backs the constraint %s of the table %s and was not touched. "+
			"Rename or drop that constraint", st.constraint, st.table)
	case st.constraint != "":
		return fmt.Sprintf("an unfinished index of that name backs the constraint %s of the table %s, so it was not dropped. "+
			"Repair or drop that constraint", st.constraint, st.table)
	case !st.valid && st.building:
		return fmt.Sprintf("another session is building an index on the table %s right now. Wait until it has ended "+
			"(pg_stat_progress_create_index shows it)", st.table)
	}
	return ""
}

// dropUnfinished drops the index a migration is about to build when an earlier
// build left it unfinished. It never drops a valid index, one of another table,
// one that backs a constraint, or any while another session builds an index on
// the table: the drop would wait for that session's end.
func (r *Runner) dropUnfinished(ctx context.Context, conn *sql.Conn, t tables, stem string, b indexBuild) error {
	st, ok, err := readIndex(ctx, conn, t.schema, b)
	if err != nil {
		return &IndexBuildError{Stem: stem, Index: b.name, Err: err, Reason: err.Error() + ". Correct the cause"}
	}
	if !ok {
		return nil
	}
	if st.valid && st.ours {
		// IF NOT EXISTS would take it by its name alone.
		return finishedIndexProblem(ctx, conn, stem, b, st)
	}
	if why := st.notOurs(); why != "" {
		return &IndexBuildError{Stem: stem, Index: b.name, Reason: why}
	}
	r.logf("%s: dropping the index %s, which an earlier build left unfinished", stem, b.name)
	if _, err := conn.ExecContext(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+
		pq.QuoteIdentifier(st.schema)+"."+pq.QuoteIdentifier(b.name)); err != nil {
		return &IndexBuildError{Stem: stem, Index: b.name, Err: err,
			Reason: "an earlier build left it unfinished and it could not be dropped: " + err.Error() + ". Correct the cause"}
	}
	return nil
}

// indexBuildResult judges a finished statement: no error and a valid index, or
// an IndexBuildError that says what to do.
func indexBuildResult(ctx context.Context, conn *sql.Conn, t tables, stem string, b indexBuild, buildErr error) error {
	// Not the run's context: the reason is worth reading after a cancel too.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	st, ok, err := readIndex(rctx, conn, t.schema, b)
	if buildErr == nil {
		if err != nil || (ok && st.valid) {
			return err
		}
		if !ok {
			// IF NOT EXISTS passes over anything of that name.
			return &IndexBuildError{Stem: stem, Index: b.name, Reason: "the name is taken by something that is no index. Rename it"}
		}
		return &IndexBuildError{Stem: stem, Index: b.name, Reason: "it exists on the table " + st.table + " but is not finished. " +
			"Check whether another session builds it"}
	}
	var pqErr *pq.Error
	if errors.As(buildErr, &pqErr) {
		switch string(pqErr.Code) {
		case uniqueViolation:
			if ok {
				// The error's detail holds the values; it is not repeated.
				return &IndexBuildError{Stem: stem, Index: b.name, Err: buildErr, Reason: fmt.Sprintf(
					"the table %s has rows with the same (%s). Remove the duplicates", st.table, st.columns)}
			}
		case duplicateTable:
			return &IndexBuildError{Stem: stem, Index: b.name, Err: buildErr, Reason: nameTaken(stem, st, ok)}
		}
	}
	return &IndexBuildError{Stem: stem, Index: b.name, Err: buildErr, Reason: buildErr.Error() + ". Correct the cause"}
}

// nameTaken says what to do when something of the index's name was there before
// the build, outside of a resumed one. An index with another definition was
// refused before the build (dropUnfinished).
func nameTaken(stem string, st indexState, ok bool) string {
	if !ok {
		return "the name is taken by something that is no index. Rename it"
	}
	version, _, _ := strings.Cut(stem, "_")
	return fmt.Sprintf("the table %s already has a finished index of that name with the same definition. "+
		"Record the migration with `openctem-migrate force %s`", st.table, version)
}

const duplicateTable = "42P07" // also for an index

const uniqueViolation = "23505"

// resumeIndexBuild settles a migration that was cut off while it built its
// index: only that leaves the database dirty at a version whose file builds an
// index and that is not recorded as applied. PostgreSQL goes on with a build
// whose client is gone, so the index may be finished by now:
//
//   - it is valid and what the migration builds: the migration is recorded as
//     applied. The index is kept, not built again: that would leave the table
//     without it for the length of a build, and nothing would be better after it;
//   - it is unfinished or missing: the mark is cleared and the file runs again;
//   - it is anything else (another definition or table, a constraint's index) or
//     still being built: the run stops and says what to do. The mark stays, so
//     that the next up looks again.
//
// A down file cut off midway keeps the mark (its version is still recorded as
// applied).
func (r *Runner) resumeIndexBuild(ctx context.Context, conn *sql.Conn, t tables) error {
	st, err := readState(ctx, conn, t)
	if err != nil {
		return err
	}
	m, b := st.cutOffIndexBuild(r.Migrations)
	if b.name == "" {
		return nil
	}
	stop := func(reason string, err error) error {
		return &IndexBuildError{Stem: m.Stem(), Index: b.name, Reason: reason, Err: err}
	}
	ix, ok, err := readIndex(ctx, conn, t.schema, b)
	if err != nil {
		return stop(err.Error()+". Correct the cause", err)
	}
	if ok {
		if why := ix.notOurs(); why != "" {
			return stop(why, nil)
		}
	}
	if !ok || !ix.valid {
		r.logf("migration %d was cut off while it built the index %s: starting it over", st.Tracker, b.name)
		return setClean(ctx, conn, t)
	}
	if err := finishedIndexProblem(ctx, conn, m.Stem(), b, ix); err != nil {
		return err
	}
	r.logf("migration %d was cut off while it built the index %s, and PostgreSQL finished it: recording the migration as applied",
		st.Tracker, b.name)
	return inTx(ctx, conn, func(tx *sql.Tx) error {
		if err := record(ctx, tx, t, []Migration{m}); err != nil {
			return err
		}
		return setTracker(ctx, tx, t, 0, false)
	})
}

// finishedIndexProblem is nil when a valid index is the one the build would
// make, and otherwise an IndexBuildError.
func finishedIndexProblem(ctx context.Context, conn *sql.Conn, stem string, b indexBuild, st indexState) error {
	same, err := sameIndex(ctx, conn, b, st)
	switch {
	case err != nil:
		return &IndexBuildError{Stem: stem, Index: b.name, Err: err, Reason: "a finished index of that name is there, but it could " +
			"not be compared with the one this migration builds: " + err.Error() + ". Correct the cause"}
	case !same:
		return &IndexBuildError{Stem: stem, Index: b.name, Reason: fmt.Sprintf(
			"the table %s has another index of that name, which was not touched. Rename or drop it", st.table)}
	}
	return nil
}

// sameIndex reports whether an index is what a build would make. PostgreSQL
// decides it: the statement builds its index on an empty copy of the table, in
// a transaction that is rolled back, and the two definitions are compared.
func sameIndex(ctx context.Context, conn *sql.Conn, b indexBuild, st indexState) (bool, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	like := pq.QuoteIdentifier(st.schema) + ".openctem_index_check"
	for _, q := range []string{
		fmt.Sprintf("SET LOCAL lock_timeout = %d", DefaultStatementLockTimeout.Milliseconds()),
		"CREATE TABLE " + like + " (LIKE " + b.table + ")",
		// The parts are the migration file's own, which up runs anyway.
		b.create + "openctem_index_check_idx" + b.on + like + b.rest,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return false, err
		}
	}
	var is, want string
	if err := tx.QueryRowContext(ctx, `SELECT pg_get_indexdef($1::bigint::oid), pg_get_indexdef(to_regclass($2)::oid)`,
		st.oid, like+"_idx").Scan(&is, &want); err != nil {
		return false, err
	}
	return indexShape(is) == indexShape(want), nil
}

// indexShape is an index definition without the names of the index and table.
func indexShape(def string) string {
	kind := "INDEX"
	if strings.HasPrefix(def, "CREATE UNIQUE ") {
		kind = "UNIQUE INDEX"
	}
	_, shape, _ := strings.Cut(def, " USING ")
	return kind + " " + shape
}

// cutOffIndexBuild is the migration that left the database dirty and its index
// build, when that is all the migration does.
func (st dbState) cutOffIndexBuild(migs []Migration) (Migration, indexBuild) {
	if !st.Dirty || len(st.Applied) == 0 || st.Applied[st.Tracker] {
		return Migration{}, indexBuild{}
	}
	return indexBuiltBy(migs, st.Tracker)
}

// UnfinishedIndex is an index of the current schema that a build left invalid.
type UnfinishedIndex struct {
	Name, Table string
	Repair      string // the statement that repairs it
}

// UnfinishedIndexes lists them by name, without those of a table on which a
// build is running now.
func UnfinishedIndexes(ctx context.Context, q queryer) ([]UnfinishedIndex, error) {
	return unfinishedIn(ctx, q, "")
}

func unfinishedIn(ctx context.Context, q queryer, schema string) ([]UnfinishedIndex, error) {
	// REINDEX CONCURRENTLY leaves its copy as name_ccnew or name_ccold beside
	// the index itself: that one is dropped, not built.
	rows, err := q.QueryContext(ctx, `
		SELECT c.relname, i.indrelid::regclass::text,
		       CASE WHEN c.relname ~ '_cc(new|old)[0-9]*$' THEN 'DROP INDEX CONCURRENTLY ' ELSE 'REINDEX INDEX CONCURRENTLY ' END
		         || format('%I.%I', n.nspname, c.relname)
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid AND c.relkind = 'i'
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE NOT i.indisvalid AND n.nspname = COALESCE(NULLIF($1, ''), current_schema()) AND NOT `+otherBuildSQL+`
		ORDER BY c.relname`, schema)
	if err != nil {
		return nil, fmt.Errorf("look for unfinished indexes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []UnfinishedIndex
	for rows.Next() {
		var x UnfinishedIndex
		if err := rows.Scan(&x.Name, &x.Table, &x.Repair); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// warnUnfinished names the unfinished indexes that no migration will repair:
// their migrations are recorded as applied. The upgrade itself is done, so
// neither they nor a failed look fail it.
func (r *Runner) warnUnfinished(ctx context.Context, conn *sql.Conn, t tables) {
	found, err := unfinishedIn(ctx, conn, t.schema)
	if err != nil {
		r.logf("warning: %v", err)
		return
	}
	for _, x := range found {
		r.logf("warning: the index %s on the table %s is not finished: no query uses it. Repair it when the table is less busy: %s",
			x.Name, x.Table, x.Repair)
	}
}
