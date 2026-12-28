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
// concurrently. Such a file can leave nothing behind but its unfinished index,
// so it can always run again.
var indexBuildRe = regexp.MustCompile(`(?is)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY\s+` +
	`(?:IF\s+NOT\s+EXISTS\s+)?("[^".]+"|[a-z_][a-z0-9_$]*)\s+ON\s[^;]*;?\s*$`)

// indexBuilt names the index code builds, "" when code is anything else.
func indexBuilt(code string) string {
	m := indexBuildRe.FindStringSubmatch(code)
	if m == nil {
		return ""
	}
	if name, quoted := strings.CutPrefix(m[1], `"`); quoted {
		return strings.TrimSuffix(name, `"`)
	}
	return strings.ToLower(m[1])
}

// indexBuiltBy is indexBuilt of the up file of a version, "" when it is not
// shipped or cannot be read.
func indexBuiltBy(migs []Migration, version int64) string {
	for _, m := range migs {
		if m.Version != version {
			continue
		}
		body, err := os.ReadFile(m.UpPath)
		if err != nil {
			return ""
		}
		return indexBuilt(stripLineComments(string(body)))
	}
	return ""
}

// IndexBuildError: a migration that only builds an index did not finish it.
// Nothing else of the file can be left, so the next up runs it again.
type IndexBuildError struct {
	Stem, Index string
	Reason      string // a sentence for the operator, without any row's values
	Err         error  // nil when the runner stopped before the file
}

func (e *IndexBuildError) Error() string {
	return fmt.Sprintf("migration %s did not build the index %s: %s. Then run up again: it starts this migration over",
		e.Stem, e.Index, e.Reason)
}

func (e *IndexBuildError) Unwrap() error { return e.Err }

// indexState is what the database says about one index.
type indexState struct {
	valid      bool
	table      string
	columns    string
	constraint string // the constraint it backs, "" for none
	building   bool   // another session builds an index on its table
}

// otherBuildSQL: another session builds an index on the table i.indrelid. A
// role that may not see that session's table gets NULL, which counts.
const otherBuildSQL = `EXISTS (SELECT 1 FROM pg_stat_progress_create_index p
	WHERE p.datname = current_database() AND p.pid <> pg_backend_pid() AND (p.relid = i.indrelid OR p.relid IS NULL))`

// readIndex reads one index of a schema; ok is false when there is none.
func readIndex(ctx context.Context, q queryer, schema, name string) (st indexState, ok bool, err error) {
	err = q.QueryRowContext(ctx, `
		SELECT i.indisvalid, i.indrelid::regclass::text,
		       (SELECT string_agg(pg_get_indexdef(i.indexrelid, k, true), ', ' ORDER BY k)
		          FROM generate_series(1, i.indnkeyatts) k),
		       COALESCE((SELECT min(conname) FROM pg_constraint WHERE conindid = i.indexrelid), ''),
		       `+otherBuildSQL+`
		FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relname = $2`, schema, name).
		Scan(&st.valid, &st.table, &st.columns, &st.constraint, &st.building)
	if errors.Is(err, sql.ErrNoRows) {
		return st, false, nil
	}
	if err != nil {
		return st, false, fmt.Errorf("read the index %s: %w", name, err)
	}
	return st, true, nil
}

// dropUnfinished drops the index a migration is about to build when an earlier
// build left it unfinished. It never drops a valid index, one that backs a
// constraint, or any while another session builds an index on the table: the
// drop would wait for that session's end.
func (r *Runner) dropUnfinished(ctx context.Context, conn *sql.Conn, t tables, stem, index string) error {
	st, ok, err := readIndex(ctx, conn, t.schema, index)
	if err != nil {
		return &IndexBuildError{Stem: stem, Index: index, Err: err, Reason: err.Error() + ". Correct the cause"}
	}
	if !ok || st.valid {
		return nil
	}
	stop := func(reason string) error { return &IndexBuildError{Stem: stem, Index: index, Reason: reason} }
	switch {
	case st.constraint != "":
		return stop(fmt.Sprintf("an unfinished index of that name backs the constraint %s of the table %s, so it was not dropped. "+
			"Repair or drop that constraint", st.constraint, st.table))
	case st.building:
		return stop(fmt.Sprintf("another session is building an index on the table %s right now. Wait until it has ended "+
			"(pg_stat_progress_create_index shows it)", st.table))
	}
	r.logf("%s: dropping the index %s, which an earlier build left unfinished", stem, index)
	if _, err := conn.ExecContext(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+
		pq.QuoteIdentifier(t.schema)+"."+pq.QuoteIdentifier(index)); err != nil {
		return &IndexBuildError{Stem: stem, Index: index, Err: err,
			Reason: "an earlier build left it unfinished and it could not be dropped: " + err.Error() + ". Correct the cause"}
	}
	return nil
}

// indexBuildResult judges a finished statement: no error and a valid index, or
// an IndexBuildError that says what to do.
func indexBuildResult(ctx context.Context, conn *sql.Conn, t tables, stem, index string, buildErr error) error {
	// Not the run's context: the reason is worth reading after a cancel too.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	st, ok, err := readIndex(rctx, conn, t.schema, index)
	if buildErr == nil {
		if err != nil || (ok && st.valid) {
			return err
		}
		if !ok {
			return nil // the file's table is in another schema: nothing to judge
		}
		return &IndexBuildError{Stem: stem, Index: index, Reason: "it exists on the table " + st.table + " but is not finished. " +
			"Check whether another session builds it"}
	}
	var pqErr *pq.Error
	if errors.As(buildErr, &pqErr) && string(pqErr.Code) == uniqueViolation && ok {
		// The error's detail holds the values; it is not repeated.
		return &IndexBuildError{Stem: stem, Index: index, Err: buildErr, Reason: fmt.Sprintf(
			"the table %s has rows with the same (%s). Remove the duplicates", st.table, st.columns)}
	}
	return &IndexBuildError{Stem: stem, Index: index, Err: buildErr, Reason: buildErr.Error() + ". Correct the cause"}
}

const uniqueViolation = "23505"

// resumeIndexBuild clears the dirty flag when the migration that was cut off
// only builds an index: running it again repairs it, so nobody has to check
// the database first. A down file cut off midway keeps the flag (its version
// is still recorded as applied).
func (r *Runner) resumeIndexBuild(ctx context.Context, conn *sql.Conn, t tables) error {
	st, err := readState(ctx, conn, t)
	if err != nil {
		return err
	}
	index := st.cutOffIndexBuild(r.Migrations)
	if index == "" {
		return nil
	}
	r.logf("migration %d was cut off while it built the index %s: starting it over", st.Tracker, index)
	return setClean(ctx, conn, t)
}

// cutOffIndexBuild names the index of the migration that left the database
// dirty when that is all the migration does.
func (st dbState) cutOffIndexBuild(migs []Migration) string {
	if !st.Dirty || len(st.Applied) == 0 || st.Applied[st.Tracker] {
		return ""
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
