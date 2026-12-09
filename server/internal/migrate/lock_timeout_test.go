package migrate

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// seen lists the lock_timeout values the fixture's migrations recorded.
func seen(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(), `SELECT setting FROM seen_settings ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

const recordSetting = `INSERT INTO seen_settings (setting) VALUES (current_setting('lock_timeout'));`

// Every migration file runs under the runner's lock_timeout, also after an
// earlier file changed it for the session.
func TestEveryFileRunsUnderTheStatementLockTimeout(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stmtlock")
	f := newFixture(t)
	f.add(2, "seen", `CREATE TABLE seen_settings (id bigserial PRIMARY KEY, setting text NOT NULL);`+recordSetting, `DROP TABLE seen_settings;`)
	f.add(3, "own_timeout", `SET lock_timeout = '1min';`+recordSetting, `SELECT 1;`)
	f.add(4, "after", recordSetting, `SELECT 1;`)
	r := f.runner(db)
	r.StatementLockTimeout = 1500 * time.Millisecond
	if _, err := r.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := seen(t, db)
	want := []string{"1500ms", "1min", "1500ms"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("lock_timeout per file = %v, want %v", got, want)
	}
}

func TestStatementLockTimeoutDefault(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stmtlockdef")
	f := newFixture(t)
	f.add(2, "seen", `CREATE TABLE seen_settings (id bigserial PRIMARY KEY, setting text NOT NULL);`+recordSetting, `DROP TABLE seen_settings;`)
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := seen(t, db); len(got) != 1 || got[0] != "10s" {
		t.Fatalf("default lock_timeout = %v, want [10s]", got)
	}
}

// holdLock keeps a lock on run_log in its own transaction until release.
func holdLock(t *testing.T, db *sql.DB, mode string) (release func()) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), `LOCK TABLE run_log IN `+mode+` MODE`); err != nil {
		t.Fatal(err)
	}
	done := false
	release = func() {
		if !done {
			done = true
			_ = tx.Rollback()
		}
	}
	t.Cleanup(release)
	return release
}

// A file that runs as one transaction and waits on a lock longer than the
// timeout fails fast, is tried again, and leaves the database clean (not
// dirty, not applied), so the next up runs it.
func TestLockTimeoutFailsFastAndLeavesTheDatabaseClean(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stmtlockto")
	f := newFixture(t)
	r := f.runner(db)
	ctx := context.Background()
	if _, err := r.Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.logged(2)
	release := holdLock(t, db, "ACCESS EXCLUSIVE")

	r = f.runner(db)
	r.StatementLockTimeout = 200 * time.Millisecond
	r.lockRetryWait = 10 * time.Millisecond
	start := time.Now()
	_, err := r.Up(ctx)
	var lockErr *LockTimeoutError
	if !errors.As(err, &lockErr) || lockErr.Attempts != lockAttempts {
		t.Fatalf("up under a held table lock: %v, want a LockTimeoutError after %d attempts", err, lockAttempts)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("up took %s: the lock timeout did not apply", took)
	}
	if _, dirty := tracker(t, db); dirty {
		t.Fatal("a file that applied nothing left the database dirty")
	}
	eq(t, "applied set", applied(t, db), []int64{1})

	release()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "run log", runLog(t, db), []int64{2})
	eq(t, "applied set", applied(t, db), []int64{1, 2})
}

// CREATE INDEX CONCURRENTLY runs without the timeout: it blocks no reads or
// writes while it waits for older transactions, and it has to wait for them.
func TestConcurrentIndexWaitsPastTheStatementLockTimeout(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stmtlockcic")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.add(2, "cic", `-- the only statement of its file
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_run_log_v ON run_log (v);`, `DROP INDEX CONCURRENTLY IF EXISTS idx_run_log_v;`)
	release := holdLock(t, db, "SHARE ROW EXCLUSIVE")
	time.AfterFunc(time.Second, release)

	r := f.runner(db)
	r.StatementLockTimeout = 200 * time.Millisecond
	if _, err := r.Up(ctx); err != nil {
		t.Fatalf("a concurrent index build hit the statement lock timeout: %v", err)
	}
	var valid bool
	if err := db.QueryRowContext(ctx, `SELECT indisvalid FROM pg_index WHERE indexrelid = 'idx_run_log_v'::regclass`).Scan(&valid); err != nil || !valid {
		t.Fatalf("index valid = %v, %v", valid, err)
	}
}

// A file that commits on its own may have applied part of itself: a lock
// timeout there is a plain failure and leaves the database dirty.
func TestLockTimeoutInAFileThatCommitsStaysDirty(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stmtlocknonatomic")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.add(2, "commits", `CREATE TABLE side (id int);
COMMIT;
INSERT INTO run_log (v) VALUES (2);`, `DROP TABLE side;`)
	holdLock(t, db, "ACCESS EXCLUSIVE")
	r := f.runner(db)
	r.StatementLockTimeout = 200 * time.Millisecond
	_, err := r.Up(ctx)
	var lockErr *LockTimeoutError
	if err == nil || errors.As(err, &lockErr) {
		t.Fatalf("up: %v, want a plain failure", err)
	}
	if v, dirty := tracker(t, db); !dirty || v != 2 {
		t.Fatalf("tracker = %d dirty=%v, want 2 dirty", v, dirty)
	}
}
