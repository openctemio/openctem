package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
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

// The END; of a DO block or a PL/pgSQL function ends no transaction: such a
// file runs as one transaction, so a busy table must leave the database clean.
// A database left dirty stops the upgrade and keeps every server from starting.
func TestLockTimeoutInAFileWithADoBlockLeavesTheDatabaseClean(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stmtlockdoblock")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.add(2, "doblock", `CREATE TABLE side (id int);
DO $$
BEGIN
    INSERT INTO run_log (v) VALUES (2);
END;
$$;`, `DROP TABLE side;`)
	release := holdLock(t, db, "ACCESS EXCLUSIVE")

	r := f.runner(db)
	r.StatementLockTimeout = 200 * time.Millisecond
	r.lockRetryWait = 10 * time.Millisecond
	_, err := r.Up(ctx)
	var lockErr *LockTimeoutError
	if !errors.As(err, &lockErr) || lockErr.Attempts != lockAttempts {
		t.Errorf("up under a held table lock: %v, want a LockTimeoutError after %d attempts", err, lockAttempts)
	}
	if v, dirty := tracker(t, db); dirty {
		t.Fatalf("a file that applied nothing left the database dirty at %d", v)
	}

	release()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2})
}

// A table that is busy for a while is tried again, and the file then runs.
func TestABusyTableIsTriedAgain(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_busyretry")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.add(2, "alter", alterWithDoBlock, `ALTER TABLE run_log DROP COLUMN note;`)
	// A reader, as in the reported case: it blocks the ALTER TABLE only.
	release := holdLock(t, db, "ACCESS SHARE")

	r := f.runner(db)
	r.StatementLockTimeout = 200 * time.Millisecond
	r.lockRetryWait = 10 * time.Millisecond
	var lines []string
	r.Logf = func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		lines = append(lines, line)
		if strings.Contains(line, "trying again") {
			release()
		}
	}
	if _, err := r.Up(ctx); err != nil {
		t.Fatalf("up over a table that was busy once: %v", err)
	}
	if log := strings.Join(lines, "\n"); !strings.Contains(log, "for the table run_log, held by session") || !strings.Contains(log, "attempt 2,") {
		t.Errorf("the log does not say what blocked the file and that it is tried again:\n%s", log)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2})
	eq(t, "run log", runLog(t, db), []int64{2})
}

const alterWithDoBlock = `ALTER TABLE run_log ADD COLUMN note text;
DO $body$
BEGIN
    INSERT INTO run_log (v, note) VALUES (2, 'COMMIT;');
END;
$body$;`

// Busy for every try: the message says what blocked and what to do.
func TestABusyTableIsNamed(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_busynamed")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.add(2, "alter", alterWithDoBlock, `ALTER TABLE run_log DROP COLUMN note;`)
	release := holdLock(t, db, "ACCESS SHARE")
	var holder int
	if err := db.QueryRowContext(ctx, `SELECT pid FROM pg_locks WHERE relation = 'run_log'::regclass`).Scan(&holder); err != nil {
		t.Fatal(err)
	}

	r := f.runner(db)
	r.StatementLockTimeout = 200 * time.Millisecond
	r.lockRetryWait = 10 * time.Millisecond
	_, err := r.Up(ctx)
	var lockErr *LockTimeoutError
	if !errors.As(err, &lockErr) || lockErr.Attempts != lockAttempts {
		t.Fatalf("up: %v, want a LockTimeoutError after %d attempts", err, lockAttempts)
	}
	for _, want := range []string{"the table run_log, held by session " + strconv.Itoa(holder), "idle in transaction, in a transaction since 20",
		"after 3 tries", "not dirty", "pg_terminate_backend", "run up again", "-busy-table-wait"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message does not say %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "LOCK TABLE") {
		t.Errorf("the message repeats a query, which may hold values: %v", err)
	}
	if _, dirty := tracker(t, db); dirty {
		t.Fatal("a file that applied nothing left the database dirty")
	}
	release()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2})
}

// Stopped while it waits for the next try: the last try was rolled back.
func TestStoppedBetweenTwoTriesLeavesTheDatabaseClean(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_busystopped")
	f := newFixture(t)
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.add(2, "alter", alterWithDoBlock, `SELECT 1;`)
	holdLock(t, db, "ACCESS SHARE")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := f.runner(db)
	r.StatementLockTimeout = 100 * time.Millisecond
	r.lockRetryWait = time.Minute
	r.Logf = func(format string, _ ...any) {
		if strings.Contains(format, "trying again") {
			cancel()
		}
	}
	if _, err := r.Up(ctx); err == nil {
		t.Fatal("up succeeded")
	}
	if _, dirty := tracker(t, db); dirty {
		t.Fatal("dirty although every try was rolled back")
	}
}

// Any error PostgreSQL gives a file that runs as one transaction rolls all of
// it back: the database stays clean, up runs the corrected file.
func TestARefusedFileInOneTransactionLeavesTheDatabaseClean(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_rolledback")
	f := newFixture(t)
	f.add(2, "broken", `INSERT INTO run_log (v) VALUES (2); SELECT * FROM no_such_table;`,
		`INSERT INTO run_log (v) VALUES (-2); SELECT * FROM no_such_table;`)
	ctx := context.Background()
	_, err := f.runner(db).Up(ctx)
	var back *RolledBackError
	if !errors.As(err, &back) || !strings.Contains(err.Error(), "no_such_table") {
		t.Fatalf("up: %v, want a RolledBackError with the cause", err)
	}
	if v, dirty := tracker(t, db); dirty || v != Fence {
		t.Fatalf("tracker = %d dirty=%v, want the fence", v, dirty)
	}
	eq(t, "run log", runLog(t, db), []int64{})
	eq(t, "applied set", applied(t, db), []int64{1})

	up := `INSERT INTO run_log (v) VALUES (2);`
	f.add(2, "broken", up, `INSERT INTO run_log (v) VALUES (-2); SELECT * FROM no_such_table;`)
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	// The same for a down file: its migration stays recorded as applied.
	if _, err := f.runner(db).Down(ctx, 1); !errors.As(err, &back) {
		t.Fatalf("down: %v, want a RolledBackError", err)
	}
	if _, dirty := tracker(t, db); dirty {
		t.Fatal("a down file that changed nothing left the database dirty")
	}
	eq(t, "run log", runLog(t, db), []int64{2})
	eq(t, "applied set", applied(t, db), []int64{1, 2})
}

// A busy table is waited for as long as asked, however many tries that takes.
func TestABusyTableIsWaitedForUntilTheTimeIsUp(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_busylong")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	f.add(2, "alter", alterWithDoBlock, `SELECT 1;`)
	release := holdLock(t, db, "ACCESS SHARE")
	time.AfterFunc(1500*time.Millisecond, release)
	r := f.runner(db)
	r.StatementLockTimeout = 100 * time.Millisecond
	r.lockRetryWait = 50 * time.Millisecond
	r.BusyTableWait = 30 * time.Second
	if _, err := r.Up(ctx); err != nil {
		t.Fatalf("up over a table that was busy for more than %d tries: %v", lockAttempts, err)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2})
}

// The defaults outlast the longest time limit of the server's own statements
// (15 minutes: a stopped server leaves its statement running), and leave a server that still
// runs at least half of the time to use the table.
func TestTheDefaultWaitOutlastsAReport(t *testing.T) {
	r := &Runner{}
	waited, tries := time.Duration(0), 0
	for {
		tries++
		waited += r.statementLockTimeout()
		pause := r.pause(tries)
		if tries >= lockAttempts && waited+pause >= r.busyTableWait() {
			break
		}
		waited += pause
	}
	if waited <= 15*time.Minute || waited > DefaultBusyTableWait+DefaultStatementLockTimeout {
		t.Errorf("%d tries wait %s in all, want between 15 minutes and %s", tries, waited, DefaultBusyTableWait)
	}
	if r.pause(20) < DefaultStatementLockTimeout || r.pause(1) != time.Second {
		t.Errorf("pauses from %s to %s", r.pause(1), r.pause(20))
	}
}

// Stopped (Ctrl-C, compose down) while it waits for the table: PostgreSQL says
// that the transaction was aborted, so the server of before can start again.
func TestStoppedDuringATryLeavesTheDatabaseClean(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_busycancel")
	db.SetMaxOpenConns(3) // as many as openctem-migrate has, and the holder
	f := newFixture(t)
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.add(2, "alter", alterWithDoBlock, `SELECT 1;`)
	release := holdLock(t, db, "ACCESS SHARE")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := f.runner(db)
	r.StatementLockTimeout = 5 * time.Second
	r.Logf = func(format string, _ ...any) {
		if strings.Contains(format, "waits for") {
			cancel()
		}
	}
	_, err := r.Up(ctx)
	var back *RolledBackError
	if !errors.As(err, &back) {
		t.Fatalf("up: %v, want a RolledBackError", err)
	}
	if v, dirty := tracker(t, db); dirty || v != Fence {
		t.Fatalf("tracker = %d dirty=%v, want the fence", v, dirty)
	}
	release()
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2})
}

// Stopped before the watcher has looked once, so its transaction was not seen:
// PostgreSQL answered that it canceled the statement, and the file is one
// transaction, so nothing of it is there.
func TestStoppedBeforeTheTransactionWasSeenLeavesTheDatabaseClean(t *testing.T) {
	for _, c := range []struct{ name, body string }{
		{"waiting for its first table", alterWithDoBlock},
		{"after its first write", `CREATE TABLE before_it (id int); ` + alterWithDoBlock},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := testdb.EmptyDatabase(t, "migrate_stopearly")
			f := newFixture(t)
			if _, err := f.runner(db).Up(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.add(2, "alter", c.body, `SELECT 1;`)
			release := holdLock(t, db, "ACCESS SHARE")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := f.runner(db)
			r.StatementLockTimeout = 30 * time.Second // the watcher first looks after one second
			go cancelWhenWaiting(ctx, db, cancel)
			_, err := r.Up(ctx)
			var back *RolledBackError
			if !errors.As(err, &back) {
				t.Fatalf("up: %v, want a RolledBackError", err)
			}
			if v, dirty := tracker(t, db); dirty || v != Fence {
				t.Fatalf("tracker = %d dirty=%v, want the fence", v, dirty)
			}
			release()
			if _, err := f.runner(db).Up(context.Background()); err != nil {
				t.Fatal(err)
			}
			eq(t, "applied set", applied(t, db), []int64{1, 2})
		})
	}
}

// cancelWhenWaiting calls cancel as soon as a session of this database waits
// for a lock.
func cancelWhenWaiting(ctx context.Context, db *sql.DB, cancel func()) {
	for ctx.Err() == nil {
		var n int
		if db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n) == nil && n > 0 {
			cancel()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A file with its own COMMIT that is stopped keeps what it committed: the
// same answer of PostgreSQL proves nothing about it, and the mark stays.
func TestStoppedInAFileThatCommitsStaysDirty(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stopcommits")
	f := newFixture(t)
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.add(2, "commits", `BEGIN; CREATE TABLE first_half (id int); COMMIT; ALTER TABLE run_log ADD COLUMN x int;`, `SELECT 1;`)
	holdLock(t, db, "ACCESS SHARE")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := f.runner(db)
	r.StatementLockTimeout = 30 * time.Second
	go cancelWhenWaiting(ctx, db, cancel)
	if _, err := r.Up(ctx); err == nil || !strings.Contains(err.Error(), "does not run as one transaction") {
		t.Fatalf("up: %v, want the message for a file that commits in steps", err)
	}
	if v, dirty := tracker(t, db); !dirty || v != 2 {
		t.Fatalf("tracker = %d dirty=%v, want 2 dirty", v, dirty)
	}
}

// An index build that is stopped is not a rolled back file: a part of the
// index is there. The error says so, and the next up builds it again.
func TestStoppedIndexBuildKeepsItsOwnHandling(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_stopindex")
	f := newFixture(t)
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.add(2, "index", `CREATE INDEX CONCURRENTLY ix_run_log_v ON run_log (v);`, `DROP INDEX CONCURRENTLY ix_run_log_v;`)
	release := holdLock(t, db, "ROW EXCLUSIVE")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cancelWhenWaiting(ctx, db, cancel)
	_, err := f.runner(db).Up(ctx)
	var back *RolledBackError
	var build *IndexBuildError
	if errors.As(err, &back) || !errors.As(err, &build) {
		t.Fatalf("up: %v, want an IndexBuildError", err)
	}
	release()
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2})
	var valid bool
	if err := db.QueryRowContext(context.Background(), `SELECT indisvalid FROM pg_index WHERE indexrelid = 'ix_run_log_v'::regclass`).Scan(&valid); err != nil || !valid {
		t.Fatalf("index valid = %v, %v", valid, err)
	}
}

// The other half: a transaction PostgreSQL committed is never called undone,
// nor is one it no longer knows, nor the mark of another version touched.
func TestOnlyAnAbortedTransactionClearsTheMark(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_settle")
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	xid := func(end func(*sql.Tx) error) (id string) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.QueryRowContext(ctx, `SELECT pg_current_xact_id()::text`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if err := end(tx); err != nil {
			t.Fatal(err)
		}
		return id
	}
	committed, aborted := xid((*sql.Tx).Commit), xid((*sql.Tx).Rollback)
	for _, c := range []struct {
		name, xid string
		canceled  bool
		version   int64
		want      bool
	}{
		{"not seen", "", false, 2, false},
		{"committed", committed, false, 2, false},
		{"aborted, another version", aborted, false, 3, false},
		{"aborted", aborted, false, 2, true},
		{"canceled, another version", "", true, 3, false},
		{"canceled, not seen", "", true, 2, true},
	} {
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		tb := tablesIn("public")
		if err := markDirty(ctx, conn, tb, 2); err != nil {
			t.Fatal(err)
		}
		got := f.runner(db).clearIfAborted(ctx, conn, tb, c.version, c.xid, c.canceled)
		_ = conn.Close()
		if _, dirty := tracker(t, db); got != c.want || dirty == c.want {
			t.Errorf("%s: cleared %v, dirty %v, want cleared %v", c.name, got, dirty, c.want)
		}
	}
}

// watch reads the 64-bit id of the transaction the session has open.
func TestWatchReadsTheTransactionID(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_xid")
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var pid int
	var want, got string
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid(), pg_current_xact_id()::text`).Scan(&pid, &want); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, fullXidSQL, pid).Scan(&got); err != nil || got != want {
		t.Fatalf("transaction id %q (%v), want %q", got, err, want)
	}
}

// The snapshot only knows finished transactions: with another one open that took
// its id first, the id of the running file is above the snapshot's.
func TestWatchReadsAnIDAboveTheSnapshot(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_xidabove")
	ctx := context.Background()
	open := func() (pid int, id string) {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid(), pg_current_xact_id()::text`).Scan(&pid, &id); err != nil {
			t.Fatal(err)
		}
		return pid, id
	}
	open()
	pid, want := open()
	var got string
	if err := db.QueryRowContext(ctx, fullXidSQL, pid).Scan(&got); err != nil || got != want {
		t.Fatalf("transaction id %q (%v), want %q", got, err, want)
	}
}

// The low half wraps every 2^32 transactions.
func TestWidenXid(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_xidwiden")
	const epoch = int64(1) << 32
	for _, c := range []struct{ low, near, want int64 }{
		{900, 1000, 900},
		{1001, 1000, 1001},
		{1000, 1000, 1000},
		{900, 3*epoch + 1000, 3*epoch + 900},
		{1001, 3*epoch + 1000, 3*epoch + 1001},
		{epoch - 5, 3*epoch + 10, 3*epoch - 5}, // it started before the wrap
		{3, 3*epoch - 1, 3*epoch + 3},          // it started after the wrap, nothing finished since
	} {
		var got int64
		if err := db.QueryRowContext(context.Background(), `SELECT `+widenXidSQL+` FROM (SELECT $1::bigint AS low, $2::bigint AS near) x`,
			c.low, c.near).Scan(&got); err != nil || got != c.want {
			t.Errorf("low half %d near %d: %d (%v), want %d", c.low, c.near, got, err, c.want)
		}
	}
}

// A session that ends before its transaction was seen proves nothing: the
// commit may have happened. The mark stays, and the message says how to go on.
func TestALostSessionKeepsTheDirtyMark(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_lostsession")
	f := newFixture(t)
	f.add(2, "killed", `INSERT INTO run_log (v) VALUES (2); SELECT pg_terminate_backend(pg_backend_pid());`, `SELECT 1;`)
	_, err := f.runner(db).Up(context.Background())
	if err == nil {
		t.Fatal("up succeeded")
	}
	for _, want := range []string{"marked dirty at 2", "either all of it was applied or nothing", "openctem-migrate force 2", "openctem-migrate force -1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message does not say %q: %v", want, err)
		}
	}
	if v, dirty := tracker(t, db); !dirty || v != 2 {
		t.Fatalf("tracker = %d dirty=%v, want 2 dirty", v, dirty)
	}
}

// A DO block alone in its file commits in steps, although no statement of its
// own says so: a part of it stays, so the mark stays.
func TestADoBlockThatCommitsKeepsTheDirtyMark(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_docommits")
	f := newFixture(t)
	f.add(2, "batches", `DO $$
BEGIN
    INSERT INTO run_log (v) VALUES (2);
    COMMIT;
    PERFORM 1 / 0;
END;
$$;`, `SELECT 1;`)
	if _, err := f.runner(db).Up(context.Background()); err == nil || !strings.Contains(err.Error(), "DO with COMMIT") {
		t.Fatalf("up: %v, want a failure that names the COMMIT in the DO block", err)
	}
	eq(t, "run log", runLog(t, db), []int64{2})
	if v, dirty := tracker(t, db); !dirty || v != 2 {
		t.Fatalf("tracker = %d dirty=%v, want 2 dirty", v, dirty)
	}
}
