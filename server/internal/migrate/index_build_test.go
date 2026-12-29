package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

const buildUniq = `-- one per value
CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_things ON things (kind, label);`

// invalidate marks indexes unfinished the way a cut-off build leaves them.
const invalidate = `UPDATE pg_index SET indisvalid = false WHERE indexrelid = $1::text::regclass`

// things is a fixture whose migration 3 builds uq_things and 4 comes after it;
// the database is migrated up to 2.
func things(t *testing.T, name string) (*fixture, *sql.DB) {
	t.Helper()
	db := testdb.EmptyDatabase(t, name)
	f := newFixture(t)
	f.add(2, "things", `CREATE TABLE things (id bigserial PRIMARY KEY, kind text NOT NULL, label text NOT NULL);
		INSERT INTO things (kind, label) SELECT 'a', 'label-' || g FROM generate_series(1, 50) g;`, `DROP TABLE things;`)
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.add(3, "uq_things", buildUniq, `DROP INDEX CONCURRENTLY IF EXISTS uq_things;`)
	f.logged(4)
	return f, db
}

func execSQL(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// indexNow reads the oid and validity of an index; oid 0 means there is none.
func indexNow(t *testing.T, db *sql.DB, name string) (oid int64, valid bool) {
	t.Helper()
	err := db.QueryRowContext(context.Background(), `SELECT indexrelid::bigint, indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, name).Scan(&oid, &valid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	return oid, valid
}

// openWrite leaves a write to things in an open transaction: a concurrent
// build has to wait for it. The returned func ends it.
func openWrite(t *testing.T, db *sql.DB) (release func()) {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(context.Background(), `UPDATE things SET label = label WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	release = func() { _ = tx.Rollback() }
	t.Cleanup(release)
	return release
}

// awaitBuild waits until a session of this database builds an index and waits
// for others, and returns it.
func awaitBuild(t *testing.T, db *sql.DB) (pid int) {
	t.Helper()
	for range 200 {
		err := db.QueryRowContext(context.Background(), `SELECT pid FROM pg_stat_progress_create_index
			WHERE datname = current_database() AND phase LIKE 'waiting%'`).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no index build started")
	return 0
}

// cutOff runs up and ends its session while it builds uq_things.
func cutOff(t *testing.T, f *fixture, db *sql.DB) {
	t.Helper()
	release := openWrite(t, db)
	done := make(chan error, 1)
	r := f.runner(db)
	go func() {
		_, err := r.Up(context.Background())
		done <- err
	}()
	execSQL(t, db, `SELECT pg_terminate_backend($1)`, awaitBuild(t, db))
	if err := <-done; err == nil {
		t.Fatal("up succeeded although its session was ended")
	}
	release()
	if oid, valid := indexNow(t, db, "uq_things"); oid == 0 || valid {
		t.Fatalf("after the cut-off: oid %d valid %v, want an unfinished index", oid, valid)
	}
	if v, dirty := tracker(t, db); v != 3 || !dirty {
		t.Fatalf("after the cut-off: tracker %d dirty %v, want 3 dirty", v, dirty)
	}
}

func TestCutOffIndexBuildIsBuiltAgain(t *testing.T) {
	for _, c := range []struct {
		name  string
		force bool
	}{{"up again", false}, {"force and up", true}} {
		t.Run(c.name, func(t *testing.T) {
			f, db := things(t, "migrate_idx_cut")
			ctx := context.Background()
			// An unfinished index of the same name elsewhere is not ours.
			execSQL(t, db, `CREATE SCHEMA elsewhere; CREATE TABLE elsewhere.t (a int); CREATE INDEX uq_things ON elsewhere.t (a)`)
			execSQL(t, db, invalidate, "elsewhere.uq_things")
			other, _ := indexNow(t, db, "elsewhere.uq_things")
			cutOff(t, f, db)

			r := f.runner(db)
			if _, err := Inspect(ctx, db, r.Migrations, r.Takeover); !strings.Contains(fmt.Sprint(err), "up` again") {
				t.Errorf("status of a cut-off build: %v, want it to say run up again", err)
			}
			if c.force {
				if err := r.Force(ctx, -1); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.Up(ctx); err != nil {
				t.Fatal(err)
			}
			if oid, valid := indexNow(t, db, "uq_things"); oid == 0 || !valid {
				t.Errorf("uq_things: oid %d valid %v, want a valid index", oid, valid)
			}
			if oid, valid := indexNow(t, db, "elsewhere.uq_things"); oid != other || valid {
				t.Error("the index of the other schema was touched")
			}
			eq(t, "applied set", applied(t, db), []int64{1, 2, 3, 4})
		})
	}
}

func TestIndexBuildKeepsAValidIndex(t *testing.T) {
	f, db := things(t, "migrate_idx_valid")
	execSQL(t, db, `CREATE UNIQUE INDEX uq_things ON things (kind, label)`)
	before, _ := indexNow(t, db, "uq_things")
	if _, err := f.runner(db).Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if after, valid := indexNow(t, db, "uq_things"); after != before || !valid {
		t.Errorf("the valid index was replaced: oid %d, then %d", before, after)
	}
}

func TestUniqueIndexOverDuplicatesIsNamed(t *testing.T) {
	f, db := things(t, "migrate_idx_dup")
	ctx := context.Background()
	execSQL(t, db, `INSERT INTO things (kind, label) VALUES ('a', 'private-value'), ('a', 'private-value')`)
	for range 2 { // the second up meets the index the first one left
		_, err := f.runner(db).Up(ctx)
		var b *IndexBuildError
		if !errors.As(err, &b) {
			t.Fatalf("up over duplicates: %v, want an IndexBuildError", err)
		}
		for _, want := range []string{"uq_things", "table things", "(kind, label)"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q does not name %q", err, want)
			}
		}
		if strings.Contains(err.Error(), "private-value") {
			t.Errorf("the message holds a row's value: %q", err)
		}
		if _, dirty := tracker(t, db); dirty {
			t.Error("the database is dirty; up could simply run again")
		}
		eq(t, "applied set", applied(t, db), []int64{1, 2})
	}
	execSQL(t, db, `UPDATE things SET label = label || id WHERE label = 'private-value'`)
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, valid := indexNow(t, db, "uq_things"); !valid {
		t.Error("uq_things is not valid after the duplicates were removed")
	}
}

func TestIndexBuildStopsWhileAnotherSessionBuilds(t *testing.T) {
	f, db := things(t, "migrate_idx_busy")
	ctx := context.Background()
	execSQL(t, db, `CREATE UNIQUE INDEX uq_things ON things (kind, label)`)
	execSQL(t, db, invalidate, "uq_things")
	before, _ := indexNow(t, db, "uq_things")
	release := openWrite(t, db)
	done := make(chan error, 1)
	go func() {
		_, err := db.ExecContext(ctx, `CREATE INDEX CONCURRENTLY somebody_elses ON things (kind)`)
		done <- err
	}()
	awaitBuild(t, db)

	start := time.Now()
	short, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err := f.runner(db).Up(short)
	if err == nil || !strings.Contains(err.Error(), "another session is building an index on the table things") ||
		!strings.Contains(err.Error(), "run up again") {
		t.Errorf("up beside another build: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("up waited %s for another session's build", took)
	}
	if after, _ := indexNow(t, db, "uq_things"); after != before {
		t.Error("the unfinished index was dropped while another build ran")
	}
	if _, dirty := tracker(t, db); dirty {
		t.Error("the database is dirty; up could simply run again")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, valid := indexNow(t, db, "uq_things"); !valid {
		t.Error("uq_things is not valid once the other build ended")
	}
}

func TestIndexOfAConstraintIsNeverDropped(t *testing.T) {
	f, db := things(t, "migrate_idx_con")
	execSQL(t, db, `ALTER TABLE things ADD CONSTRAINT uq_things UNIQUE (kind, label)`)
	execSQL(t, db, invalidate, "uq_things")
	before, _ := indexNow(t, db, "uq_things")
	if _, err := f.runner(db).Up(context.Background()); err == nil || !strings.Contains(err.Error(), "constraint uq_things") {
		t.Errorf("up over a constraint's index: %v, want it to name the constraint", err)
	}
	if after, _ := indexNow(t, db, "uq_things"); after != before {
		t.Error("the constraint's index was dropped")
	}
}

// An index an earlier upgrade recorded as built is only named: up succeeds.
func TestUpWarnsAboutUnfinishedIndexes(t *testing.T) {
	f, db := things(t, "migrate_idx_warn")
	up := func() string {
		t.Helper()
		var lines []string
		r := f.runner(db)
		r.Logf = func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
		if _, err := r.Up(context.Background()); err != nil {
			t.Fatal(err)
		}
		return strings.Join(lines, "\n")
	}
	if log := up(); strings.Contains(log, "warning") {
		t.Fatalf("a sound database is warned about:\n%s", log)
	}
	execSQL(t, db, `CREATE INDEX things_ccnew ON things (id)`)
	execSQL(t, db, invalidate, "uq_things")
	execSQL(t, db, invalidate, "things_ccnew")
	log := up()
	for _, want := range []string{
		"index uq_things on the table things", "REINDEX INDEX CONCURRENTLY public.uq_things",
		"DROP INDEX CONCURRENTLY public.things_ccnew",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("up does not say %q:\n%s", want, log)
		}
	}
}

func TestParseIndexBuild(t *testing.T) {
	for code, want := range map[string]string{
		"CREATE INDEX CONCURRENTLY a_b ON t (x);":                                   "a_b",
		"\ncreate unique index concurrently if not exists A_b\n on t (x) where y\n": "a_b",
		`CREATE INDEX CONCURRENTLY "Mixed" ON t (x);`:                               "Mixed",
		"CREATE INDEX CONCURRENTLY ON t (x);":                                       "",
		"CREATE INDEX a ON t (x);":                                                  "",
		"DROP INDEX CONCURRENTLY a;":                                                "",
		"CREATE INDEX CONCURRENTLY a ON t (x); SELECT 1;":                           "",
	} {
		if got := parseIndexBuild(code).name; got != want {
			t.Errorf("parseIndexBuild(%q) = %q, want %q", code, got, want)
		}
	}
}

// Every shipped file that builds an index concurrently is one the runner
// repairs by itself.
func TestShippedIndexBuildsAreRecognised(t *testing.T) {
	migs, err := Load("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range migs {
		body, err := os.ReadFile(m.UpPath)
		if err != nil {
			t.Fatal(err)
		}
		code := stripLineComments(string(body))
		if !concurrentRe.MatchString(code) || strings.Contains(strings.ToUpper(code), "DROP INDEX") {
			continue
		}
		n++
		if parseIndexBuild(code).name == "" {
			t.Errorf("%s builds an index concurrently but not as its only statement", m.Stem())
		}
	}
	if n == 0 {
		t.Fatal("no shipped file builds an index concurrently: the check reads nothing")
	}
}
