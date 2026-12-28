package migrate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// wire is a connection pool whose network can be cut, the way it ends when the
// migration container is killed: PostgreSQL is not told.
type wire struct {
	mu    sync.Mutex
	conns []net.Conn
}

func (w *wire) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err == nil {
		w.mu.Lock()
		w.conns = append(w.conns, c)
		w.mu.Unlock()
	}
	return c, err
}

func (w *wire) Dial(network, address string) (net.Conn, error) {
	return w.DialContext(context.Background(), network, address)
}

func (w *wire) DialTimeout(network, address string, _ time.Duration) (net.Conn, error) {
	return w.Dial(network, address)
}

func (w *wire) cut() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.conns {
		_ = c.Close()
	}
}

// wired is a second pool on the database of db.
func wired(t *testing.T, db *sql.DB) (*sql.DB, *wire) {
	t.Helper()
	var name string
	if err := db.QueryRowContext(context.Background(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(testdb.AdminURL())
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	c, err := pq.NewConnector(u.String())
	if err != nil {
		t.Fatal(err)
	}
	w := &wire{}
	c.Dialer(w)
	out := sql.OpenDB(c)
	t.Cleanup(func() { _ = out.Close() })
	return out, w
}

// The migration container is killed while its index is built: PostgreSQL goes on
// and finishes it. While it does, up says so; afterwards up keeps the index and
// records the migration.
func TestABuildFinishedWithoutItsClientIsKept(t *testing.T) {
	for name, build := range map[string]string{
		"plain":         strings.Replace(buildUniq, "IF NOT EXISTS ", "", 1),
		"if not exists": buildUniq,
	} {
		t.Run(name, func(t *testing.T) {
			f, db := things(t, "migrate_idx_noclient")
			f.add(3, "uq_things", build, `DROP INDEX CONCURRENTLY IF EXISTS uq_things;`)
			ctx := context.Background()
			release := openWrite(t, db)
			far, w := wired(t, db)
			done := make(chan error, 1)
			r := f.runner(far)
			go func() {
				_, err := r.Up(ctx)
				done <- err
			}()
			awaitBuild(t, db)
			w.cut()
			if err := <-done; err == nil {
				t.Fatal("up succeeded although its connection was cut")
			}

			r = f.runner(db)
			r.LockTimeout = 300 * time.Millisecond
			_, err := r.Up(ctx)
			if !errors.Is(err, ErrLockTimeout) || !strings.Contains(err.Error(), "is building the index uq_things on the table things") {
				t.Fatalf("up beside the build that goes on: %v, want it to say which index is being built", err)
			}
			if v, dirty := tracker(t, db); v != 3 || !dirty {
				t.Fatalf("tracker = %d dirty=%v while the build goes on, want 3 dirty", v, dirty)
			}
			built, _ := indexNow(t, db, "uq_things")

			release()
			var lines []string
			r = f.runner(db)
			r.LockTimeout = 20 * time.Second
			r.Logf = func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
			if _, err := r.Up(ctx); err != nil {
				t.Fatalf("up after PostgreSQL finished the index: %v", err)
			}
			if log := strings.Join(lines, "\n"); !strings.Contains(log, "PostgreSQL finished it") {
				t.Errorf("the log does not say what happened:\n%s", log)
			}
			if now, valid := indexNow(t, db, "uq_things"); now != built || !valid {
				t.Errorf("index %d valid %v, want the finished one, %d", now, valid, built)
			}
			eq(t, "applied set", applied(t, db), []int64{1, 2, 3, 4})
			if v, dirty := tracker(t, db); v != Fence || dirty {
				t.Errorf("tracker = %d dirty=%v, want the fence", v, dirty)
			}
		})
	}
}

// markCutOff leaves the mark of a migration that was cut off while it ran.
func markCutOff(t *testing.T, db *sql.DB, version int64) {
	t.Helper()
	execSQL(t, db, `UPDATE schema_migrations SET version = $1, dirty = true`, version)
}

// A resumed build meets an index that is not the one it was building: it is
// never touched, the message says what to do, and up works once that is done.
func TestAResumedBuildLeavesOtherIndexesAlone(t *testing.T) {
	for _, c := range []struct{ name, setup, says, undo string }{
		{"another definition", `CREATE INDEX uq_things ON things (label)`,
			"the table things has another index of that name", `ALTER INDEX uq_things RENAME TO mine`},
		{"not unique", `CREATE INDEX uq_things ON things (kind, label)`,
			"the table things has another index of that name", `ALTER INDEX uq_things RENAME TO mine`},
		{"another table", `CREATE UNIQUE INDEX uq_things ON run_log (v)`,
			"index on another table, run_log", `ALTER INDEX uq_things RENAME TO mine`},
		{"unfinished on another table", `CREATE INDEX uq_things ON run_log (v);
			UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'uq_things'::regclass`,
			"index on another table, run_log", `ALTER INDEX uq_things RENAME TO mine`},
		{"a constraint's", `ALTER TABLE things ADD CONSTRAINT uq_things UNIQUE (kind, label)`,
			"backs the constraint uq_things of the table things", `ALTER TABLE things RENAME CONSTRAINT uq_things TO mine`},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, db := things(t, "migrate_idx_taken")
			ctx := context.Background()
			execSQL(t, db, c.setup)
			before, _ := indexNow(t, db, "uq_things")
			markCutOff(t, db, 3)
			for range 2 { // the mark stays, so the second up looks as closely
				_, err := f.runner(db).Up(ctx)
				var b *IndexBuildError
				if !errors.As(err, &b) || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "run up again") {
					t.Fatalf("up: %v, want an IndexBuildError that says %q", err, c.says)
				}
			}
			if now, _ := indexNow(t, db, "uq_things"); now != before {
				t.Error("the index was touched")
			}
			eq(t, "applied set", applied(t, db), []int64{1, 2})
			execSQL(t, db, c.undo)
			if _, err := f.runner(db).Up(ctx); err != nil {
				t.Fatal(err)
			}
			if kept, _ := indexNow(t, db, "mine"); kept != before {
				t.Error("the renamed index is gone")
			}
			eq(t, "applied set", applied(t, db), []int64{1, 2, 3, 4})
		})
	}
}

// Without the mark of a cut-off build nothing says that an index is the
// migration's: a finished one is neither dropped nor taken as built.
func TestWithoutAMarkAFinishedIndexIsOnlyReported(t *testing.T) {
	plain := strings.Replace(buildUniq, "IF NOT EXISTS ", "", 1)
	for _, c := range []struct{ name, build, setup, says string }{
		{"the same", plain, `CREATE UNIQUE INDEX uq_things ON things (kind, label)`, "openctem-migrate force 000003"},
		{"another definition", plain, `CREATE INDEX uq_things ON things (label)`, "has another index of that name"},
		{"another definition, if not exists", buildUniq, `CREATE INDEX uq_things ON things (label)`, "has another index of that name"},
		{"another table", buildUniq, `CREATE INDEX uq_things ON run_log (v)`, "index on another table, run_log"},
		{"a table", buildUniq, `CREATE TABLE uq_things (id int)`, "something that is no index"},
		{"a table, plain", plain, `CREATE TABLE uq_things (id int)`, "something that is no index"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, db := things(t, "migrate_idx_nomark")
			f.add(3, "uq_things", c.build, `SELECT 1;`)
			execSQL(t, db, c.setup)
			before, _ := indexNow(t, db, "uq_things")
			if _, err := f.runner(db).Up(context.Background()); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("up: %v, want it to say %q", err, c.says)
			}
			if now, _ := indexNow(t, db, "uq_things"); now != before {
				t.Error("the index was touched")
			}
			eq(t, "applied set", applied(t, db), []int64{1, 2})
			if _, dirty := tracker(t, db); dirty {
				t.Error("the database is dirty; nothing was applied")
			}
		})
	}
}

// Two migrations build an index each, cut off at the second: the first one is
// recorded and stays as it is, only the second is settled.
func TestCutOffAtTheSecondOfTwoIndexes(t *testing.T) {
	f, db := things(t, "migrate_idx_second")
	f.add(5, "idx_label", `CREATE INDEX CONCURRENTLY idx_label ON things (label);`, `DROP INDEX CONCURRENTLY IF EXISTS idx_label;`)
	ctx := context.Background()
	all := f.runner(db)
	first := *all
	first.Migrations = all.Migrations[:4]
	if _, err := first.Up(ctx); err != nil {
		t.Fatal(err)
	}
	one, _ := indexNow(t, db, "uq_things")
	execSQL(t, db, `CREATE INDEX idx_label ON things (label)`)
	two, _ := indexNow(t, db, "idx_label")
	markCutOff(t, db, 5)
	if _, err := all.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if now, valid := indexNow(t, db, "uq_things"); now != one || !valid {
		t.Error("the first index was touched")
	}
	if now, valid := indexNow(t, db, "idx_label"); now != two || !valid {
		t.Error("the second index was built again")
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2, 3, 4, 5})
}

// One file with several indexes. PostgreSQL refuses two CONCURRENTLY builds in
// one file, so no such file can be cut off at its second. With plain builds the
// file is one transaction: cut off at the second, neither index is there.
func TestAFileWithSeveralIndexes(t *testing.T) {
	f, db := things(t, "migrate_idx_several")
	ctx := context.Background()
	f.add(3, "uq_things", `CREATE INDEX CONCURRENTLY idx_a ON things (kind); CREATE INDEX CONCURRENTLY idx_b ON things (label);`, `SELECT 1;`)
	if _, err := f.runner(db).Up(ctx); err == nil || !strings.Contains(err.Error(), "openctem-migrate force -1") {
		t.Fatalf("up: %v, want a refusal that says how to go on", err)
	}
	for _, name := range []string{"idx_a", "idx_b"} {
		if oid, _ := indexNow(t, db, name); oid != 0 {
			t.Errorf("%s was built by a refused file", name)
		}
	}
	if err := f.runner(db).Force(ctx, -1); err != nil {
		t.Fatal(err)
	}

	two := `CREATE INDEX idx_a ON things (kind); SELECT pg_sleep(%s); CREATE INDEX idx_b ON things (label);`
	f.add(3, "uq_things", fmt.Sprintf(two, "30"), `SELECT 1;`)
	done := make(chan error, 1)
	r := f.runner(db)
	go func() {
		_, err := r.Up(ctx)
		done <- err
	}()
	// Once the runner has seen its transaction it can settle a lost session.
	time.Sleep(3 * time.Second)
	execSQL(t, db, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE datname = current_database() AND query LIKE '%CREATE INDEX idx_b%' AND pid <> pg_backend_pid()`)
	var back *RolledBackError
	if err := <-done; !errors.As(err, &back) {
		t.Fatalf("up whose session was ended: %v, want a RolledBackError", err)
	}
	if oid, _ := indexNow(t, db, "idx_a"); oid != 0 {
		t.Error("the first index stayed although the file was cut off")
	}
	f.add(3, "uq_things", fmt.Sprintf(two, "0"), `SELECT 1;`)
	if _, err := f.runner(db).Up(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "applied set", applied(t, db), []int64{1, 2, 3, 4})
}

// PostgreSQL judges whether two definitions are the same.
func TestSameIndex(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_idx_same")
	execSQL(t, db, `CREATE TABLE gone_columns (dropped int, a text COLLATE "C", b text, c int, d jsonb);
		ALTER TABLE gone_columns DROP COLUMN dropped`)
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, c := range []struct {
		there, builds string // what follows CREATE
		same          bool
	}{
		{"INDEX %s ON gone_columns (a)", "INDEX %s ON public.gone_columns USING btree (a ASC NULLS LAST)", true},
		{"INDEX %s ON gone_columns (a) WHERE c IN (1, 2) AND NOT (b IS NULL)", "INDEX %s ON gone_columns(a) WHERE c IN (1,2) AND NOT (b IS NULL)", true},
		{"INDEX %s ON gone_columns (lower(b), c DESC) INCLUDE (a)", "INDEX %s ON ONLY gone_columns (lower(b), c DESC) INCLUDE (a)", true},
		{"INDEX %s ON gone_columns USING gin (d jsonb_path_ops)", "INDEX %s ON gone_columns USING gin (d jsonb_path_ops)", true},
		{"INDEX %s ON gone_columns USING gin (d)", "INDEX %s ON gone_columns USING gin (d jsonb_path_ops)", false},
		{"INDEX %s ON gone_columns (a)", "UNIQUE INDEX %s ON gone_columns (a)", false},
		{"INDEX %s ON gone_columns (a)", "INDEX %s ON gone_columns (b)", false},
		{"INDEX %s ON gone_columns (a)", "INDEX %s ON gone_columns (a DESC)", false},
		{"INDEX %s ON gone_columns (a)", "INDEX %s ON gone_columns (a text_pattern_ops)", false},
		{"INDEX %s ON gone_columns (a)", `INDEX %s ON gone_columns (a COLLATE "POSIX")`, false},
		{"INDEX %s ON gone_columns (a)", "INDEX %s ON gone_columns (a) WHERE c = 1", false},
		{"INDEX %s ON gone_columns (a) WHERE c = 2", "INDEX %s ON gone_columns (a) WHERE c = 1", false},
		{"INDEX %s ON gone_columns (a)", "INDEX %s ON gone_columns (a) WITH (fillfactor = 70)", false},
	} {
		execSQL(t, db, "CREATE "+fmt.Sprintf(c.there, "it"))
		b := parseIndexBuild("CREATE " + strings.Replace(fmt.Sprintf(c.builds, "it"), "INDEX ", "INDEX CONCURRENTLY ", 1))
		st, ok, err := readIndex(ctx, conn, "public", b)
		if err != nil || !ok || !st.ours {
			t.Fatalf("%s: found %v ours %v, %v", c.builds, ok, st.ours, err)
		}
		if same, err := sameIndex(ctx, conn, b, st); err != nil || same != c.same {
			t.Errorf("%s\n%s: same %v (%v), want %v", c.there, c.builds, same, err, c.same)
		}
		execSQL(t, db, "DROP INDEX it")
	}
	var left bool
	if err := db.QueryRowContext(ctx, `SELECT to_regclass('openctem_index_check') IS NOT NULL`).Scan(&left); err != nil || left {
		t.Errorf("the comparison left its table behind (%v)", err)
	}
}

// Every shipped index build is recognised as its own once it is done, so a cut
// off one ends well for each of them.
func TestShippedIndexBuildsAreTheirOwn(t *testing.T) {
	db := testdb.PrivateDatabase(t, "migrate_idx_shipped", "../../migrations")
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	migs, err := Load("../../migrations")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, m := range migs {
		body, err := os.ReadFile(m.UpPath)
		if err != nil {
			t.Fatal(err)
		}
		b := parseIndexBuild(stripLineComments(string(body)))
		if b.name == "" {
			continue
		}
		st, ok, err := readIndex(ctx, conn, "public", b)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			continue // a later migration dropped it
		}
		if why := st.notOurs(); why != "" {
			t.Errorf("%s: %s", m.Stem(), why)
			continue
		}
		checked++
		if same, err := sameIndex(ctx, conn, b, st); err != nil || !same {
			t.Errorf("%s: its own index is taken for another one (%v)", m.Stem(), err)
		}
	}
	if checked < 20 {
		t.Errorf("only %d shipped index builds were compared", checked)
	}
}
