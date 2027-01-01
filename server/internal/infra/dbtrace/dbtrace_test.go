package dbtrace

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/logger"
)

const marker = "marker-value-8f3a"

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fake is a database whose statements take a set time.
type fake struct {
	query, read time.Duration
	err         error
}

func (f fake) Connect(context.Context) (driver.Conn, error) { return fakeConn{f}, nil }
func (f fake) Driver() driver.Driver                        { return nil }

type fakeConn struct{ f fake }

func (fakeConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (fakeConn) Close() error                        { return nil }
func (fakeConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }

func (c fakeConn) QueryContext(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
	time.Sleep(c.f.query)
	if c.f.err != nil {
		return nil, c.f.err
	}
	return &fakeRows{read: c.f.read}, nil
}

func (c fakeConn) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	time.Sleep(c.f.query)
	return driver.RowsAffected(1), c.f.err
}

type fakeRows struct {
	read time.Duration
	done bool
}

func (*fakeRows) Columns() []string { return []string{"v"} }
func (*fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	time.Sleep(r.read)
	r.done, dest[0] = true, marker
	return nil
}

func setup(f fake, threshold time.Duration) (*sql.DB, *Tracer, *syncBuffer) {
	out := &syncBuffer{}
	tr := NewTracer(logger.New(logger.Config{Level: "debug", Format: "text", Output: out}), threshold)
	return sql.OpenDB(Wrap(f, tr)), tr, out
}

type FindingRepository struct{ db *sql.DB }

func (r *FindingRepository) List(ctx context.Context) error {
	return func() error {
		rs, err := r.db.QueryContext(ctx, "SELECT '"+marker+"' WHERE $1 <> ''", marker)
		if err != nil {
			return err
		}
		defer func() { _ = rs.Close() }()
		for rs.Next() {
		}
		return rs.Err()
	}()
}

func TestSlowCallNamesTheRepositoryAndHoldsNoValue(t *testing.T) {
	db, _, out := setup(fake{read: 30 * time.Millisecond}, 20*time.Millisecond)
	ctx, stats := WithStats(context.Background(), "req-1")
	if err := (&FindingRepository{db}).List(ctx); err != nil {
		t.Fatal(err)
	}

	line := out.String()
	for _, want := range []string{`msg="slow database call"`, "caller=FindingRepository.List ", "request_id=req-1"} {
		if !strings.Contains(line, want) {
			t.Errorf("line lacks %q: %s", want, line)
		}
	}
	if strings.Contains(line, marker) || strings.Contains(line, "SELECT") {
		t.Errorf("line carries statement text or a value: %s", line)
	}
	// The time of reading the rows counts.
	if stats.Calls() != 1 || stats.Duration() < 30*time.Millisecond {
		t.Errorf("calls=%d duration=%s", stats.Calls(), stats.Duration())
	}
}

func TestFastCallAndOffWriteNothing(t *testing.T) {
	for name, threshold := range map[string]time.Duration{"fast": time.Hour, "off": 0} {
		db, _, out := setup(fake{}, threshold)
		if _, err := db.ExecContext(context.Background(), "UPDATE x"); err != nil {
			t.Fatal(err)
		}
		if out.String() != "" {
			t.Errorf("%s: %s", name, out.String())
		}
	}
}

func TestBackgroundCallNamesTheController(t *testing.T) {
	db, _, out := setup(fake{query: 5 * time.Millisecond}, time.Millisecond)
	if _, err := db.ExecContext(WithJob(context.Background(), "asset-health"), "UPDATE x"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "controller=asset-health") {
		t.Errorf("no controller name: %s", out.String())
	}
}

func TestStoppedStatementIsAnError(t *testing.T) {
	stoppedErr := &pq.Error{Code: "57014", Message: "canceling statement " + marker}
	db, _, out := setup(fake{query: 5 * time.Millisecond, err: stoppedErr}, time.Millisecond)
	_, _ = db.ExecContext(context.Background(), "UPDATE x")
	line := out.String()
	if !strings.Contains(line, "level=ERROR") || !strings.Contains(line, `msg="database call stopped"`) ||
		!strings.Contains(line, "code=57014") || strings.Contains(line, marker) {
		t.Errorf("line: %s", line)
	}
}

func TestSlowLinesAreLimited(t *testing.T) {
	db, tr, out := setup(fake{query: time.Millisecond}, time.Microsecond)
	tr.window = 300 * time.Millisecond
	for range linesPerWindow + 5 {
		if _, err := db.ExecContext(context.Background(), "UPDATE x"); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(out.String(), `msg="slow database call"`); n != linesPerWindow {
		t.Fatalf("%d lines, want %d", n, linesPerWindow)
	}
	// The number left out is written when the window ends, with no further call.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "count=5") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(out.String(), "count=5") {
		t.Errorf("no count of the lines left out: %s", out.String())
	}
}

func BenchmarkQuery(b *testing.B) {
	for name, db := range map[string]*sql.DB{
		"driver":  sql.OpenDB(fake{}),
		"wrapped": sql.OpenDB(Wrap(fake{}, NewTracer(logger.NewNop(), 2*time.Second))),
	} {
		b.Run(name, func(b *testing.B) {
			ctx, _ := WithStats(context.Background(), "req")
			var v string
			for b.Loop() {
				if err := db.QueryRowContext(ctx, "SELECT 1").Scan(&v); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
