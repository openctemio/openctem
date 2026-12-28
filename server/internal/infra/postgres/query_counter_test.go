package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strings"
	"sync"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// queryLog records the text of every statement sent through a database
// handle, so a test can say how many reads a call makes.
type queryLog struct {
	mu   sync.Mutex
	list []string
}

func (l *queryLog) add(q string) {
	l.mu.Lock()
	l.list = append(l.list, q)
	l.mu.Unlock()
}

// count returns how many statements contain every one of the given parts.
func (l *queryLog) count(parts ...string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, q := range l.list {
		ok := true
		for _, p := range parts {
			if !strings.Contains(q, p) {
				ok = false
				break
			}
		}
		if ok {
			n++
		}
	}
	return n
}

func (l *queryLog) reset() {
	l.mu.Lock()
	l.list = nil
	l.mu.Unlock()
}

type countingConnector struct {
	inner driver.Connector
	log   *queryLog
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, log: c.log}, nil
}

func (c countingConnector) Driver() driver.Driver { return c.inner.Driver() }

type countingConn struct {
	driver.Conn
	log *queryLog
}

func (c *countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.log.add(q)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c *countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.log.add(q)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c *countingConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	c.log.add(q)
	return c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, q)
}

// openCountedDB opens the test database through a handle that logs statements.
func openCountedDB(t *testing.T) (*sql.DB, *queryLog) {
	t.Helper()
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB test")
	}
	inner, err := pq.NewConnector(url)
	if err != nil {
		t.Skipf("connector: %v", err)
	}
	log := &queryLog{}
	db := sql.OpenDB(countingConnector{inner: inner, log: log})
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	return db, log
}
