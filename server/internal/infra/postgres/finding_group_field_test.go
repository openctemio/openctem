package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// recordingDriver is a database/sql driver that records every statement and
// answers with no rows (a count of 0 for the count query), so the text of
// the SQL groupByField builds can be checked without a database.
type recordingDriver struct {
	mu      sync.Mutex
	queries []string
}

func (d *recordingDriver) Open(string) (driver.Conn, error) { return &recordingConn{d: d}, nil }

type recordingConn struct{ d *recordingDriver }

func (c *recordingConn) Prepare(string) (driver.Stmt, error) { return nil, driver.ErrSkip }
func (c *recordingConn) Close() error                        { return nil }
func (c *recordingConn) Begin() (driver.Tx, error)           { return nil, driver.ErrSkip }
func (c *recordingConn) QueryContext(_ context.Context, q string, _ []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	c.d.queries = append(c.d.queries, q)
	c.d.mu.Unlock()
	if strings.Contains(q, "SELECT COUNT(DISTINCT") {
		return &recordingRows{cols: []string{"n"}, data: [][]driver.Value{{int64(0)}}}, nil
	}
	return &recordingRows{cols: []string{"group_key"}}, nil
}

type recordingRows struct {
	cols []string
	data [][]driver.Value
	i    int
}

func (r *recordingRows) Columns() []string { return r.cols }
func (r *recordingRows) Close() error      { return nil }
func (r *recordingRows) Next(dest []driver.Value) error {
	if r.i >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.i])
	r.i++
	return nil
}

func TestGroupByField_ColumnsAndUnknownField(t *testing.T) {
	d := &recordingDriver{}
	name := "recording-group-field-" + t.Name()
	sql.Register(name, d)
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	repo := &FindingRepository{}
	tid := shared.NewID()
	page := pagination.New(1, 10)

	for _, field := range []string{"severity", "source", "finding_type", "family"} {
		d.queries = nil
		if _, err := repo.groupByField(context.Background(), db, tid, field, vulnerability.NewFindingFilter(), page); err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if len(d.queries) != 2 {
			t.Fatalf("%s: %d statements, want a count and a list", field, len(d.queries))
		}
		if !strings.Contains(d.queries[0], "COUNT(DISTINCT f."+field+")") {
			t.Errorf("%s: count query does not count f.%s:\n%s", field, field, d.queries[0])
		}
		if !strings.Contains(d.queries[1], "SELECT f."+field+" as group_key") ||
			!strings.Contains(d.queries[1], "GROUP BY f."+field+"\n") {
			t.Errorf("%s: list query does not group by f.%s:\n%s", field, field, d.queries[1])
		}
		if (field == "family") != strings.Contains(d.queries[0], "f.family IS NOT NULL") {
			t.Errorf("%s: the family-only condition is wrong:\n%s", field, d.queries[0])
		}
	}

	// An unknown field is an error and never reaches the database, including
	// the shapes an injection would take.
	for _, field := range []string{"", "nope", "severity; DROP TABLE findings", "severity ", "SEVERITY", "f.severity", "tenant_id"} {
		d.queries = nil
		_, err := repo.groupByField(context.Background(), db, tid, field, vulnerability.NewFindingFilter(), page)
		if err == nil || !strings.Contains(err.Error(), "invalid group field") {
			t.Errorf("%q: err = %v, want invalid group field", field, err)
		}
		if len(d.queries) != 0 {
			t.Errorf("%q reached the database: %v", field, d.queries)
		}
	}
}
