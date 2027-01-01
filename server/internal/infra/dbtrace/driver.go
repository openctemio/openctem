//lint:file-ignore SA1019 the wrapper forwards the legacy driver methods a driver may still rely on

package dbtrace

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Open opens dsn with the lib/pq driver, measured by t (which may be nil:
// requests are still counted, no line is written).
func Open(dsn string, t *Tracer) (*sql.DB, error) {
	inner, err := pq.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(Wrap(inner, t)), nil
}

// Wrap measures the connections of a connector.
func Wrap(inner driver.Connector, t *Tracer) driver.Connector {
	return &connector{inner: inner, t: t}
}

type connector struct {
	inner driver.Connector
	t     *Tracer
}

func (k *connector) Connect(ctx context.Context) (driver.Conn, error) {
	cn, err := k.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &conn{Conn: cn, t: k.t}, nil
}

func (k *connector) Driver() driver.Driver { return k.inner.Driver() }

// count adds one statement to the request of ctx.
func count(ctx context.Context) {
	if s, ok := ctx.Value(statsKey{}).(*Stats); ok {
		s.calls.Add(1)
	}
}

// conn forwards everything the pq connection supports.
type conn struct {
	driver.Conn
	t *Tracer
}

func (c *conn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	var (
		st  driver.Stmt
		err error
	)
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		st, err = pc.PrepareContext(ctx, query)
	} else {
		st, err = c.Prepare(query)
	}
	if err != nil {
		return nil, err
	}
	// A COPY streams its rows through repeated Exec calls: one statement.
	word, _, _ := strings.Cut(strings.TrimSpace(query), " ")
	return &stmt{Stmt: st, t: c.t, copying: strings.EqualFold(word, "COPY")}, nil
}

func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	start := time.Now()
	var (
		tx  driver.Tx
		err error
	)
	if bt, ok := c.Conn.(driver.ConnBeginTx); ok {
		tx, err = bt.BeginTx(ctx, opts)
	} else {
		tx, err = c.Begin() //nolint:staticcheck // fallback for a driver without BeginTx
	}
	c.t.finish(ctx, start, err)
	if err != nil {
		return nil, err
	}
	return &transaction{Tx: tx, ctx: ctx, t: c.t}, nil
}

func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	ec, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	res, err := ec.ExecContext(ctx, query, args)
	if !errors.Is(err, driver.ErrSkip) {
		count(ctx)
		c.t.finish(ctx, start, err)
	}
	return res, err
}

func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	start := time.Now()
	r, err := qc.QueryContext(ctx, query, args)
	if errors.Is(err, driver.ErrSkip) {
		return nil, err
	}
	count(ctx)
	if err != nil {
		c.t.finish(ctx, start, err)
		return nil, err
	}
	return &rows{Rows: r, ctx: ctx, t: c.t, start: start}, nil
}

func (c *conn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *conn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *conn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *conn) CheckNamedValue(nv *driver.NamedValue) error {
	if ck, ok := c.Conn.(driver.NamedValueChecker); ok {
		return ck.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

// transaction adds the time of its end to the request that began it. BEGIN and
// COMMIT are not counted as statements.
type transaction struct {
	driver.Tx
	ctx context.Context
	t   *Tracer
}

func (x *transaction) Commit() error {
	start := time.Now()
	err := x.Tx.Commit()
	x.t.finish(x.ctx, start, err)
	return err
}

func (x *transaction) Rollback() error {
	start := time.Now()
	err := x.Tx.Rollback()
	x.t.finish(x.ctx, start, err)
	return err
}

type stmt struct {
	driver.Stmt
	t       *Tracer
	copying bool
	counted bool
}

func (s *stmt) count(ctx context.Context) {
	if s.copying {
		if s.counted {
			return
		}
		s.counted = true
	}
	count(ctx)
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	s.count(ctx)
	start := time.Now()
	var (
		res driver.Result
		err error
	)
	if ec, ok := s.Stmt.(driver.StmtExecContext); ok {
		res, err = ec.ExecContext(ctx, args)
	} else {
		res, err = s.Stmt.Exec(values(args)) //nolint:staticcheck // fallback for a driver without ExecContext
	}
	s.t.finish(ctx, start, err)
	return res, err
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.count(ctx)
	start := time.Now()
	var (
		r   driver.Rows
		err error
	)
	if qc, ok := s.Stmt.(driver.StmtQueryContext); ok {
		r, err = qc.QueryContext(ctx, args)
	} else {
		r, err = s.Stmt.Query(values(args)) //nolint:staticcheck // fallback for a driver without QueryContext
	}
	if err != nil {
		s.t.finish(ctx, start, err)
		return nil, err
	}
	return &rows{Rows: r, ctx: ctx, t: s.t, start: start}, nil
}

func values(args []driver.NamedValue) []driver.Value {
	v := make([]driver.Value, len(args))
	for i, a := range args {
		v[i] = a.Value
	}
	return v
}

// rows measures a query until its rows are closed: reading them is part of the
// wait. The optional methods are forwarded so ColumnTypes and NextResultSet
// answer as the driver does.
type rows struct {
	driver.Rows
	ctx    context.Context
	t      *Tracer
	start  time.Time
	err    error
	closed bool
}

func (r *rows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return err
}

func (r *rows) Close() error {
	err := r.Rows.Close()
	if !r.closed {
		r.closed = true
		r.t.finish(r.ctx, r.start, errors.Join(r.err, err))
	}
	return err
}

func (r *rows) HasNextResultSet() bool {
	n, ok := r.Rows.(driver.RowsNextResultSet)
	return ok && n.HasNextResultSet()
}

func (r *rows) NextResultSet() error {
	if n, ok := r.Rows.(driver.RowsNextResultSet); ok {
		return n.NextResultSet()
	}
	return io.EOF
}

func (r *rows) ColumnTypeScanType(i int) reflect.Type {
	if c, ok := r.Rows.(driver.RowsColumnTypeScanType); ok {
		return c.ColumnTypeScanType(i)
	}
	return reflect.TypeFor[any]()
}

func (r *rows) ColumnTypeDatabaseTypeName(i int) string {
	if c, ok := r.Rows.(driver.RowsColumnTypeDatabaseTypeName); ok {
		return c.ColumnTypeDatabaseTypeName(i)
	}
	return ""
}

func (r *rows) ColumnTypeLength(i int) (int64, bool) {
	if c, ok := r.Rows.(driver.RowsColumnTypeLength); ok {
		return c.ColumnTypeLength(i)
	}
	return 0, false
}

func (r *rows) ColumnTypePrecisionScale(i int) (int64, int64, bool) {
	if c, ok := r.Rows.(driver.RowsColumnTypePrecisionScale); ok {
		return c.ColumnTypePrecisionScale(i)
	}
	return 0, 0, false
}
