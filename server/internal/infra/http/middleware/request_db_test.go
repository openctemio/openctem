package middleware

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/dbtrace"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type noopDB struct{}

func (noopDB) Connect(context.Context) (driver.Conn, error) { return noopDB{}, nil }
func (noopDB) Driver() driver.Driver                        { return nil }
func (noopDB) Prepare(string) (driver.Stmt, error)          { return nil, driver.ErrSkip }
func (noopDB) Close() error                                 { return nil }
func (noopDB) Begin() (driver.Tx, error)                    { return nil, driver.ErrSkip }
func (noopDB) ExecContext(context.Context, string, []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// Two requests that overlap each report their own number of calls.
func TestRequestLineCountsItsOwnDatabaseCalls(t *testing.T) {
	db := sql.OpenDB(dbtrace.Wrap(noopDB{}, nil))
	out := &lockedBuffer{}
	var both sync.WaitGroup
	both.Add(2)
	h := RequestID()(LoggerWithConfig(logger.New(logger.Config{Level: "debug", Format: "text", Output: out}), LoggerConfig{})(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			n := 3
			if r.URL.Path == "/seven" {
				n = 7
			}
			both.Done()
			both.Wait()
			for range n {
				if _, err := db.ExecContext(r.Context(), "UPDATE x"); err != nil {
					t.Error(err)
				}
			}
		})))

	var done sync.WaitGroup
	for path, id := range map[string]string{"/three": "request-three", "/seven": "request-seven"} {
		done.Add(1)
		go func() {
			defer done.Done()
			r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
			r.Header.Set("X-Request-ID", id)
			h.ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	done.Wait()

	for _, line := range strings.Split(strings.TrimSpace(out.b.String()), "\n") {
		want := "db_calls=3 "
		if strings.Contains(line, "request_id=request-seven") {
			want = "db_calls=7 "
		}
		if !strings.Contains(line+" ", want) || !strings.Contains(line, " db=") {
			t.Errorf("want %q: %s", want, line)
		}
	}
}
