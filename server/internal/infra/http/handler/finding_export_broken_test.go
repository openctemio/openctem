package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// partialExportRepo sends a first batch and then ends as end says.
type partialExportRepo struct {
	vulnerability.FindingRepository
	end func(context.Context) (truncated bool, err error)
}

func (r partialExportRepo) ExportSortedWhere(ctx context.Context, _ *filterspec.Where, _ string, _ int, emit func([]*vulnerability.Finding) error) (int, bool, error) {
	if err := emit(nil); err != nil {
		return 0, false, err
	}
	truncated, err := r.end(ctx)
	return 0, truncated, err
}

// An export that breaks off after it began must fail at the client. Ended
// normally, the browser saved the part as the whole file. One that stops at
// the row limit is a whole answer, and its trailer says that rows are missing.
func TestExportFindings_BrokenOffFailsAtTheClient(t *testing.T) {
	for _, c := range []struct {
		name      string
		end       func(context.Context) (bool, error)
		broken    bool
		truncated string
	}{
		{"all rows", func(context.Context) (bool, error) { return false, nil }, false, "false"},
		{"stopped at the row limit", func(context.Context) (bool, error) { return true, nil }, false, "true"},
		{"the source fails", func(context.Context) (bool, error) { return false, errors.New("the database went away") }, true, ""},
		{"cut by the time limit", func(ctx context.Context) (bool, error) { <-ctx.Done(); return false, ctx.Err() }, true, ""},
	} {
		for _, format := range []string{"csv", "ndjson"} {
			t.Run(c.name+" "+format, func(t *testing.T) {
				log := logger.NewNop()
				svc := finding.NewVulnerabilityService(nil, partialExportRepo{end: c.end}, log)
				h := NewVulnerabilityHandler(svc, validator.New(), log)
				next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ctx := context.WithValue(r.Context(), middleware.TenantIDKey, shared.NewID().String())
					ctx = context.WithValue(ctx, middleware.UserIDKey, shared.NewID().String())
					ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
					h.ExportFindings(w, r.WithContext(ctx))
				})
				srv := httptest.NewServer(middleware.Recovery(log)(middleware.TimeoutWithLogger(time.Second, log)(next)))
				defer srv.Close()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/?format="+format, nil)
				if err != nil {
					t.Fatal(err)
				}
				res, err := srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = res.Body.Close() }()
				body, err := io.ReadAll(res.Body)
				if res.StatusCode != http.StatusOK || (err != nil) != c.broken {
					t.Errorf("status %d, read error %v, broken want %v, body %.80q", res.StatusCode, err, c.broken, body)
				}
				if got := res.Trailer.Get("X-Export-Truncated"); got != c.truncated {
					t.Errorf("X-Export-Truncated %q, want %q", got, c.truncated)
				}
				if rows := res.Trailer.Get("X-Export-Rows"); (rows == "") != c.broken {
					t.Errorf("X-Export-Rows %q", rows)
				}
			})
		}
	}
}
