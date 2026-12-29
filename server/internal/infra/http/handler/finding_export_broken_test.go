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

// breakingExportRepo sends a first batch and then gives err.
type breakingExportRepo struct {
	vulnerability.FindingRepository
	err error
}

func (r breakingExportRepo) ExportSortedWhere(_ context.Context, _ *filterspec.Where, _ string, _ int, emit func([]*vulnerability.Finding) error) (int, bool, error) {
	if err := emit(nil); err != nil {
		return 0, false, err
	}
	return 0, false, r.err
}

// An export that breaks off after it began must fail at the client. Ended
// normally, the browser saved the part as the whole file.
func TestExportFindings_BrokenOffFailsAtTheClient(t *testing.T) {
	for _, format := range []string{"csv", "ndjson"} {
		for _, broken := range []error{nil, errors.New("the database went away")} {
			log := logger.NewNop()
			svc := finding.NewVulnerabilityService(nil, breakingExportRepo{err: broken}, log)
			h := NewVulnerabilityHandler(svc, validator.New(), log)
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := context.WithValue(r.Context(), middleware.TenantIDKey, shared.NewID().String())
				ctx = context.WithValue(ctx, middleware.UserIDKey, shared.NewID().String())
				ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
				h.ExportFindings(w, r.WithContext(ctx))
			})
			srv := httptest.NewServer(middleware.Recovery(log)(middleware.TimeoutWithLogger(time.Minute, log)(next)))
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/?format="+format, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := srv.Client().Do(req)
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			body, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			srv.Close()
			if res.StatusCode != http.StatusOK || (err != nil) != (broken != nil) {
				t.Errorf("%s, source error %v: status %d, read error %v, body %.80q", format, broken, res.StatusCode, err, body)
			}
			if rows := res.Trailer.Get("X-Export-Rows"); (rows != "") != (broken == nil) {
				t.Errorf("%s, source error %v: X-Export-Rows %q", format, broken, rows)
			}
		}
	}
}
