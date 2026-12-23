package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/idempotency"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// touchedKeys is a key store that records that it was asked.
type touchedKeys struct{ claims int }

func (k *touchedKeys) Claim(context.Context, idempotency.Scope, time.Duration) (*idempotency.Claim, *idempotency.Record, error) {
	k.claims++
	return nil, &idempotency.Record{State: idempotency.StateDone, Status: http.StatusCreated, Response: []byte(`{"id":"stored"}`)}, nil
}

func (k *touchedKeys) Complete(context.Context, *idempotency.Claim, string, int, []byte, *shared.ID) error {
	return nil
}
func (k *touchedKeys) Release(context.Context, *idempotency.Claim) error { return nil }

// A caller who sent an Idempotency-Key and has since lost scans:execute (or
// scans:write) gets the 403 of the route gate on a repeat: the gate runs
// before the handler, so the key store is not read and the stored answer is
// not returned.
func TestScanStartRoutes_RepeatNeedsCurrentPermission(t *testing.T) {
	w, x := permission.ScansWrite.String(), permission.ScansExecute.String()
	for _, path := range []string{"/api/v1/scans/" + testRunID + "/trigger", "/api/v1/scans/quick"} {
		for name, perms := range map[string][]string{
			"lost scans:execute": {w},
			"lost scans:write":   {x},
			"read only":          {permission.ScansRead.String()},
		} {
			keys := &touchedKeys{}
			router := infrahttp.NewChiRouter()
			as := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
					ctx := context.WithValue(r.Context(), middleware.PermissionsKey, perms)
					ctx = context.WithValue(ctx, middleware.TenantIDKey, testTenantID)
					next.ServeHTTP(rw, r.WithContext(ctx))
				})
			}
			registerScanRoutes(router, handler.NewScanHandler(nil, nil, nil, nil, logger.NewNop()).SetIdempotencyStore(keys), as, nil, nil)
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, nil)
			req.Header.Set(idempotency.Header, "k1")
			rec := httptest.NewRecorder()
			router.(interface{ Handler() http.Handler }).Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden || keys.claims != 0 {
				t.Fatalf("%s %s: code=%d, key store read %d times; want 403 and 0", path, name, rec.Code, keys.claims)
			}
		}
	}
}
