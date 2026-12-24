package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// countingStore counts the queries of a preview.
type countingStore struct {
	selectionapp.Store
	queries atomic.Int32
}

func (s *countingStore) SelectionCounts(context.Context, shared.ID, *filterspec.Where, int, int) (selectionapp.Counts, error) {
	s.queries.Add(1)
	return selectionapp.Counts{}, nil
}

// People trigger the preview by typing and it reads up to 20,000 assets, so it
// shares the per-tenant cap of the other heavy reads: while the tenant's slots
// are taken a preview waits, and when its request ends it answers 503 BUSY and
// no query has run. Another tenant is not held back.
func TestSelectionPreview_SharesHeavyReadCap(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware, dataScopeGuardMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware, dataScopeGuardMiddleware = saved[3], saved[4], saved[5], saved[6]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware, dataScopeGuardMiddleware = nil, nil, nil, nil

	store := &countingStore{}
	h := handler.NewAssetHandler(nil, validator.New(), logger.NewNop())
	h.SetSelections(selectionapp.NewService(store, nil))
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), middleware.TenantIDKey, r.Header.Get("X-Test-Tenant"))
			ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
			ctx = context.WithValue(ctx, middleware.PermissionsKey, []string{permission.AssetsRead.String()})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	router := infrahttp.NewChiRouter()
	registerAssetRoutes(router, h, auth, nil)
	mux := router.(interface{ Handler() http.Handler }).Handler()

	busyTenant, freeTenant := shared.NewID().String(), shared.NewID().String()
	release := make(chan struct{})
	var holders, started sync.WaitGroup
	hold := heavyReads.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		started.Done()
		<-release
	}))
	const slots = 4
	started.Add(slots)
	for range slots {
		holders.Add(1)
		go func() {
			defer holders.Done()
			ctx := context.WithValue(context.Background(), middleware.TenantIDKey, busyTenant)
			hold.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil))
		}()
	}
	started.Wait()
	t.Cleanup(func() { close(release); holders.Wait() })

	preview := func(tenant string) (int, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		body, err := json.Marshal(previewBody(scanRule(prodRule)))
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, selectionPreviewPath, strings.NewReader(string(body)))
		req.Header.Set("X-Test-Tenant", tenant)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	if code, body := preview(freeTenant); code != http.StatusOK || store.queries.Load() != 1 {
		t.Fatalf("another tenant: %d after %d queries: %s", code, store.queries.Load(), body)
	}
	code, body := preview(busyTenant)
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "BUSY") {
		t.Errorf("while the tenant's heavy reads are full: %d %s, want 503 BUSY", code, body)
	}
	if n := store.queries.Load(); n != 1 {
		t.Errorf("a refused preview ran %d queries", n-1)
	}
}
