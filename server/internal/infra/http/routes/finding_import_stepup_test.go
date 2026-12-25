package routes

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
)

// An upload that declares coverage=full closes findings in bulk, so it needs
// step-up like POST /findings/bulk/status closing findings (the sensitive
// tier, on here); any other upload closes nothing and passes without it.
func TestRequireStepUpWhenFullCoverage(t *testing.T) {
	for _, c := range []struct {
		name   string
		query  string
		authAt time.Time
		want   int
	}{
		{"partial upload, stale session", "", time.Now().Add(-24 * time.Hour), http.StatusNoContent},
		{"coverage=partial, stale session", "?coverage=partial", time.Now().Add(-24 * time.Hour), http.StatusNoContent},
		{"coverage=full, stale session", "?coverage=full&asset_id=x", time.Now().Add(-24 * time.Hour), http.StatusForbidden},
		{"coverage=full twice, stale session", "?coverage=full&coverage=partial", time.Now().Add(-24 * time.Hour), http.StatusForbidden},
		{"coverage=full, fresh session", "?coverage=full&asset_id=x", time.Now(), http.StatusNoContent},
	} {
		t.Run(c.name, func(t *testing.T) {
			withStepUpChecker(t, steppedUpAt(c.authAt))
			withSensitiveOn()
			h := requireStepUpWhenImportCloses()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/imports"+c.query, nil)
			ctx := context.WithValue(req.Context(), middleware.UserIDKey, "u1")
			ctx = context.WithValue(ctx, middleware.SessionIDKey, "s1")
			ctx = context.WithValue(ctx, middleware.TenantIDKey, "t1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != c.want {
				t.Fatalf("%s: %d, want %d (%s)", c.query, rec.Code, c.want, rec.Body.String())
			}
		})
	}
}

// A scan file can carry its own coverage, and then the import closes what the
// file proves gone. Only a holder of findings:verify can close that way, so
// that person re-authenticates; a preview, an uploader without the
// permission, and an API key (which cannot) are not asked.
func TestImportStepUp_WhenTheFileCanClose(t *testing.T) {
	stale := time.Now().Add(-24 * time.Hour)
	verify := []string{"findings:verify"}
	for _, c := range []struct {
		name, query string
		perms       []string
		key         bool
		authAt      time.Time
		want        int
	}{
		{"may close, stale session", "", verify, false, stale, http.StatusForbidden},
		{"may close, fresh session", "", verify, false, time.Now(), http.StatusNoContent},
		{"may close, preview", "?dry_run=true", verify, false, stale, http.StatusNoContent},
		{"may not close", "", nil, false, stale, http.StatusNoContent},
		{"API key", "", verify, true, stale, http.StatusNoContent},
		{"API key, coverage=full", "?coverage=full", verify, true, stale, http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			withStepUpChecker(t, steppedUpAt(c.authAt))
			withSensitiveOn()
			h := requireStepUpWhenImportCloses()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/findings/imports"+c.query, nil)
			ctx := context.WithValue(req.Context(), middleware.UserIDKey, "u1")
			ctx = context.WithValue(ctx, middleware.TenantIDKey, "t1")
			ctx = context.WithValue(ctx, middleware.PermissionsKey, c.perms)
			if c.key {
				ctx = context.WithValue(ctx, middleware.AuthProviderKey, middleware.AuthProviderAPIKey)
			} else {
				ctx = context.WithValue(ctx, middleware.SessionIDKey, "s1")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != c.want {
				t.Fatalf("%d, want %d (%s)", rec.Code, c.want, rec.Body.String())
			}
		})
	}
}
