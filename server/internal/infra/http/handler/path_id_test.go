package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A path id that is not an id names no row: 404, never a 500 from SQL
// (priority rules and compensating controls passed the text to SQL as is).
func TestPathUUID_NotAnIDIsNotFound(t *testing.T) {
	rules := NewPriorityRuleHandler(nil, logger.NewNop())
	controls := NewCompensatingControlHandler(nil, logger.NewNop())
	routes := map[string]http.HandlerFunc{
		"GET rule":       rules.Get,
		"PUT rule":       rules.Update,
		"DELETE rule":    rules.Delete,
		"GET control":    controls.Get,
		"PUT control":    controls.Update,
		"DELETE control": controls.Delete,
		"test control":   controls.RecordTest,
		"link assets":    controls.LinkAssets,
		"link findings":  controls.LinkFindings,
	}
	for name, h := range routes {
		for _, bad := range []string{"not-a-uuid", "1; DROP TABLE x", ""} {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/x", nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", bad)
			ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
			ctx = context.WithValue(ctx, middleware.TenantIDKey, "00000000-0000-0000-0000-0000000000aa")
			rec := httptest.NewRecorder()
			h(rec, req.WithContext(ctx))
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s id=%q: status %d, want 404 (%s)", name, bad, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestCVEParam_CatalogForm(t *testing.T) {
	for in, want := range map[string]string{
		"cve-2021-44228":   "CVE-2021-44228",
		" CVE-2021-44228 ": "CVE-2021-44228",
		"CVE-2021-44228":   "CVE-2021-44228",
		"":                 "",
	} {
		if got := cveParam(in); got != want {
			t.Errorf("cveParam(%q) = %q, want %q", in, got, want)
		}
	}
}
