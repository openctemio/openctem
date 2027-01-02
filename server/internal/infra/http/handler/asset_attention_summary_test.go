package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// facetRepo is an asset repository that only counts.
type facetRepo struct {
	assetdom.Repository
	counts []assetdom.CappedCount
	err    error
	wheres []*filterspec.Where
}

func (f *facetRepo) CountCapped(_ context.Context, ws []*filterspec.Where) ([]assetdom.CappedCount, error) {
	f.wheres = ws
	return f.counts, f.err
}

type fakeSuggestions struct {
	n   int64
	err error
}

func (f fakeSuggestions) CountPending(context.Context, string) (int64, error) { return f.n, f.err }

type fakeDedup struct {
	n      int64
	capped bool
}

func (f fakeDedup) CountPendingReviews(context.Context, string) (int64, bool, error) {
	return f.n, f.capped, nil
}

type fakeModules struct{ readable bool }

func (f fakeModules) IsReadable(context.Context, string, string) bool { return f.readable }

func callAttention(t *testing.T, repo *facetRepo, setup func(*AssetHandler)) (int, map[string]map[string]any) {
	t.Helper()
	h := NewAssetHandler(assetapp.NewAssetService(repo, logger.NewNop()), nil, logger.NewNop())
	setup(h)
	ctx := context.WithValue(context.Background(), middleware.TenantIDKey, shared.NewID().String())
	ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/assets/attention/summary", nil)
	rec := httptest.NewRecorder()
	h.AttentionSummary(rec, req)
	var out map[string]map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAttentionSummary_ReportsEveryReasonFromOneCountEach(t *testing.T) {
	repo := &facetRepo{counts: []assetdom.CappedCount{{Total: 1}, {Total: 2}, {Total: 3}, {Total: 4}, {Total: assetdom.CountCap, Capped: true},
		{Total: 7}, {Total: 8}, {Total: 10}, {Total: 9}, {Total: 20}}}
	code, out := callAttention(t, repo, func(h *AssetHandler) {
		h.SetAttentionSources(fakeSuggestions{n: 6}, fakeDedup{n: 100, capped: true}, fakeModules{readable: true})
	})
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	want := map[string]float64{"validate_primary": 1, "decide_monitoring": 2, "unscanned": 3, "no_owner": 4, "context": assetdom.CountCap,
		"missing_details": 7, "missing_link": 8, "owner_not_confirmed": 10, "not_seen_lately": 9, "assets": 20, "relationships": 6, "duplicates": 100}
	for id, n := range want {
		if got, _ := out[id]["count"].(float64); got != n {
			t.Errorf("%s = %v, want %v", id, out[id]["count"], n)
		}
	}
	if out["context"]["capped"] != true || out["duplicates"]["capped"] != true || out["no_owner"]["capped"] != nil {
		t.Errorf("capped flags wrong: %v", out)
	}
	// One count per reason plus the not-seen-lately figure and the inventory, each a compiled
	// filter that starts with the tenant.
	if len(repo.wheres) != len(assetlist.AttentionReasons)+2 {
		t.Fatalf("wheres = %d", len(repo.wheres))
	}
	for i, w := range repo.wheres {
		if !strings.HasPrefix(w.SQL, assetlist.Fields.TenantSQL+" = $") {
			t.Errorf("count %d: filter does not start with the tenant: %.80s", i, w.SQL)
		}
	}
}

func TestAttentionSummary_LeavesOutWhatIsOffOrNotWired(t *testing.T) {
	repo := &facetRepo{counts: make([]assetdom.CappedCount, len(assetlist.AttentionReasons)+2)}
	_, off := callAttention(t, repo, func(h *AssetHandler) {
		h.SetAttentionSources(fakeSuggestions{n: 9}, fakeDedup{n: 1}, fakeModules{readable: false})
	})
	if _, ok := off["relationships"]; ok {
		t.Errorf("relationships listed with the module off: %v", off)
	}
	if off["duplicates"]["count"] != float64(1) {
		t.Errorf("duplicates = %v", off["duplicates"])
	}
	_, none := callAttention(t, repo, func(*AssetHandler) {})
	if _, ok := none["relationships"]; ok {
		t.Errorf("unwired relationships listed: %v", none)
	}
	if _, ok := none["duplicates"]; ok {
		t.Errorf("unwired duplicates listed: %v", none)
	}
	if _, ok := none["no_owner"]; !ok {
		t.Errorf("asset reasons missing: %v", none)
	}
}

func TestAttentionSummary_Errors(t *testing.T) {
	timeout := &facetRepo{err: assetdom.ErrQueryTimeout}
	if code, _ := callAttention(t, timeout, func(*AssetHandler) {}); code != http.StatusServiceUnavailable {
		t.Errorf("timeout = %d, want 503", code)
	}
	ok := &facetRepo{counts: make([]assetdom.CappedCount, len(assetlist.AttentionReasons)+2)}
	if code, _ := callAttention(t, ok, func(h *AssetHandler) {
		h.SetAttentionSources(fakeSuggestions{err: errors.New("boom")}, nil, nil)
	}); code != http.StatusInternalServerError {
		t.Errorf("source failure = %d, want 500", code)
	}
}

type fakeAttentionScope struct {
	declared bool
	err      error
	asked    *int
}

func (f fakeAttentionScope) ScopeDeclared(*http.Request) (bool, error) {
	if f.asked != nil {
		*f.asked++
	}
	return f.declared, f.err
}

func TestAttentionSummary_ScopeDeclaredOnlyForWhoMayReadScope(t *testing.T) {
	counts := make([]assetdom.CappedCount, len(assetlist.AttentionReasons)+2)
	tenantID := shared.NewID().String()
	// The summary itself, as an administrator: the field carries the answer.
	for _, want := range []bool{true, false} {
		h := NewAssetHandler(assetapp.NewAssetService(&facetRepo{counts: counts}, logger.NewNop()), nil, logger.NewNop())
		h.SetAttentionScope(fakeAttentionScope{declared: want})
		ctx := context.WithValue(context.Background(), middleware.TenantIDKey, tenantID)
		ctx = context.WithValue(ctx, middleware.IsAdminKey, true)
		rec := httptest.NewRecorder()
		h.AttentionSummary(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/assets/attention/summary", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if got, ok := out["scope_declared"]; !ok || got != want {
			t.Errorf("scope_declared = %v (sent %v), want %v", got, ok, want)
		}
	}

	// A member: the gates of GET /scope/targets.
	gate := func(perms []string, s fakeAttentionScope, readable bool) *bool {
		h := NewAssetHandler(nil, nil, logger.NewNop())
		h.SetAttentionSources(nil, nil, fakeModules{readable: readable})
		h.SetAttentionScope(s)
		ctx := context.WithValue(context.Background(), middleware.TenantIDKey, tenantID)
		ctx = context.WithValue(ctx, middleware.PermissionsKey, perms)
		return h.scopeDeclared(httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil), tenantID)
	}
	read := []string{permission.AssetsRead.String(), permission.ScopeRead.String()}
	if v := gate(read, fakeAttentionScope{declared: true}, true); v == nil || !*v {
		t.Errorf("with scope:read: scope_declared = %v, want true", v)
	}
	asked := 0
	if v := gate([]string{permission.AssetsRead.String()}, fakeAttentionScope{declared: true, asked: &asked}, true); v != nil || asked != 0 {
		t.Errorf("without scope:read: scope_declared = %v, asked %d", v, asked)
	}
	if v := gate(read, fakeAttentionScope{declared: true, asked: &asked}, false); v != nil || asked != 0 {
		t.Errorf("with the scope module off: scope_declared = %v, asked %d", v, asked)
	}
	if v := gate(read, fakeAttentionScope{err: errors.New("boom")}, true); v != nil {
		t.Errorf("on an error: scope_declared = %v", v)
	}
}
