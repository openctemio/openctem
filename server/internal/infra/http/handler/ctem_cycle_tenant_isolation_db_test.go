package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Another tenant reaches none of a cycle's rows: every read answers 404 (or
// the 400 a state change gives an unknown cycle) and every write changes
// nothing. The repository carries the tenant on the child tables too, which
// have no tenant_id of their own, so a call that skips the handler's
// existence check still cannot touch another tenant's links or snapshot.
func TestCTEMCycle_OtherTenantGetsNotFoundAndChangesNothing(t *testing.T) {
	db := openCycleDB(t)
	ctx := context.Background()
	owner := seedHandlerTenant(ctx, t, db)
	other := seedHandlerTenant(ctx, t, db)
	pdb := &postgres.DB{DB: db}
	repo := postgres.NewCTEMCycleRepository(pdb)
	h := NewCTEMCycleHandler(repo, postgres.NewCTEMCycleMetricsRepository(pdb), logger.NewNop()).
		WithDataScope(unrestrictedDataScope())

	var cycleID, profileID, otherProfileID, assetID string
	if err := db.QueryRowContext(ctx,
		`INSERT INTO ctem_cycles (tenant_id, name, status, created_by) VALUES ($1, 'owned', 'planning', gen_random_uuid()) RETURNING id`,
		owner).Scan(&cycleID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO attacker_profiles (tenant_id, name, profile_type) VALUES ($1, 'owned profile', 'custom') RETURNING id`,
		owner).Scan(&profileID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO attacker_profiles (tenant_id, name, profile_type) VALUES ($1, 'other profile', 'custom') RETURNING id`,
		other).Scan(&otherProfileID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO assets (tenant_id, name, asset_type) VALUES ($1, 'owned.example.com', 'domain') RETURNING id`,
		owner).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO ctem_cycle_attacker_profiles (cycle_id, profile_id) VALUES ($1, $2)`, cycleID, profileID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO ctem_cycle_scope_snapshots (cycle_id, asset_id) VALUES ($1, $2)`, cycleID, assetID); err != nil {
		t.Fatal(err)
	}

	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	links := func() int {
		return count(`SELECT count(*) FROM ctem_cycle_attacker_profiles WHERE cycle_id = $1`, cycleID)
	}
	state := func() string {
		t.Helper()
		var s string
		if err := db.QueryRowContext(ctx, `SELECT name || '/' || status FROM ctem_cycles WHERE id = $1`, cycleID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	call := func(fn http.HandlerFunc, method, path string, body any, params map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := cycleBodyRequest(method, path, other, cycleID, body)
		if rctx := chi.RouteContext(req.Context()); rctx != nil {
			for k, v := range params {
				rctx.URLParams.Add(k, v)
			}
		}
		w := httptest.NewRecorder()
		fn(w, req)
		return w
	}
	base := "/api/v1/ctem-cycles/" + cycleID

	// Reads: 404.
	for name, fn := range map[string]http.HandlerFunc{
		"get": h.Get, "scope": h.GetScope, "profiles": h.ListProfiles, "metrics": h.GetMetrics,
	} {
		if w := call(fn, http.MethodGet, base, nil, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s by another tenant = %d %s, want 404", name, w.Code, w.Body.String())
		}
	}

	// Link and unlink: 404, the links stay as they are.
	if w := call(h.LinkProfile, http.MethodPost, base+"/profiles",
		map[string]any{"profile_ids": []string{otherProfileID, profileID}}, nil); w.Code != http.StatusNotFound {
		t.Errorf("link by another tenant = %d %s, want 404", w.Code, w.Body.String())
	}
	if w := call(h.UnlinkProfile, http.MethodDelete, base+"/profiles/"+profileID, nil,
		map[string]string{"profileId": profileID}); w.Code != http.StatusNotFound {
		t.Errorf("unlink by another tenant = %d %s, want 404", w.Code, w.Body.String())
	}
	if n := links(); n != 1 {
		t.Fatalf("links after another tenant's link and unlink = %d, want 1", n)
	}

	// State changes: the 400 of an unknown cycle, the cycle unchanged.
	for name, c := range map[string]struct {
		fn   http.HandlerFunc
		body any
	}{
		"update":     {h.Update, map[string]any{"name": "taken over"}},
		"activate":   {h.Activate, nil},
		"review":     {h.StartReview, nil},
		"close":      {h.Close, nil},
		"refinement": {h.UpdateScopeRefinement, map[string]any{"scope_refinement_notes": "x"}},
	} {
		if w := call(c.fn, http.MethodPost, base, c.body, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%s by another tenant = %d %s, want 400", name, w.Code, w.Body.String())
		}
	}
	if s := state(); s != "owned/planning" {
		t.Fatalf("cycle after another tenant's writes = %s", s)
	}
	if n := count(`SELECT count(*) FROM ctem_cycle_scope_snapshots WHERE cycle_id = $1`, cycleID); n != 1 {
		t.Fatalf("snapshot rows after another tenant's activate = %d, want 1", n)
	}

	// The repository on its own, past the handler's existence check.
	otherID := shared.MustIDFromString(other)
	cid := shared.MustIDFromString(cycleID)
	pid := shared.MustIDFromString(profileID)
	if err := repo.UnlinkProfile(ctx, otherID, cid, pid); err != nil {
		t.Fatal(err)
	}
	if err := repo.LinkProfiles(ctx, otherID, cid, []shared.ID{shared.MustIDFromString(otherProfileID)}); err != nil {
		t.Fatal(err)
	}
	if n := links(); n != 1 {
		t.Fatalf("links after another tenant's repository calls = %d, want 1", n)
	}
	if got, err := repo.ListProfiles(ctx, otherID, cid); err != nil || len(got) != 0 {
		t.Fatalf("another tenant's profile list = %d (%v), want none", len(got), err)
	}
	if got, err := repo.ListScope(ctx, otherID, cid); err != nil || len(got) != 0 {
		t.Fatalf("another tenant's scope list = %d (%v), want none", len(got), err)
	}
	if _, _, err := repo.Activate(ctx, otherID, cid, nil); err == nil {
		t.Fatal("another tenant activated the cycle")
	}

	// The owner still unlinks its own profile.
	w := httptest.NewRecorder()
	req := cycleRequest(http.MethodDelete, base+"/profiles/"+profileID, owner, cycleID)
	chi.RouteContext(req.Context()).URLParams.Add("profileId", profileID)
	h.UnlinkProfile(w, req)
	if w.Code != http.StatusNoContent || links() != 0 {
		t.Fatalf("owner unlink = %d, links %d", w.Code, links())
	}
}
