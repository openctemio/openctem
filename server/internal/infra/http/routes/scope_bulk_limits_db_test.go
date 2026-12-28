package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testneed"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// hiddenProgramsFake answers the private programs the caller may not see.
type hiddenProgramsFake struct {
	mu  sync.Mutex
	ids []shared.ID
}

func (f *hiddenProgramsFake) set(ids ...shared.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids = ids
}

func (f *hiddenProgramsFake) HiddenProgramIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]shared.ID(nil), f.ids...), nil
}

func (f *hiddenProgramsFake) UnknownProgramIDs(ctx context.Context, tenantID, actor shared.ID) ([]shared.ID, error) {
	return f.HiddenProgramIDs(ctx, tenantID, actor)
}

// The bulk preview counts only entries the caller may see: an entry of a
// private program the caller is not part of counts for nothing, as it
// answers not_found to the action itself. Without that, the count would
// tell a member how many of the organization's assets the hidden program's
// scope covers.
func TestScopeBulkPreview_HiddenProgramEntriesCountForNothing_DB(t *testing.T) {
	hidden := &hiddenProgramsFake{}
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, unrestrictedScope{})
		s.SetEntryImpact(cov)
		sh.SetHiddenPrograms(hidden)
	})
	org := h.tenant()
	owner := h.member(org, "owner")
	ctx := context.Background()

	group, program := shared.NewID().String(), shared.NewID()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'bp-program', $3)`, group, org, "bp-"+group)
	h.exec(`INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility, group_id) VALUES ($1, $2, 'bp-p', repeat('a', 64), 'private', $3)`,
		program.String(), org, group)
	var progEntry, ownEntry string
	if err := h.db.QueryRowContext(ctx, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin, authorization_source, program_id)
		VALUES ($1, 'domain', '*.hidden-prog.example', 'active', 'manual', 'program', $2) RETURNING id`, org, program.String()).Scan(&progEntry); err != nil {
		t.Fatal(err)
	}
	if err := h.db.QueryRowContext(ctx, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin)
		VALUES ($1, 'domain', '*.own-entry.example', 'active', 'manual') RETURNING id`, org).Scan(&ownEntry); err != nil {
		t.Fatal(err)
	}
	h.exec(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1, 'a.hidden-prog.example', 'subdomain', 'active')`, org)
	h.exec(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1, 'a.own-entry.example', 'subdomain', 'active')`, org)

	preview := func(ids ...string) handler.BulkScopeTargetPreviewResponse {
		t.Helper()
		raw, _ := json.Marshal(ids)
		var out handler.BulkScopeTargetPreviewResponse
		body := h.expect(owner, http.MethodPost, "/api/v1/scope/targets/bulk/preview", `{"action":"deactivate","target_ids":`+string(raw)+`}`, http.StatusOK)
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// A program member sees the entry, and it counts.
	hidden.set()
	if p := preview(progEntry, ownEntry); p.AssetsLeaving != 2 {
		t.Fatalf("visible program entry: leaving = %+v, want 2", p)
	}
	// Hidden: only the caller's own entry counts.
	hidden.set(program)
	if p := preview(progEntry, ownEntry); p.AssetsLeaving != 1 {
		t.Fatalf("hidden program entry counted: leaving = %+v, want 1", p)
	}
	if p := preview(progEntry); p.AssetsLeaving != 0 || p.Unknown {
		t.Fatalf("only a hidden program entry: %+v, want 0", p)
	}
}

// The bulk routes and the shared provider filter take the scope check
// budget (30 a minute per member by default): a member past it gets 429;
// a plain list read without ?provider= does not.
func TestScopeBulkRoutes_TakeTheScopeCheckBudget_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, _ *handler.ScopeHandler, db *postgres.DB) {
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, unrestrictedScope{})
		s.SetEntryImpact(cov)
	})
	if scanTriggerLimiter == nil {
		testneed.Skipf(t, "the route registration built no scope check limiter")
	}
	org := h.tenant()
	cases := []struct {
		name, method, path, body string
	}{
		{"preview", http.MethodPost, "/api/v1/scope/targets/bulk/preview", `{"action":"deactivate","target_ids":["` + shared.NewID().String() + `"]}`},
		{"actions", http.MethodPost, "/api/v1/scope/targets/bulk/actions", `{"action":"add_tags","tags":["x"],"target_ids":["` + shared.NewID().String() + `"]}`},
		{"providers", http.MethodGet, "/api/v1/scope/targets/providers", ""},
		{"provider filter", http.MethodGet, "/api/v1/scope/targets/?provider=nobody", ""},
		{"entry preview", http.MethodPost, "/api/v1/scope/targets/preview", `{"target_type":"domain","pattern":"*.example.com"}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := h.member(org, "owner")
			limited := false
			for range 40 {
				if st, _ := h.do(u, c.method, c.path, c.body); st == http.StatusTooManyRequests {
					limited = true
					break
				}
			}
			if !limited {
				t.Fatalf("%s: 40 calls in a row were never limited", c.path)
			}
		})
	}
	t.Run("plain list is not limited", func(t *testing.T) {
		u := h.member(org, "owner")
		for i := range 40 {
			if st, _ := h.do(u, http.MethodGet, "/api/v1/scope/targets/", ""); st != http.StatusOK {
				t.Fatalf("plain list call %d = %d, want 200", i, st)
			}
		}
	})
}
