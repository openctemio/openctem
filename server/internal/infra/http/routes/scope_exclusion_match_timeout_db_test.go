package routes

import (
	"context"
	"net/http"
	"strings"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// slowMatches is a count of matched assets that runs out of time.
type slowMatches struct{}

func (slowMatches) ExclusionMatches(context.Context, shared.ID, *shared.DataScope, []scopeapp.BulkExclusionItem) ([]scopeapp.ExclusionMatch, error) {
	return nil, scopeapp.ErrExclusionMatchTimeout
}

func (slowMatches) ExclusionAssetCounts(context.Context, shared.ID, *shared.DataScope, []scopeapp.BulkExclusionItem) ([]scopeapp.ExclusionMatch, error) {
	return nil, scopeapp.ErrExclusionMatchTimeout
}

// When counting what an exclusion matches runs out of time, the answer says
// so (503 and a code), and nothing is saved: not the new exclusion, not one
// of a bulk request, not the new reason of an existing one.
func TestScopeExclusionSave_MatchTimeoutSavesNothing_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, _ *handler.ScopeHandler, db *postgres.DB) {
		s.SetCoverage(postgres.NewScopeCoverageRepository(db), unrestrictedScope{})
		s.SetExclusionMatches(slowMatches{})
	})
	org := h.tenant()
	owner := h.member(org, "owner")
	var kept string
	if err := h.db.QueryRowContext(t.Context(), `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, kind)
		VALUES ($1, 'domain', 'kept.example.com', 'before', 'active', 'a', now(), 'c', 'do_not_scan') RETURNING id::text`, org).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	const items = `"items":[{"exclusion_type":"domain","pattern":"one.example.com"},{"exclusion_type":"domain","pattern":"two.example.com"}]`
	for _, c := range []struct{ name, method, path, body string }{
		{"one", http.MethodPost, "/api/v1/scope/exclusions", `{"exclusion_type":"domain","pattern":"*.example.com","reason":"r","kind":"not_ours"}`},
		{"many", http.MethodPost, "/api/v1/scope/exclusions/bulk", `{"reason":"r","kind":"not_ours",` + items + `}`},
		{"change", http.MethodPut, "/api/v1/scope/exclusions/" + kept, `{"reason":"after","kind":"not_ours"}`},
	} {
		body := h.expect(owner, c.method, c.path, c.body, http.StatusServiceUnavailable)
		if !strings.Contains(body, `"code":"`+scopeapp.CodeExclusionMatchTimeout+`"`) || !strings.Contains(body, "nothing was saved") {
			t.Errorf("%s: %s", c.name, body)
		}
	}
	// A request that only reads does not speak of saving.
	for _, c := range []struct{ name, method, path, body string }{
		{"preview", http.MethodPost, "/api/v1/scope/exclusions/bulk/preview", `{` + items + `}`},
		{"counts", http.MethodGet, "/api/v1/scope/exclusions/assets?ids=" + kept, ""},
	} {
		body := h.expect(owner, c.method, c.path, c.body, http.StatusServiceUnavailable)
		if !strings.Contains(body, `"code":"`+scopeapp.CodeExclusionCountTimeout+`"`) || strings.Contains(body, "saved") {
			t.Errorf("%s: %s", c.name, body)
		}
	}
	var rows int
	var reason, kind string
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*), max(reason), max(kind) FROM scope_exclusions WHERE tenant_id = $1`, org).Scan(&rows, &reason, &kind); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || reason != "before" || kind != "do_not_scan" {
		t.Errorf("saved: %d rows, %q, %q", rows, reason, kind)
	}
}
