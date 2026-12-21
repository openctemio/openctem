package routes

import (
	"encoding/json"
	"net/http"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
)

// The add preview says how many known assets a new entry would bring into
// scope: the organization's own not-covered assets under the pattern, never
// another organization's, never an excluded one, and nothing when the count
// is not wired (the rest of the preview still answers).
func TestScopeEntryPreview_CountsAssetsEntering_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, _ *handler.ScopeHandler, db *postgres.DB) {
		cov := postgres.NewScopeCoverageRepository(db)
		s.SetCoverage(cov, unrestrictedScope{})
		s.SetEntryImpact(cov)
	})
	org, other := h.tenant(), h.tenant()
	owner := h.member(org, "owner")
	for _, name := range []string{"a.preview-new.example", "b.preview-new.example", "gone.preview-new.example"} {
		h.exec(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1, $2, 'subdomain', 'active')`, org, name)
	}
	// Already in scope through an entry in effect: it does not enter again.
	h.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status, origin) VALUES ($1, 'domain', 'b.preview-new.example', 'active', 'manual')`, org)
	// Out of scope: an exclusion always wins.
	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at)
		VALUES ($1, 'domain', 'gone.preview-new.example', 'test', 'active', now())`, org)
	// Another organization's assets under the same name never count.
	for _, name := range []string{"x.preview-new.example", "y.preview-new.example"} {
		h.exec(`INSERT INTO assets (tenant_id, name, asset_type, status) VALUES ($1, $2, 'subdomain', 'active')`, other, name)
	}

	var out handler.ScopeEntryPreviewResponse
	body := h.expect(owner, http.MethodPost, "/api/v1/scope/targets/preview", `{"target_type":"domain","pattern":"*.preview-new.example"}`, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.AssetsEntering == nil || *out.AssetsEntering != 1 {
		t.Fatalf("assets entering = %v, want 1 (only a.preview-new.example): %s", out.AssetsEntering, body)
	}

	// An invalid pattern is refused before anything is counted.
	h.expect(owner, http.MethodPost, "/api/v1/scope/targets/preview", `{"target_type":"nonsense","pattern":"a.example.com"}`, http.StatusBadRequest)
}

// Without the impact counter the preview still answers, with no asset count
// (never a guessed zero).
func TestScopeEntryPreview_NoCounterNoCount_DB(t *testing.T) {
	h := newChangeAuditHarness(t)
	org := h.tenant()
	owner := h.member(org, "owner")
	var out handler.ScopeEntryPreviewResponse
	body := h.expect(owner, http.MethodPost, "/api/v1/scope/targets/preview", `{"target_type":"domain","pattern":"*.preview-none.example"}`, http.StatusOK)
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	if out.AssetsEntering != nil {
		t.Fatalf("assets entering = %d without a counter, want absent", *out.AssetsEntering)
	}
}
