package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type suggestionFixture struct {
	*deleteAuditFixture
	h *RelationshipSuggestionHandler
}

func newSuggestionFixture(t *testing.T) *suggestionFixture {
	t.Helper()
	f := newDeleteAuditFixture(t)
	svc := assetapp.NewRelationshipSuggestionService(
		postgres.NewRelationshipSuggestionRepository(f.pg),
		postgres.NewAssetRepository(f.pg),
		postgres.NewAssetRelationshipRepository(f.pg),
		logger.NewNop(),
	)
	h := NewRelationshipSuggestionHandler(svc, logger.NewNop())
	h.SetAuditService(f.auditSvc)
	return &suggestionFixture{deleteAuditFixture: f, h: h}
}

func (f *suggestionFixture) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.db.ExecContext(context.Background(), q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func (f *suggestionFixture) asset(t *testing.T, tenant, typ, name, props string) string {
	t.Helper()
	id := shared.NewID().String()
	f.exec(t, `INSERT INTO assets (id, tenant_id, name, asset_type, properties) VALUES ($1,$2,$3,$4,$5::jsonb)`,
		id, tenant, name, typ, props)
	return id
}

func (f *suggestionFixture) suggestion(t *testing.T, tenant, source, target, relType, origin string) string {
	t.Helper()
	id := shared.NewID().String()
	f.exec(t, `INSERT INTO relationship_suggestions
		(id, tenant_id, source_asset_id, target_asset_id, relationship_type, reason, confidence, origin)
		VALUES ($1,$2,$3,$4,$5,'seeded',0.8,$6)`, id, tenant, source, target, relType, origin)
	return id
}

func (f *suggestionFixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func (f *suggestionFixture) state(t *testing.T, id string) (status, relType string) {
	t.Helper()
	err := f.db.QueryRowContext(context.Background(), `SELECT status, relationship_type FROM relationship_suggestions WHERE id=$1`, id).
		Scan(&status, &relType)
	if err != nil {
		return "gone", ""
	}
	return status, relType
}

func (f *suggestionFixture) relationships(t *testing.T, source, target string) int {
	t.Helper()
	return f.count(t, `SELECT COUNT(*) FROM asset_relationships WHERE source_asset_id=$1 AND target_asset_id=$2`,
		source, target)
}

func (f *suggestionFixture) call(fn http.HandlerFunc, tenant, id, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	var params []string
	if id != "" {
		params = []string{"id", id}
	}
	fn(w, f.req(http.MethodPost, "/", tenant, []byte(body), params...))
	return w
}

func TestApproveChecksAllowedPair(t *testing.T) {
	f := newSuggestionFixture(t)
	ip := f.asset(t, f.tenantA, "ip_address", "192.0.2.1", `{}`)
	dom := f.asset(t, f.tenantA, "domain", "a.example.com", `{}`)
	bad := f.suggestion(t, f.tenantA, ip, dom, "contains", "platform")

	w := f.call(f.h.Approve, f.tenantA, bad, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("approve of a pair the registry refuses: %d %s", w.Code, w.Body.String())
	}
	if status, _ := f.state(t, bad); status != "pending" {
		t.Errorf("suggestion is %s, want pending", status)
	}
	if n := f.relationships(t, ip, dom); n != 0 {
		t.Errorf("%d relationships created", n)
	}

	// Another organization's suggestion does not exist for the caller.
	bSrc := f.asset(t, f.tenantB, "domain", "b.example.com", `{}`)
	bTgt := f.asset(t, f.tenantB, "subdomain", "x.b.example.com", `{}`)
	foreign := f.suggestion(t, f.tenantB, bSrc, bTgt, "contains", "platform")
	if w := f.call(f.h.Approve, f.tenantA, foreign, ""); w.Code != http.StatusNotFound {
		t.Errorf("cross-tenant approve: %d, want 404", w.Code)
	}
	if n := f.relationships(t, bSrc, bTgt); n != 0 {
		t.Errorf("cross-tenant approve created %d relationships", n)
	}
}

func TestChangeTypeChecksAllowedPair(t *testing.T) {
	f := newSuggestionFixture(t)
	dom := f.asset(t, f.tenantA, "domain", "a.example.com", `{}`)
	sub := f.asset(t, f.tenantA, "subdomain", "x.a.example.com", `{}`)
	id := f.suggestion(t, f.tenantA, dom, sub, "contains", "platform")

	w := f.call(f.h.UpdateType, f.tenantA, id, `{"relationship_type":"runs_on"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("change to a type the pair cannot have: %d %s", w.Code, w.Body.String())
	}
	if _, relType := f.state(t, id); relType != "contains" {
		t.Errorf("type became %s", relType)
	}

	if w := f.call(f.h.UpdateType, f.tenantA, id, `{"relationship_type":"exposes"}`); w.Code != http.StatusBadRequest {
		t.Errorf("domain exposes subdomain: %d, want 400", w.Code)
	}
	if w := f.call(f.h.UpdateType, f.tenantB, id, `{"relationship_type":"contains"}`); w.Code != http.StatusNotFound {
		t.Errorf("cross-tenant change: %d, want 404", w.Code)
	}
	if got := f.total(t, "asset_relationship.suggestion_updated"); got != 0 {
		t.Errorf("refused changes left %d audit entries", got)
	}
}

func TestApproveAllReportsOnlyCreated(t *testing.T) {
	f := newSuggestionFixture(t)
	dom := f.asset(t, f.tenantA, "domain", "a.example.com", `{}`)
	sub := f.asset(t, f.tenantA, "subdomain", "x.a.example.com", `{}`)
	ip := f.asset(t, f.tenantA, "ip_address", "192.0.2.1", `{}`)
	good := f.suggestion(t, f.tenantA, dom, sub, "contains", "platform")
	bad := f.suggestion(t, f.tenantA, ip, dom, "contains", "platform")

	w := f.call(f.h.ApproveAll, f.tenantA, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("approve all: %d %s", w.Code, w.Body.String())
	}
	var res struct {
		Count       int `json:"count"`
		FailedCount int `json:"failed_count"`
		Failed      []struct {
			ID         string `json:"id"`
			SourceName string `json:"source_asset_name"`
			TargetName string `json:"target_asset_name"`
			Error      string `json:"error"`
		} `json:"failed"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Count != 1 || res.FailedCount != 1 || len(res.Failed) != 1 {
		t.Fatalf("response %s: want count 1 and one failed", w.Body.String())
	}
	if got := res.Failed[0]; got.ID != bad || got.SourceName != "192.0.2.1" || got.TargetName != "a.example.com" || got.Error == "" {
		t.Errorf("failed entry = %+v", got)
	}
	if status, _ := f.state(t, good); status != "approved" {
		t.Errorf("created one is %s", status)
	}
	if status, _ := f.state(t, bad); status != "pending" {
		t.Errorf("failed one is %s, want pending", status)
	}
	if n := f.relationships(t, dom, sub); n != 1 {
		t.Errorf("allowed pair has %d relationships", n)
	}
	if n := f.relationships(t, ip, dom); n != 0 {
		t.Errorf("refused pair has %d relationships", n)
	}
}

func TestGenerateKeepsOtherOrigins(t *testing.T) {
	f := newSuggestionFixture(t)
	dom := f.asset(t, f.tenantA, "domain", "example.com", `{}`)
	sub := f.asset(t, f.tenantA, "subdomain", "x.example.com", `{}`)
	changed := f.asset(t, f.tenantA, "subdomain", "y.example.com", `{}`)
	dismissedSub := f.asset(t, f.tenantA, "subdomain", "z.example.com", `{}`)
	repo := f.asset(t, f.tenantA, "repository", "git.example.com/app", `{}`)
	img := f.asset(t, f.tenantA, "container", "registry.example.com/app", `{}`)
	host := f.asset(t, f.tenantA, "host", "host-1", `{}`)
	app := f.asset(t, f.tenantA, "application", "app.example.com", `{}`)

	// Made by CI and by graph enrichment: not this generator's.
	ci := f.suggestion(t, f.tenantA, repo, img, "contains", "ci")
	enriched := f.suggestion(t, f.tenantA, app, host, "runs_on", "platform")
	// A person's decisions.
	kept := f.suggestion(t, f.tenantA, dom, changed, "contains", "platform")
	if w := f.call(f.h.UpdateType, f.tenantA, kept, `{"relationship_type":"contains"}`); w.Code != http.StatusOK {
		t.Fatalf("change type: %d %s", w.Code, w.Body.String())
	}
	dismissed := f.suggestion(t, f.tenantA, dom, dismissedSub, "contains", "platform")
	if w := f.call(f.h.Dismiss, f.tenantA, dismissed, ""); w.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", w.Code, w.Body.String())
	}
	// Stale: the generator made it and no longer would.
	stale := f.suggestion(t, f.tenantA, sub, dom, "resolves_to", "platform")
	// Another organization's pending suggestion.
	bSrc := f.asset(t, f.tenantB, "domain", "b.example.com", `{}`)
	bTgt := f.asset(t, f.tenantB, "subdomain", "x.b.example.com", `{}`)
	foreign := f.suggestion(t, f.tenantB, bSrc, bTgt, "contains", "platform")

	if w := f.call(f.h.Generate, f.tenantA, "", ""); w.Code != http.StatusOK {
		t.Fatalf("generate: %d %s", w.Code, w.Body.String())
	}
	for name, id := range map[string]string{"ci": ci, "enriched": enriched, "kept": kept, "foreign": foreign} {
		if status, _ := f.state(t, id); status != "pending" {
			t.Errorf("%s suggestion is %s, want pending", name, status)
		}
	}
	if status, _ := f.state(t, dismissed); status != "dismissed" {
		t.Errorf("dismissed suggestion is %s", status)
	}
	if status, _ := f.state(t, stale); status != "gone" {
		t.Errorf("stale generated suggestion is %s, want removed", status)
	}
	if n := f.count(t, `SELECT COUNT(*) FROM relationship_suggestions
		WHERE tenant_id=$1 AND target_asset_id=$2 AND status='pending' AND origin='platform'`, f.tenantA, sub); n != 1 {
		t.Errorf("generated suggestions for x.example.com: %d, want 1", n)
	}
}

func TestSuggestionDecisionsAreAudited(t *testing.T) {
	f := newSuggestionFixture(t)
	dom := f.asset(t, f.tenantA, "domain", "example.com", `{}`)
	sub := f.asset(t, f.tenantA, "subdomain", "x.example.com", `{}`)
	id := f.suggestion(t, f.tenantA, dom, sub, "contains", "platform")

	// Another organization's id leaves no entry anywhere.
	if w := f.call(f.h.Dismiss, f.tenantB, id, ""); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant dismiss: %d", w.Code)
	}
	if w := f.call(f.h.UpdateType, f.tenantA, id, `{"relationship_type":"contains"}`); w.Code != http.StatusOK {
		t.Fatalf("change type: %d %s", w.Code, w.Body.String())
	}
	if w := f.call(f.h.Dismiss, f.tenantA, id, ""); w.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", w.Code, w.Body.String())
	}
	if w := f.call(f.h.Generate, f.tenantA, "", ""); w.Code != http.StatusOK {
		t.Fatalf("generate: %d %s", w.Code, w.Body.String())
	}
	for action, resourceID := range map[auditdom.Action]string{
		"asset_relationship.suggestion_updated":    id,
		"asset_relationship.suggestion_dismissed":  id,
		"asset_relationship.suggestions_generated": "",
	} {
		got := f.entries(t, f.tenantA, action)
		if len(got) != 1 || f.total(t, action) != 1 {
			t.Errorf("%s: %d entries, want 1 in the caller's tenant only", action, len(got))
			continue
		}
		if got[0].resourceID != resourceID || got[0].actor != f.userID {
			t.Errorf("%s entry = %+v", action, got[0])
		}
	}
}
