package routes

import (
	"net/http"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The review and on/off routes of scope entries and exclusions answer
// another organization's administrator 404 (no existence oracle) and leave
// the row as it was: approve, reject, activate and deactivate of an entry,
// approve, reject and activate of an exclusion. Under Strict so the rows
// are pending and every route has something to change.
func TestScopeReviewRoutes_CrossTenant_DB(t *testing.T) {
	h := newChangeAuditHarness(t, func(s *scopeapp.Service, sh *handler.ScopeHandler, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		sh.SetSettingsStore(ts)
		s.SetEntryPolicy(ts, postgres.NewMemberLifecycleRepository(db), nil)
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		s.SetGovernance(pol)
	})
	org, other := h.tenant(), h.tenant()
	h.member(org, "owner")
	admin := h.member(org, "admin")
	h.member(org, "admin")
	otherOwner := h.member(other, "owner")
	otherAdmin := h.member(other, "admin")
	for _, tid := range []string{org, other} {
		h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}', '{"mode":"strict"}') WHERE id = $1`, tid)
	}

	entry := settingsOf(t, h.expect(admin, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"*.review.cross.example.com"}`, http.StatusCreated))
	if entry["status"] != "pending" {
		t.Fatalf("Strict: the entry should wait for approval: %v", entry)
	}
	entryID, _ := entry["id"].(string)
	excl := settingsOf(t, h.expect(admin, http.MethodPost, "/api/v1/scope/exclusions",
		`{"exclusion_type":"domain","pattern":"fragile.review.cross.example.com","reason":"fragile host"}`, http.StatusCreated))
	if excl["status"] != "pending" {
		t.Fatalf("Strict: the exclusion should wait for review: %v", excl)
	}
	exclID, _ := excl["id"].(string)

	targets := "/api/v1/scope/targets/" + entryID
	exclusions := "/api/v1/scope/exclusions/" + exclID
	for _, u := range []policyUser{otherAdmin, otherOwner} {
		for _, path := range []string{
			targets + "/approve", targets + "/reject", targets + "/activate", targets + "/deactivate",
			exclusions + "/approve", exclusions + "/reject", exclusions + "/activate",
		} {
			h.expect(u, http.MethodPost, path, "", http.StatusNotFound)
		}
	}

	// Nothing changed in the owning organization.
	got := settingsOf(t, h.expect(admin, http.MethodGet, targets, "", http.StatusOK))
	if got["status"] != "pending" {
		t.Fatalf("another organization changed the entry: %v", got)
	}
	if a, _ := got["approvals"].([]any); len(a) != 0 {
		t.Fatalf("another organization approved the entry: %v", got["approvals"])
	}
	gotExcl := settingsOf(t, h.expect(admin, http.MethodGet, exclusions, "", http.StatusOK))
	if gotExcl["status"] != "pending" || gotExcl["in_effect"] == true {
		t.Fatalf("another organization changed the exclusion: %v", gotExcl)
	}
	if rows := h.auditRows(other, "scope_"); len(rows) != 0 {
		t.Fatalf("refused cross-organization calls left audit rows in the caller's organization: %v", rows)
	}
}
