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

// Scope entries under scan approval governance (RFC-073 §6), through the
// real routes: by default (Off) a widening takes effect without a second
// person, T2 included, and a member with scope:write adds entries and
// exclusions directly (owner decision 2026-10-10: approvals are for scans,
// not scope entries); a member without scope:write cannot; Strict brings
// back the approvals and requests of RFC-054 §7; a
// platform override wins over the owner's choice; another organization
// keeps its own mode. No tenant route changes the platform override.
func TestScopeApprovalPolicy_TenantView_DB(t *testing.T) {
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
	admin, member, viewer := h.member(org, "admin"), h.member(org, "member"), h.member(org, "viewer")
	otherAdmin := h.member(other, "admin")
	h.member(other, "owner")

	st := settingsOf(t, h.expect(admin, http.MethodGet, "/api/v1/scope/settings", "", http.StatusOK))
	if p, _ := st["approval_policy"].(map[string]any); p["scan_approval"] != "off" || p["source"] != "organization" || p["entries_need_approval"] != false {
		t.Fatalf("default: %v", st["approval_policy"])
	}
	e := settingsOf(t, h.expect(admin, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"t2.policy.example.com","max_tier":"t2","expires_in_days":3,"reason":"pentest"}`, http.StatusCreated))
	if e["status"] != "active" || e["approvals_required"] != float64(0) {
		t.Fatalf("Off: a T2 entry takes effect without a second person: %v", e)
	}
	direct := settingsOf(t, h.expect(member, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"*.member.policy.example.com"}`, http.StatusCreated))
	if direct["status"] != "active" || direct["approvals_required"] != float64(0) || direct["origin"] == "request" {
		t.Fatalf("Off: a member with scope:write adds a permanent wildcard entry directly: %v", direct)
	}
	h.expect(viewer, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"*.viewer.policy.example.com"}`, http.StatusForbidden)
	excl := settingsOf(t, h.expect(member, http.MethodPost, "/api/v1/scope/exclusions",
		`{"exclusion_type":"domain","pattern":"fragile.policy.example.com","reason":"fragile host"}`, http.StatusCreated))
	if excl["status"] != "active" || excl["in_effect"] != true {
		t.Fatalf("Off: a member's exclusion is in effect at once: %v", excl)
	}
	if by, _ := excl["approved_by"].(map[string]any); by["id"] != member.id {
		t.Fatalf("Off: the exclusion records its creator as its approver: %v", excl["approved_by"])
	}
	h.expect(viewer, http.MethodPost, "/api/v1/scope/exclusions",
		`{"exclusion_type":"domain","pattern":"viewer.policy.example.com","reason":"x"}`, http.StatusForbidden)
	exclID, _ := excl["id"].(string)
	// Another organization's administrator cannot see or switch it off.
	h.expect(otherAdmin, http.MethodPost, "/api/v1/scope/exclusions/"+exclID+"/deactivate", "", http.StatusNotFound)
	// Its creator may take it out of effect (no second person in Off).
	h.expect(member, http.MethodPost, "/api/v1/scope/exclusions/"+exclID+"/deactivate", "", http.StatusOK)

	// Strict: entries need approvals again (two administrators: one other).
	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{scan_governance}', '{"mode":"strict"}') WHERE id = $1`, org)
	st = settingsOf(t, h.expect(member, http.MethodGet, "/api/v1/scope/settings", "", http.StatusOK))
	if p, _ := st["approval_policy"].(map[string]any); p["scan_approval"] != "strict" || p["entries_need_approval"] != true {
		t.Fatalf("strict: %v", st["approval_policy"])
	}
	e = settingsOf(t, h.expect(admin, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"*.strict.example.com"}`, http.StatusCreated))
	if e["status"] != "pending" {
		t.Fatalf("Strict: a widening took effect without a second person: %v", e)
	}
	req := settingsOf(t, h.expect(member, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"one.policy.example.com","reason":"need it","expires_in_days":3}`, http.StatusCreated))
	if req["status"] != "pending" {
		t.Fatalf("Strict: a member's request took effect without an approver: %v", req)
	}
	excl = settingsOf(t, h.expect(member, http.MethodPost, "/api/v1/scope/exclusions",
		`{"exclusion_type":"domain","pattern":"strict.policy.example.com","reason":"fragile host"}`, http.StatusCreated))
	if excl["status"] != "pending" {
		t.Fatalf("Strict: a member's exclusion took effect without review: %v", excl)
	}

	// A stored value that used to force Off does not lower the owner's Strict.
	h.exec(`UPDATE tenants SET scan_approval_policy = 'off' WHERE id = $1`, org)
	st = settingsOf(t, h.expect(member, http.MethodGet, "/api/v1/scope/settings", "", http.StatusOK))
	if p, _ := st["approval_policy"].(map[string]any); p["scan_approval"] != "strict" || p["source"] != "organization" {
		t.Fatalf("a stored off lowered Strict: %v", st["approval_policy"])
	}
	e = settingsOf(t, h.expect(admin, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"*.forced.example.com"}`, http.StatusCreated))
	if e["status"] != "pending" {
		t.Fatalf("a stored off let a widening through: %v", e)
	}

	// The other organization keeps its own mode (Off) and is not forced.
	st = settingsOf(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/scope/settings", "", http.StatusOK))
	if p, _ := st["approval_policy"].(map[string]any); p["scan_approval"] != "off" || p["source"] != "organization" {
		t.Fatalf("another organization took the override: %v", st["approval_policy"])
	}
	h.exec(`UPDATE tenants SET scan_approval_policy = 'strict' WHERE id = $1`, other)
	// Its own setting is still Off: the settings page gets the mode in force
	// and the values that follow from it, not the stored ones.
	st = settingsOf(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/scope/settings", "", http.StatusOK))
	if p, _ := st["approval_policy"].(map[string]any); p["scan_approval"] != "strict" || p["source"] != "platform" ||
		st["unclassified_scans_effective"] != "off" || st["address_auto_add_effective"] != "ask" {
		t.Fatalf("forced strict: %v, unclassified %v, addresses %v", st["approval_policy"], st["unclassified_scans_effective"], st["address_auto_add_effective"])
	}
	e = settingsOf(t, h.expect(otherAdmin, http.MethodPost, "/api/v1/scope/targets",
		`{"target_type":"domain","pattern":"*.other.example.com"}`, http.StatusCreated))
	if e["status"] != "pending" {
		t.Fatalf("forced strict: a widening took effect without a second person: %v", e)
	}
}
