package routes

import (
	"net/http"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scangov"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The scan approval settings through the real routes (RFC-073 §4): Off by
// default; only an owner changes the mode, with a reason; turning it on
// seeds the Light preset; an administrator edits the rules, a member reads
// them and edits nothing; a platform-forced mode refuses the owner; another
// organization keeps its own settings.
func TestScanGovernanceSettings_Routes_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		hs.ScanGovernance = handler.NewScanGovernanceHandler(scangov.NewService(pol, ts, log), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	owner, admin, member := h.member(org, "owner"), h.member(org, "admin"), h.member(org, "member")
	otherOwner := h.member(other, "owner")
	const base = "/api/v1/organization/settings/scan-governance"

	st := settingsOf(t, h.expect(member, http.MethodGet, base, "", http.StatusOK))
	if st["mode"] != "off" || st["source"] != "organization" || st["scope_entries_need_approval"] != false {
		t.Fatalf("default: %v", st)
	}

	h.expect(admin, http.MethodPut, base+"/mode", `{"mode":"on","reason":"x"}`, http.StatusForbidden)
	h.expect(member, http.MethodPut, base+"/mode", `{"mode":"on","reason":"x"}`, http.StatusForbidden)
	h.expect(owner, http.MethodPut, base+"/mode", `{"mode":"on"}`, http.StatusBadRequest)
	h.expect(owner, http.MethodPut, base+"/mode", `{"mode":"loud","reason":"x"}`, http.StatusBadRequest)
	st = settingsOf(t, h.expect(owner, http.MethodPut, base+"/mode", `{"mode":"on","reason":"risk appetite"}`, http.StatusOK))
	rules, _ := st["rules"].([]any)
	if st["mode"] != "on" || len(rules) != 1 {
		t.Fatalf("turning it on seeds the Light preset: %v", st)
	}

	body := `{"rules":[{"name":"Production","enabled":true,"conditions":{"min_intensity":"active","asset_tags":["production"]},"requirement":{"approvals":2}}],"reason":"CAB"}`
	h.expect(member, http.MethodPut, base+"/rules", body, http.StatusForbidden)
	h.expect(admin, http.MethodPut, base+"/rules", `{"rules":[{"name":"x","enabled":true,"requirement":{"approvals":5}}],"reason":"x"}`, http.StatusBadRequest)
	st = settingsOf(t, h.expect(admin, http.MethodPut, base+"/rules", body, http.StatusOK))
	if rules, _ = st["rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["name"] != "Production" {
		t.Fatalf("rules replaced: %v", st)
	}

	// Strict brings back scope-entry approvals.
	st = settingsOf(t, h.expect(owner, http.MethodPut, base+"/mode", `{"mode":"strict","reason":"audit"}`, http.StatusOK))
	if st["scope_entries_need_approval"] != true {
		t.Fatalf("strict: %v", st)
	}

	// Another organization is untouched.
	st = settingsOf(t, h.expect(otherOwner, http.MethodGet, base, "", http.StatusOK))
	if rules, _ = st["rules"].([]any); st["mode"] != "off" || len(rules) != 0 {
		t.Fatalf("another organization saw the settings: %v", st)
	}

	// The value that used to force Off is still stored: the owner's choice holds.
	h.exec(`UPDATE tenants SET scan_approval_policy = 'off' WHERE id = $1`, org)
	st = settingsOf(t, h.expect(owner, http.MethodGet, base, "", http.StatusOK))
	if st["mode"] != "strict" || st["source"] != "organization" || st["platform_policy"] != "tenant_controlled" {
		t.Fatalf("a stored off lowered the owner's choice: %v", st)
	}

	// The platform sets at least On: Off is refused, Strict stays open.
	h.exec(`UPDATE tenants SET scan_approval_policy = 'on' WHERE id = $1`, org)
	code, resp := h.do(owner, http.MethodPut, base+"/mode", `{"mode":"off","reason":"x"}`)
	if code != http.StatusForbidden || !jsonHas(resp, "code", "SCAN_APPROVAL_FORCED") {
		t.Fatalf("the owner went below the least mode: %d %s", code, resp)
	}
	st = settingsOf(t, h.expect(owner, http.MethodPut, base+"/mode", `{"mode":"strict","reason":"audit"}`, http.StatusOK))
	if st["mode"] != "strict" {
		t.Fatalf("stricter than the least mode: %v", st)
	}
}

// An organization the platform used to keep off: its settings say when the
// owner's choice applies; only its owner applies it now; another held
// organization stays held.
func TestScanApprovalHold_OwnerAppliesTheChoiceNow_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log,
			tenantapp.WithTenantAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log)))
		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), nil, nil, nil, nil, log)
		pol.SetSettings(ts)
		hs.ScanGovernance = handler.NewScanGovernanceHandler(scangov.NewService(pol, ts, log), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	owner, admin, otherOwner := h.member(org, "owner"), h.member(org, "admin"), h.member(other, "owner")
	const base = "/api/v1/organization/settings/scan-governance"
	for _, o := range []policyUser{owner, otherOwner} {
		h.expect(o, http.MethodPut, base+"/mode", `{"mode":"strict","reason":"audit"}`, http.StatusOK)
	}
	h.exec(`UPDATE tenants SET scan_approval_policy = 'off', scan_approval_held_until = now() + interval '14 days' WHERE id IN ($1, $2)`, org, other)

	held := func(who policyUser) map[string]any {
		t.Helper()
		st := settingsOf(t, h.expect(who, http.MethodGet, base, "", http.StatusOK))
		if st["mode"] != "off" || st["organization_mode"] != "strict" || st["choice_applies_at"] == nil {
			t.Fatalf("held: %v", st)
		}
		return st
	}
	held(owner)
	h.expect(admin, http.MethodPut, base+"/mode", `{"mode":"strict","reason":"now"}`, http.StatusForbidden)
	held(owner)

	st := settingsOf(t, h.expect(owner, http.MethodPut, base+"/mode", `{"mode":"strict","reason":"now"}`, http.StatusOK))
	if st["mode"] != "strict" || st["source"] != "organization" || st["choice_applies_at"] != nil {
		t.Fatalf("the owner's choice did not apply: %v", st)
	}
	held(otherOwner)
}
