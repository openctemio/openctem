package server

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Over the real wiring: who may still have the AI triage of a finding, asked
// outside their request. Each right is taken away while everything else stays.
func TestAIRequesterRights_DB(t *testing.T) {
	h := newXOStack(t)
	ctx := context.Background()
	person := func(full bool, perms ...string) shared.ID {
		user, role := shared.NewID(), shared.NewID()
		h.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'asker')`, user.String(), user.String()+"@xo.test")
		t.Cleanup(func() {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, user.String())
		})
		h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, user.String(), h.tenantA.String())
		h.exec(`DELETE FROM user_roles WHERE user_id = $1`, user.String())
		h.exec(`INSERT INTO roles (id, tenant_id, slug, name, hierarchy_level, has_full_data_access) VALUES ($1, $2, $3, $3, 10, $4)`,
			role.String(), h.tenantA.String(), "ai-"+role.String(), full)
		for _, p := range perms {
			h.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, role.String(), p)
		}
		h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, user.String(), h.tenantA.String(), role.String())
		return user
	}
	asset, finding, pentest := shared.NewID(), shared.NewID(), shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, asset.String(), h.tenantA.String(), asset.String()+".example.com")
	for id, source := range map[shared.ID]string{finding: "dast", pentest: "pentest"} {
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, $4, 'ai', 'm', 'medium', $1::text, 'confirmed')`, id.String(), h.tenantA.String(), asset.String(), source)
	}
	check := func(name string, tenant, who, f shared.ID, want bool) {
		t.Helper()
		if got, err := h.services.AIRequesterRights.MayTriage(ctx, tenant, who, f); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", name, got, err, want)
		}
	}
	both := []string{"findings:read", "findings:write", "ai_triage:trigger"}
	a := person(true, both...)
	check("holds everything", h.tenantA, a, finding, true)
	check("without findings:write", h.tenantA, person(true, "findings:read", "ai_triage:trigger"), finding, false)
	check("without ai_triage:trigger", h.tenantA, person(true, "findings:read", "findings:write"), finding, false)
	check("outside their data scope", h.tenantA, person(false, both...), finding, false)
	check("a campaign that is not theirs", h.tenantA, a, pentest, false)
	check("another organization's person", h.tenantA, h.userB, finding, false)
	check("asked in another organization", h.tenantB, h.userB, finding, false)
	h.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`, a.String(), h.tenantA.String())
	check("suspended", h.tenantA, a, finding, false)
	h.exec(`DELETE FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, a.String(), h.tenantA.String())
	check("no longer a member", h.tenantA, a, finding, false)
	check("nobody", h.tenantA, shared.NewID(), finding, false)
}
