package integration

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth/domainverify"
	"github.com/openctemio/openctem/server/internal/app/onboarding"
	signupapp "github.com/openctemio/openctem/server/internal/app/signup"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The page offers Remediator both as the role people get when they join by
// their domain and when an administrator approves a request, so both work.
func TestJoinRequest_Remediator(t *testing.T) {
	db := openConsoleDB(t)
	ctx, log := context.Background(), logger.NewNop()
	tenants, vdRepo := postgres.NewTenantRepository(db), postgres.NewVerifiedDomainRepository(db)
	domains := domainverify.NewService(vdRepo, nil, log)
	domains.SetSSOReadiness(func(context.Context, shared.ID) (bool, error) { return true, nil })
	org := createTestTenant(t, db.DB, "onb-remediator")
	domain := "onb-" + uuid.NewString()[:8] + ".example"
	t.Cleanup(func() {
		for _, table := range []string{"organization_join_requests", "verified_domains", "tenant_members"} {
			_, _ = db.ExecContext(ctx, `DELETE FROM `+table+` WHERE tenant_id = $1`, org.String())
		}
		cleanupTestData(db.DB, org)
	})
	vd, _ := verifieddomain.New(shared.NewID(), org, domain, "tok")
	vd.WithPurpose(verifieddomain.PurposeSSO)
	if err := vdRepo.Create(ctx, vd); err != nil {
		t.Fatal(err)
	}
	vd.MarkVerified(time.Now())
	if err := vdRepo.Update(ctx, vd); err != nil {
		t.Fatal(err)
	}
	policy := signupapp.NewService(withStoredSignupPolicy(t, db, signupdom.Policy{Mode: signupdom.ModeSelfService, Accounts: signupdom.AccountsOpen}), nil, nil, nil, log)
	policy.SetCeiling(signupdom.CeilingOpen)
	svc := onboarding.NewService(tenants, tenants, onbTenants{tenantapp.NewTenantService(tenants, log)}, domains, policy,
		postgres.NewJoinRequestRepository(db), nil, []byte("test-key-0123456789"), log)

	for name, joinRole := range map[string]string{"the domain gives Remediator": "fixer", "an administrator chooses Remediator": "viewer"} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := domains.ChangeSignupPolicy(ctx, org, vd.ID(), verifieddomain.SignupPolicy{Join: verifieddomain.JoinApproval, JoinRole: joinRole, Discoverable: true}); err != nil {
				t.Fatal(err)
			}
			u := onbUser(t, db, "r-"+uuid.NewString()[:6]+"@"+domain, true)
			opts, err := svc.Options(ctx, u)
			if err != nil || len(opts.Organizations) != 1 {
				t.Fatalf("the organization is offered: %+v %v", opts, err)
			}
			if _, err := svc.Accept(ctx, u, opts.Organizations[0].Ref, auditapp.AuditContext{}); err != nil {
				t.Fatalf("ask to join: %v", err)
			}
			listed, err := svc.ListRequests(ctx, org)
			if err != nil || len(listed) != 1 || listed[0].RequestedRole != joinRole {
				t.Fatalf("the request waits with the domain's role: %+v %v", listed, err)
			}
			if err := svc.Approve(ctx, org, listed[0].ID, shared.ID{}, "fixer", auditapp.AuditContext{}); err != nil {
				t.Fatalf("approve as Remediator: %v", err)
			}
			if m, err := tenants.GetMembership(ctx, u.ID(), org); err != nil || m.Role() != tenantdom.RoleFixer {
				t.Fatalf("the person joins as Remediator: %+v %v", m, err)
			}
		})
	}
}

// The request table takes the role's present and its coming key, and still
// refuses the roles nobody may ask for.
func TestJoinRequestRoleCheck(t *testing.T) {
	db := openConsoleDB(t)
	org := createTestTenant(t, db.DB, "onb-role-check")
	t.Cleanup(func() { cleanupTestData(db.DB, org) })
	for role, ok := range map[string]bool{"viewer": true, "member": true, "fixer": true, "remediator": true,
		"admin": false, "owner": false, "fix_lead": false, "remediation_lead": false} {
		u := onbUser(t, db, "c-"+uuid.NewString()[:8]+"@onb.example", true)
		_, err := db.ExecContext(t.Context(), `INSERT INTO organization_join_requests (id, tenant_id, user_id, status, requested_role, decided_role, expires_at)
			VALUES ($1, $2, $3, 'approved', $4, $4, now())`, uuid.NewString(), org.String(), u.ID().String(), role)
		if (err == nil) != ok {
			t.Errorf("%s: %v", role, err)
		}
	}
}
