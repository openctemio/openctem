package integration

// The join policy of a domain and the approval of a join request both offer
// Remediator (stored as "fixer"): the request table must take it, and still
// refuse every role nobody may get by asking.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/auth/domainverify"
	"github.com/openctemio/openctem/server/internal/app/onboarding"
	signupapp "github.com/openctemio/openctem/server/internal/app/signup"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/joinrequest"
	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestJoinRequest_Remediator(t *testing.T) {
	db := openConsoleDB(t)
	ctx, log := context.Background(), logger.NewNop()
	tenants, vdRepo := postgres.NewTenantRepository(db), postgres.NewVerifiedDomainRepository(db)
	domains := domainverify.NewService(vdRepo, nil, log)
	domains.SetSSOReadiness(func(context.Context, shared.ID) (bool, error) { return true, nil })
	org := createTestTenant(t, db.DB, "onb-remediator")
	other := createTestTenant(t, db.DB, "onb-remediator-other")
	domain := "onb-" + uuid.NewString()[:8] + ".example"
	t.Cleanup(func() {
		for _, table := range []string{"organization_join_requests", "verified_domains", "tenant_members"} {
			_, _ = db.ExecContext(ctx, `DELETE FROM `+table+` WHERE tenant_id IN ($1, $2)`, org.String(), other.String())
		}
		cleanupTestData(db.DB, org, other)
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
	actx := auditapp.AuditContext{}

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
			if _, err := svc.Accept(ctx, u, opts.Organizations[0].Ref, actx); err != nil {
				t.Fatalf("ask to join: %v", err)
			}
			listed, err := svc.ListRequests(ctx, org)
			if err != nil || len(listed) != 1 || listed[0].RequestedRole != joinRole {
				t.Fatalf("the request waits with the domain's role: %+v %v", listed, err)
			}
			reqID := listed[0].ID

			// Another organization neither sees nor decides it.
			if got, err := svc.ListRequests(ctx, other); err != nil || len(got) != 0 {
				t.Fatalf("another organization must not see the request: %+v %v", got, err)
			}
			if err := svc.Approve(ctx, other, reqID, shared.ID{}, "fixer", actx); !errors.Is(err, joinrequest.ErrNotFound) {
				t.Fatalf("cross-organization approval must be not found, got %v", err)
			}
			for _, role := range []string{"owner", "admin", "fix_lead"} {
				if err := svc.Approve(ctx, org, reqID, shared.ID{}, role, actx); !errors.Is(err, joinrequest.ErrInvalidRole) {
					t.Fatalf("approve as %s must be refused, got %v", role, err)
				}
			}
			if _, err := tenants.GetMembership(ctx, u.ID(), org); err == nil {
				t.Fatal("a refused approval adds nobody")
			}

			if err := svc.Approve(ctx, org, reqID, shared.ID{}, "fixer", actx); err != nil {
				t.Fatalf("approve as Remediator: %v", err)
			}
			if m, err := tenants.GetMembership(ctx, u.ID(), org); err != nil || m.Role() != tenantdom.RoleFixer {
				t.Fatalf("the person joins as Remediator: %+v %v", m, err)
			}
			var effective string
			if err := db.QueryRowContext(ctx, `SELECT role FROM v_user_effective_role WHERE user_id = $1 AND tenant_id = $2`,
				u.ID().String(), org.String()).Scan(rolekey.Into(&effective)); err != nil || effective != "fixer" {
				t.Fatalf("the person holds the Remediator role: %q %v", effective, err)
			}
		})
	}
}

// The request table takes exactly the roles a verified domain may give, under
// the present and the coming key of Remediator (docs/specs/role-keys.md).
func TestJoinRequestRoleCheck(t *testing.T) {
	db := openConsoleDB(t)
	org := createTestTenant(t, db.DB, "onb-role-check")
	t.Cleanup(func() { cleanupTestData(db.DB, org) })
	for _, role := range []string{"viewer", "member", "fixer", "remediator", "fix_lead", "remediation_lead", "admin", "owner"} {
		u := onbUser(t, db, "c-"+uuid.NewString()[:8]+"@onb.example", true)
		for _, column := range []string{"requested_role", "decided_role"} {
			requested, decided := "viewer", "viewer"
			if column == "requested_role" {
				requested = role
			} else {
				decided = role
			}
			_, err := db.ExecContext(context.Background(), `INSERT INTO organization_join_requests (id, tenant_id, user_id, status, requested_role, decided_role, expires_at)
				VALUES ($1, $2, $3, 'approved', $4, $5, now())`, uuid.NewString(), org.String(), u.ID().String(), requested, decided)
			if want := tenantdom.IsJITRole(role); (err == nil) != want {
				t.Errorf("%s %s: stored = %v, want %v (%v)", column, role, err == nil, want, err)
			}
		}
	}
}
