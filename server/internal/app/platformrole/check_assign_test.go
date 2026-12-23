package platformrole

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformauthz"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Giving a role needs a second approval unless the role allows strictly less
// than what the person's roles allow now (their tier's base role included).
func TestCheckAssign_NeedsApprovalUnlessStrictlyLess(t *testing.T) {
	ctx := context.Background()
	owner := mk(t, admin.AdminRoleSuperAdmin, platformauthz.RoleOwner)
	const why = "Moving to the new team, ticket 42"
	for _, c := range []struct {
		name  string
		tier  admin.AdminRole
		held  []platformauthz.RoleKey
		give  platformauthz.RoleKey
		needs bool
	}{
		{"read-only person gets more", admin.AdminRoleReadonly, nil, platformauthz.RoleSupport, true},
		{"incomparable role", admin.AdminRoleReadonly, []platformauthz.RoleKey{platformauthz.RoleSupport}, platformauthz.RoleOperator, true},
		{"same permissions as held", admin.AdminRoleReadonly, []platformauthz.RoleKey{platformauthz.RoleSupport}, platformauthz.RoleSupport, true},
		{"admin tier gets a role inside it", admin.AdminRoleOpsAdmin, nil, platformauthz.RoleBilling, false},
		{"admin tier gets support", admin.AdminRoleOpsAdmin, nil, platformauthz.RoleSupport, false},
		{"admin tier gets operator, which adds fleet control", admin.AdminRoleOpsAdmin, nil, platformauthz.RoleOperator, true},
		{"two roles together cover a third", admin.AdminRoleReadonly,
			[]platformauthz.RoleKey{platformauthz.RoleSupport, platformauthz.RoleSecurityAuditor}, platformauthz.RoleSupport, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			target := mk(t, c.tier, c.held...)
			store := &memStore{held: map[string][]platformauthz.RoleKey{target.ID().String(): c.held}}
			svc := NewService(store, memAdmins{target.ID().String(): target, owner.ID().String(): owner}, &memRoster{}, logger.NewNop())
			needs, err := svc.CheckAssign(ctx, owner, target.ID(), c.give, why)
			if err != nil || needs != c.needs {
				t.Fatalf("needs approval %v (%v), want %v", needs, err, c.needs)
			}
		})
	}
}

// Every refusal Assign answers comes before any approval is asked.
func TestCheckAssign_Refusals(t *testing.T) {
	ctx := context.Background()
	owner := mk(t, admin.AdminRoleSuperAdmin, platformauthz.RoleOwner)
	staff := mk(t, admin.AdminRoleReadonly)
	svc := NewService(&memStore{held: map[string][]platformauthz.RoleKey{}}, memAdmins{staff.ID().String(): staff, owner.ID().String(): owner}, nil, logger.NewNop())
	if _, err := svc.CheckAssign(ctx, owner, staff.ID(), platformauthz.RoleOwner, "a long enough reason"); !errors.Is(err, ErrBaseRole) {
		t.Fatalf("base role: %v", err)
	}
	if _, err := svc.CheckAssign(ctx, owner, owner.ID(), platformauthz.RoleSupport, "a long enough reason"); !errors.Is(err, ErrSelf) {
		t.Fatalf("self: %v", err)
	}
	if _, err := svc.CheckAssign(ctx, owner, staff.ID(), platformauthz.RoleSupport, "short"); !errors.Is(err, ErrReason) {
		t.Fatalf("reason: %v", err)
	}
}
