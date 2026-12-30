package integration

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/apikey"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/serviceaccount"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A built-in role of a service account through the caches and the membership
// row it stands beside: the trigger on tenant_members neither removes nor
// doubles it when the row is touched or the account is switched off and on,
// taking it away ends its rights on the next request, and who did it is in the
// activity log.
func TestServiceAccountBuiltInRole_MembershipCacheAndAudit(t *testing.T) {
	for _, withLifecycle := range []bool{false, true} {
		name := "status only"
		if withLifecycle {
			name = "with the lifecycle store"
		}
		t.Run(name, func(t *testing.T) { serviceAccountBuiltInRole(t, withLifecycle) })
	}
}

func serviceAccountBuiltInRole(t *testing.T, withLifecycle bool) {
	f := newRevFixture(t)
	pg := &postgres.DB{DB: f.db}
	repo := postgres.NewServiceAccountRepository(pg)
	f.roles = accesscontrol.NewRoleService(postgres.NewRoleRepository(pg), postgres.NewPermissionRepository(pg), logger.NewNop(),
		accesscontrol.WithRolePermissionVersionService(f.permVersion),
		accesscontrol.WithRolePermissionCacheService(f.permCache),
		accesscontrol.WithRoleMembershipReader(f.members),
		accesscontrol.WithRoleMembershipCacheInvalidator(f.members),
		accesscontrol.WithRoleAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(pg), logger.NewNop())))
	f.roles.SetServiceAccountReader(repo)
	if withLifecycle {
		f.tenantSvc.SetLifecycleRepository(postgres.NewMemberLifecycleRepository(pg))
	}
	t.Cleanup(func() { _, _ = f.db.ExecContext(f.ctx, `DELETE FROM audit_logs WHERE tenant_id = $1`, f.tenantID) })

	owner := f.member("owner", false)
	actx := auditapp.AuditContext{TenantID: f.tenantID, ActorID: owner, ActorEmail: "owner@it.test"}
	tid, sa := shared.MustIDFromString(f.tenantID), uuid.NewString()
	f.users = append(f.users, sa)
	if err := repo.Create(f.ctx, &serviceaccount.ServiceAccount{ID: shared.MustIDFromString(sa), TenantID: tid, Name: "bridge"}); err != nil {
		t.Fatal(err)
	}
	holder := apikey.NewHolderPermissions(f.members, f.permCache)
	rights := func() []string {
		t.Helper()
		all, held, err := holder.HeldPermissions(f.ctx, tid, shared.MustIDFromString(sa))
		if err != nil || all {
			t.Fatalf("rights of the account: all %v, err %v", all, err)
		}
		return held
	}
	roles := func() (n int, ids string) {
		t.Helper()
		if err := f.db.QueryRowContext(f.ctx, `SELECT count(*), COALESCE(string_agg(role_id::text, ','), '') FROM user_roles WHERE user_id = $1`, sa).Scan(&n, &ids); err != nil {
			t.Fatal(err)
		}
		return n, ids
	}
	// What a key of the account would carry is cached here, empty.
	if r := rights(); len(r) != 0 {
		t.Fatalf("a new account holds %v: the label gives rights", r)
	}
	const fixer = "00000000-0000-0000-0000-000000000011"
	if err := f.roles.AssignRole(f.ctx, accesscontrol.AssignRoleInput{TenantID: f.tenantID, UserID: sa, RoleID: fixer}, owner, actx); err != nil {
		t.Fatalf("give Fixer: %v", err)
	}
	if r := rights(); !slices.Contains(r, "findings:fix_apply") {
		t.Fatalf("the cache still answers %v", r)
	}

	same := func(when string) {
		t.Helper()
		if n, ids := roles(); n != 1 || ids != fixer {
			t.Fatalf("%s: %d roles %s, want Fixer once", when, n, ids)
		}
	}
	f.exec(`UPDATE tenant_members SET joined_at = joined_at, role = role WHERE user_id = $1`, sa)
	same("the membership row touched")
	member := f.membershipID(sa)
	if err := f.tenantSvc.SuspendMember(f.ctx, member, actx); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	same("switched off")
	if err := f.tenantSvc.ReactivateMember(f.ctx, member, actx); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	same("switched on again")
	if r := rights(); !slices.Contains(r, "findings:fix_apply") {
		t.Fatalf("after switching on: %v", r)
	}

	if err := f.roles.RemoveRole(f.ctx, f.tenantID, sa, fixer, actx); err != nil {
		t.Fatalf("take Fixer: %v", err)
	}
	if n, ids := roles(); n != 0 {
		t.Fatalf("still holds %s", ids)
	}
	if r := rights(); len(r) != 0 {
		t.Fatalf("rights left after the role is gone: %v", r)
	}
	// The label is still "viewer"; touching the row gives nothing back.
	f.exec(`UPDATE tenant_members SET role = role WHERE user_id = $1`, sa)
	if n, ids := roles(); n != 0 {
		t.Fatalf("the label wrote %s", ids)
	}

	for _, action := range []string{"role.assigned", "role.unassigned"} {
		var n int
		if err := f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = $2
			AND resource_id = $3 AND actor_id = $4 AND metadata->>'user_id' = $5`, f.tenantID, action, fixer, owner, sa).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("%s: %d entries by the owner about the account, want 1", action, n)
		}
	}
}
