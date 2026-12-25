package middleware

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/workrights"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Nothing the request knew about the person's rights answers after the
// rights of now were taken on.
func TestBindWorkRights_ReplacesTheRequestsRights(t *testing.T) {
	was := context.WithValue(context.Background(), RoleKey, "owner")
	was = context.WithValue(was, IsAdminKey, true)
	was = context.WithValue(was, TenantIDKey, "another")
	was = context.WithValue(was, PermissionsKey, []string{"findings:verify"})
	was = context.WithValue(was, FetchedPermissionsKey, []string{"findings:verify"})
	was = shared.WithPermissionCheck(was, func(string) bool { return true })

	r := workrights.Rights{TenantID: shared.NewID(), PersonID: shared.NewID(), Role: tenant.RoleViewer, Permissions: []string{"findings:status"}}
	ctx, err := BindWorkRights(was, r)
	if err != nil {
		t.Fatal(err)
	}
	if IsOwner(ctx) || IsAdmin(ctx) || GetTenantID(ctx) != r.TenantID.String() || GetUserID(ctx) != r.PersonID.String() {
		t.Errorf("owner %v, admin %v, tenant %s, user %s", IsOwner(ctx), IsAdmin(ctx), GetTenantID(ctx), GetUserID(ctx))
	}
	for p, want := range map[permission.Permission]bool{permission.FindingsStatus: true, permission.FindingsVerify: false} {
		if HasPermission(ctx, p.String()) != want || shared.CallerHasPermission(ctx, p.String()) != want {
			t.Errorf("%s: the context says %v, the services' check %v, want %v", p, HasPermission(ctx, p.String()), shared.CallerHasPermission(ctx, p.String()), want)
		}
	}

	r.Permissions, r.Role, r.Admin = nil, tenant.RoleAdmin, true
	if ctx, err = BindWorkRights(was, r); err != nil || !HasPermission(ctx, "findings:verify") || IsOwner(ctx) {
		t.Errorf("administrator: %v", err)
	}
}

func TestBindWorkRights_NeverWidensADelegatedCredential(t *testing.T) {
	for _, provider := range []string{AuthProviderAPIKey, AuthProviderMCPOAuth} {
		if _, err := BindWorkRights(context.WithValue(context.Background(), AuthProviderKey, provider), workrights.Rights{Admin: true}); err == nil {
			t.Errorf("%s took on its person's rights", provider)
		}
	}
}
