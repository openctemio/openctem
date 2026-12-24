package middleware

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/workrights"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// errDelegatedWork: work started with an API key or an application token is
// limited by that credential, which the person's own rights would widen.
var errDelegatedWork = errors.New("work started with an API key or an application token cannot take on its person's rights")

// BindWorkRights implements workrights.Bind: ctx acts as the person of r,
// with the rights of r and no other. It replaces every key the sign-in and
// the permission sync set, and the permission check services ask
// (shared.CallerHasPermission), which would answer for the request.
func BindWorkRights(ctx context.Context, r workrights.Rights) (context.Context, error) {
	if IsDelegatedCredential(ctx) {
		return nil, errDelegatedWork
	}
	perms := r.Permissions
	if perms == nil {
		perms = []string{}
	}
	ctx = context.WithValue(ctx, TenantIDKey, r.TenantID.String())
	ctx = context.WithValue(ctx, UserIDKey, r.PersonID.String())
	ctx = context.WithValue(ctx, RoleKey, r.Role.String())
	ctx = context.WithValue(ctx, IsAdminKey, r.Admin)
	ctx = context.WithValue(ctx, PermissionsKey, perms)
	ctx = context.WithValue(ctx, FetchedPermissionsKey, perms)
	bound := ctx
	return shared.WithPermissionCheck(ctx, func(p string) bool { return HasPermission(bound, p) }), nil
}
