package accesscontrol

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// A release that adds a permission or gives a built-in role another one reads its
// own cached sets; the order they are written in does not count.
func TestCatalogDigest(t *testing.T) {
	all, roles := permission.AllPermissions(), permission.SystemRoles()
	now := catalogDigest(all, roles)
	require.NotEqual(t, now, catalogDigest(all[1:], roles), "a permission more")
	other := permission.SystemRoles()
	other[2].Permissions = other[2].Permissions[1:]
	require.NotEqual(t, now, catalogDigest(all, other), "a built-in role gained one")
	turned := slices.Clone(all)
	slices.Reverse(turned)
	slices.Reverse(roles)
	require.Equal(t, now, catalogDigest(turned, roles))
}
