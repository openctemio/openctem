package permission_test

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// The Remediator reads its own work and sends signals; the Remediation lead also assigns
// and plans tasks. The lists are pinned: a new grant is a decision, not a
// side effect.
func TestFixerRoles_AreBounded(t *testing.T) {
	fixer := []permission.Permission{
		permission.AssetsRead, permission.ComponentsRead,
		permission.FindingsRead, permission.VulnerabilitiesRead, permission.RemediationRead, permission.SLARead,
		permission.FindingsComment, permission.FindingsFixApply, permission.FindingsRequest,
	}
	lead := append(slices.Clone(fixer), permission.FindingsAssign, permission.RemediationWrite)
	for slug, want := range map[string][]permission.Permission{"fixer": fixer, "fix_lead": lead} {
		r := systemRoleBySlug(t, slug)
		if r.HasFullDataAccess || r.AdminBypass {
			t.Errorf("%s must be held to its data scope", slug)
		}
		got := slices.Clone(r.Permissions)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s grants %v, want %v", slug, got, want)
		}
		// Whoever may administer members may hand the role out.
		admin := systemRoleBySlug(t, "admin")
		for _, p := range got {
			if !permission.Contains(admin.Permissions, p) {
				t.Errorf("admin lacks %s of %s", p, slug)
			}
		}
		if permission.IsAboveMember(permission.ToStrings(got), false) {
			t.Errorf("%s holds something a member does not", slug)
		}
	}
}
