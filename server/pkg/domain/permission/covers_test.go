package permission_test

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Whoever holds the wide CI permission may give the narrow one; nothing else
// follows from it, and never the other way round.
func TestCovers(t *testing.T) {
	holds := func(have ...permission.Permission) func(string) bool {
		return func(p string) bool { return permission.Contains(have, permission.Permission(p)) }
	}
	for _, c := range []struct {
		have, give permission.Permission
		want       bool
	}{
		{permission.CIRunsRead, permission.CIRunsRead, true},
		{permission.CIRead, permission.CIRunsRead, true},
		{permission.CIRunsRead, permission.CIRead, false},
		{permission.ScansRead, permission.CIRunsRead, false},
		{permission.CIRead, permission.CIWrite, false},
	} {
		if got := permission.Covers(holds(c.have), c.give.String()); got != c.want {
			t.Errorf("holding %s, may give %s = %v, want %v", c.have, c.give, got, c.want)
		}
	}
	// It follows from the wide one only for a fixed list.
	n := 0
	for _, p := range permission.AllPermissions() {
		if permission.Covers(holds(permission.CIRead), p.String()) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("scans:ci:read gives %d permissions, want itself and the runs", n)
	}
}

func TestRoleTemplates_CIRunsForTheFixer(t *testing.T) {
	for _, tpl := range permission.RoleTemplates() {
		// The security lead holds everything the analyst does.
		want := tpl.ID == "security-analyst" || tpl.ID == "vulnerability-manager" || tpl.ID == "remediation-owner"
		if got := hasPerm(tpl, permission.CIRunsRead); got != want {
			t.Errorf("%s holds scans:ci:runs:read = %v, want %v", tpl.ID, got, want)
		}
		if want && hasPerm(tpl, permission.CIRead) {
			t.Errorf("%s: the narrow permission is pointless beside scans:ci:read", tpl.ID)
		}
	}
	if !permission.IsReadScope(permission.CIRunsRead.String()) || permission.IsAdminOnly(permission.CIRunsRead.String()) {
		t.Error("scans:ci:runs:read is a read permission any custom role may carry")
	}
}
