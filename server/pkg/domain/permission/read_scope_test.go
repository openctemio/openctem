package permission

import (
	"slices"
	"testing"
)

// The view-only set ("All read" in the role editor) never holds a permission
// that acts: approving, applying fixes, revealing masked values, managing
// people, roles, keys or settings, running scans, reading secrets, or any
// write or delete. A new permission that reads like a read but acts fails
// here, not in a role an administrator widened by one click.
func TestIsViewOnly_HoldsNoActingPermission(t *testing.T) {
	acting := slices.Concat(peoplePerms, secretPerms, apiKeyPerms, settingsPerms, approvePerms, runScanPerms,
		[]Permission{FindingsFixApply, FindingsApprove, CredentialsReveal, EvidenceReveal, RolesAssign, MembersInvite})
	for _, p := range acting {
		if IsViewOnly(string(p)) {
			t.Errorf("%s is in the view-only set", p)
		}
	}
	views := 0
	for _, p := range AllPermissions() {
		if !IsViewOnly(string(p)) {
			continue
		}
		views++
		if !IsReadScope(string(p)) {
			t.Errorf("%s is view-only but is not a read scope", p)
		}
		if slices.Contains(acting, p) {
			t.Errorf("%s acts but is view-only", p)
		}
	}
	if views == 0 {
		t.Fatal("no view-only permission at all")
	}
}

func TestIsViewOnly_PlainReads(t *testing.T) {
	for p, want := range map[string]bool{
		"findings:read":            true,
		"dashboards:org:view":      true,
		"scans:secret_store:read":  false,
		"findings:approve":         false,
		"findings:fix_apply":       false,
		"findings:evidence:reveal": false,
		"roles:assign":             false,
		"findings:write":           false,
		"findings:delete":          false,
	} {
		if got := IsViewOnly(p); got != want {
			t.Errorf("IsViewOnly(%q) = %v, want %v", p, got, want)
		}
	}
}
