package mcpoauth

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// No scope, today's or a later one, carries administration, secrets or
// approval. What it carries still asks: deleting always waits for the person
// (aiact).
func TestScopes_NeverCarryAdministration(t *testing.T) {
	for _, s := range AllScopes() {
		for _, p := range catalog[s].perms {
			if NeverOverMCP(string(p)) {
				t.Errorf("scope %s carries %s", s, p)
			}
		}
	}
	if len(Permissions(AllScopes())) == 0 {
		t.Fatal("no scope carries anything")
	}
}

func TestNeverOverMCP(t *testing.T) {
	for _, p := range []permission.Permission{
		permission.SettingsWrite, permission.MembersInvite, permission.RolesAssign, permission.GroupsWrite,
		permission.ServiceAccountsManage, permission.IntegrationsManage, permission.APIKeysWrite, permission.SensorsPair,
		permission.ScopeApprove, permission.ScopeDelete, permission.FindingsApprove, permission.ScansApprove,
		permission.CredentialsReveal, permission.EvidenceReveal, permission.SuppressionsWrite, permission.ScanProfilesWrite,
		permission.SecretStoreRead, permission.AuditRead, permission.AITriageTrigger,
		permission.AISettingsRead, permission.AISettingsLimit, permission.AIAccessManage, permission.AIConnectionsManage, "a:permission_nobody_placed",
	} {
		if !NeverOverMCP(string(p)) {
			t.Errorf("%s may be carried", p)
		}
	}
	for _, p := range []permission.Permission{permission.FindingsRead, permission.AssetsRead, permission.ScopeRead, permission.FindingsComment} {
		if NeverOverMCP(string(p)) {
			t.Errorf("%s is refused", p)
		}
	}
}

// The floor holds at run time too: a scope that carried such a permission by
// mistake would not give it.
func TestPermissions_DropsWhatIsNeverCarried(t *testing.T) {
	const bad Scope = "mcp:test.bad"
	catalog[bad] = scopeInfo{perms: []permission.Permission{permission.SettingsWrite, permission.FindingsRead}}
	t.Cleanup(func() { delete(catalog, bad) })
	if got := Permissions([]Scope{bad}); len(got) != 1 || got[0] != string(permission.FindingsRead) {
		t.Fatalf("Permissions = %v, want findings:read only", got)
	}
}
