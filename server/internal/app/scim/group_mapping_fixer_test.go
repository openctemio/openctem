package scim

import (
	"testing"

	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// A directory group can be mapped to Remediator or Remediation lead, and its members get
// that role; with several mapped groups the stronger role wins.
func TestGroupMapping_FixerAndFixLead(t *testing.T) {
	f := newGroupFixture(t)
	owner := f.member(tenantdom.RoleOwner)
	dev, lead := f.member(tenantdom.RoleViewer), f.member(tenantdom.RoleViewer)
	f.group("Developers", dev, lead)
	f.group("Leads", lead)
	if err := f.setMappings(owner, map[string]string{"Developers": "fixer", "Leads": "fix_lead"}); err != nil {
		t.Fatalf("map groups: %v", err)
	}
	if got := f.roleOf(dev); got != tenantdom.RoleFixer {
		t.Errorf("developer is %s, want fixer", got)
	}
	if got := f.roleOf(lead); got != tenantdom.RoleFixLead {
		t.Errorf("lead is %s, want fix_lead", got)
	}
}
