package verifieddomain

import "testing"

// A verified domain may give newcomers Viewer, Fixer or Member, never a role
// that assigns work to others or administers.
func TestDomainRoles_FixerYesFixLeadNo(t *testing.T) {
	for role, ok := range map[string]bool{"viewer": true, "fixer": true, "member": true, "fix_lead": false, "admin": false, "owner": false} {
		if err := new(VerifiedDomain).ChangeJIT(true, role); (err == nil) != ok {
			t.Errorf("just-in-time role %s: %v", role, err)
		}
		if err := (SignupPolicy{Join: JoinAuto, JoinRole: role}).Validate(); (err == nil) != ok {
			t.Errorf("join role %s: %v", role, err)
		}
	}
}
