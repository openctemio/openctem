package scangov

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
)

// Two built-in roles change their key. A rule that asks for approval when one
// of them starts a scan must catch that scan whichever key the rule and the
// person's role hold: a miss would let the scan run without approval.
func TestRoleRules_CatchEitherKey(t *testing.T) {
	for _, stored := range []string{rolekey.Remediator, rolekey.RemediationLead} {
		for _, inRule := range rolekey.All(stored) {
			for _, held := range rolekey.All(stored) {
				who := Facts{Requester: &Requester{Origin: OriginUI, Roles: []string{held}}}
				// As the database holds it: not passed through Normalize again.
				if !(Conditions{RequesterRoles: []string{inRule}}).Matches(who) {
					t.Errorf("a stored rule for %s lets %s scan without approval", inRule, held)
				}
				rule := mustRule(t, Conditions{RequesterRoles: []string{strings.ToUpper(inRule)}})
				if !rule.Conditions.Matches(who) {
					t.Errorf("a new rule for %s lets %s scan without approval", inRule, held)
				}
				if got := rule.Conditions.RequesterRoles[0]; got != stored {
					t.Errorf("a rule for %s is stored with %s, the previous release reads %s", inRule, got, stored)
				}
			}
			if (Conditions{RequesterRoles: []string{inRule}}).Matches(Facts{Requester: &Requester{Origin: OriginUI, Roles: []string{"member"}}}) {
				t.Errorf("a rule for %s catches a member", inRule)
			}
		}
	}
}

// An answer gives the coming key and leaves the stored rule as it is.
func TestShownRules(t *testing.T) {
	in := []Rule{{Name: "r", Conditions: Conditions{RequesterRoles: []string{"fixer", "member", roleCAB}}}}
	out, err := json.Marshal(ShownRules(in))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"remediator","member","`+roleCAB) || in[0].Conditions.RequesterRoles[0] != "fixer" {
		t.Errorf("answer %s, stored %v", out, in[0].Conditions.RequesterRoles)
	}
	if ShownRules(nil) == nil {
		t.Error("no rules must be an empty list")
	}
}
