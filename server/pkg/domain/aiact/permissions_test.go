package aiact_test

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Every permission is in exactly one group, and the table names no other.
func TestEveryPermissionHasOneGroup(t *testing.T) {
	known := map[string]bool{}
	for _, p := range permission.AllPermissions() {
		known[string(p)] = true
		if _, ok := aiact.GroupOf(string(p)); !ok {
			t.Errorf("%s has no group: add it to permissionsOf in table.go; one that changes something starts in a group that asks", p)
		}
	}
	seen := map[string]aiact.Group{}
	for g, perms := range aiact.PermissionsOf {
		if _, ok := aiact.Rules[g]; !ok {
			t.Errorf("group %s has no rule", g)
		}
		for _, p := range perms {
			if !known[p] {
				t.Errorf("%s in %s does not exist", p, g)
			}
			if other, ok := seen[p]; ok {
				t.Errorf("%s is in %s and %s", p, other, g)
			}
			seen[p] = g
		}
	}
	for g := range aiact.Rules {
		if len(aiact.PermissionsOf[g]) == 0 {
			t.Errorf("group %s holds no permission", g)
		}
	}
}

// What a connection can never carry never runs by itself here either.
func TestNothingAConnectionNeverCarriesRuns(t *testing.T) {
	everything := aiact.Settings{Groups: map[aiact.Group]aiact.Way{}, PersonGroups: map[aiact.Group]bool{}}
	for g := range aiact.Rules {
		everything.Groups[g], everything.PersonGroups[g] = aiact.WayRun, true
	}
	for _, p := range permission.AllPermissions() {
		g, _ := aiact.GroupOf(string(p))
		if mcpoauth.NeverOverMCP(string(p)) && !aiact.Rules[g].Reads() && aiact.Decide(everything, string(p)) == aiact.WayRun {
			t.Errorf("%s runs without asking", p)
		}
	}
}
