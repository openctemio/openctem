package agentact

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Every permission is in exactly one group, and the table names no other.
func TestEveryPermissionHasOneGroup(t *testing.T) {
	known := map[string]bool{}
	for _, p := range permission.AllPermissions() {
		known[string(p)] = true
		if _, ok := GroupOf(string(p)); !ok {
			t.Errorf("%s has no group: add it to permissionsOf in table.go; one that changes something starts in a group that asks", p)
		}
	}
	seen := map[string]Group{}
	for g, perms := range permissionsOf {
		if _, ok := rules[g]; !ok {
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
	for g := range rules {
		if len(permissionsOf[g]) == 0 {
			t.Errorf("group %s holds no permission", g)
		}
	}
}

// What a connection can never carry never runs by itself here either.
func TestNothingAConnectionNeverCarriesRuns(t *testing.T) {
	everything := Settings{Groups: map[Group]Way{}, PersonGroups: map[Group]bool{}}
	for g := range rules {
		everything.Groups[g], everything.PersonGroups[g] = WayRun, true
	}
	for _, p := range permission.AllPermissions() {
		g, _ := GroupOf(string(p))
		if mcpoauth.NeverOverMCP(string(p)) && !rules[g].reads && Decide(everything, string(p)) == WayRun {
			t.Errorf("%s runs without asking", p)
		}
	}
}

func TestDecide(t *testing.T) {
	const comment, status, scan, approve, read = "findings:comment", "findings:status", "scans:execute", "findings:approve", "findings:read"
	set := func(g Group, w Way) map[Group]Way { return map[Group]Way{g: w} }
	on := map[Group]bool{GroupStatus: true, GroupTasks: true, GroupScans: true}
	for name, c := range map[string]struct {
		s    Settings
		perm string
		also []Group
		want Way
	}{
		"nothing chosen, comment":            {Settings{}, comment, nil, WayRun},
		"nothing chosen, status":             {Settings{}, status, nil, WayAsk},
		"person switched status on":          {Settings{PersonGroups: on}, status, nil, WayRun},
		"person cannot switch tasks on":      {Settings{PersonGroups: on}, "findings:remediation:write", nil, WayAsk},
		"person cannot pass the mode":        {Settings{Mode: ModeAskAll, PersonGroups: on}, status, nil, WayAsk},
		"person cannot pass the group":       {Settings{Groups: set(GroupStatus, WayAsk), PersonGroups: on}, status, nil, WayAsk},
		"organization lets status run":       {Settings{Groups: set(GroupStatus, WayRun)}, status, nil, WayRun},
		"scan asks whatever is set":          {Settings{Groups: set(GroupScans, WayRun)}, scan, nil, WayAsk},
		"scan switched off":                  {Settings{Groups: set(GroupScans, WayNever)}, scan, nil, WayNever},
		"approving is never":                 {Settings{Groups: set(GroupDecide, WayRun)}, approve, nil, WayNever},
		"many comments":                      {Settings{}, comment, []Group{GroupBulk}, WayAsk},
		"many comments, bulk set to run":     {Settings{Groups: set(GroupBulk, WayRun)}, comment, []Group{GroupBulk}, WayAsk},
		"ask before all, comment":            {Settings{Mode: ModeAskAll}, comment, nil, WayAsk},
		"ask before all, reading":            {Settings{Mode: ModeAskAll}, read, nil, WayRun},
		"read only, comment":                 {Settings{Mode: ModeReadOnly}, comment, nil, WayNever},
		"read only beats an older exception": {Settings{Mode: ModeReadOnly, Groups: set(GroupComment, WayRun)}, comment, nil, WayNever},
		"read only, reading":                 {Settings{Mode: ModeReadOnly}, read, nil, WayRun},
		"connection reads":                   {Settings{ConnectionReads: true}, comment, nil, WayNever},
		"connection reads, reading":          {Settings{ConnectionReads: true}, read, nil, WayRun},
		"reading switched off":               {Settings{Groups: set(GroupReadFindings, WayNever)}, read, nil, WayNever},
		"unknown permission":                 {Settings{}, "findings:new", nil, WayNever},
		"unknown group":                      {Settings{}, comment, []Group{"new"}, WayNever},
		"unknown mode":                       {Settings{Mode: "new"}, comment, nil, WayNever},
		"unknown way":                        {Settings{Groups: set(GroupComment, "maybe")}, comment, nil, WayNever},
	} {
		if got := Decide(c.s, c.perm, c.also...); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

func TestBlocks(t *testing.T) {
	s := ParseSettings("read_only", map[string]string{"read_pentest": "never"})
	for perm, want := range map[string]bool{"findings:read": false, "pentest:findings:read": true, "findings:comment": true,
		// Never possible anyway: the setting takes nothing away.
		"findings:approve": false, "findings:new": false} {
		if got := s.Blocks(perm); got != want {
			t.Errorf("%s: %v, want %v", perm, got, want)
		}
	}
	if ParseSettings("", nil).Blocks("findings:comment") {
		t.Error("an organization that chose nothing blocks comments")
	}
}

func TestValidateChoice(t *testing.T) {
	for name, c := range map[string]struct {
		mode   string
		groups map[string]string
		ok     bool
	}{
		"nothing":            {"", nil, true},
		"read only":          {"read_only", nil, true},
		"tasks may run":      {"normal", map[string]string{"tasks": "run"}, true},
		"scans off":          {"normal", map[string]string{"scans": "never"}, true},
		"unknown mode":       {"wild", nil, false},
		"scans may not run":  {"normal", map[string]string{"scans": "run"}, false},
		"delete may not run": {"", map[string]string{"delete": "run"}, false},
		"approving":          {"", map[string]string{"decide": "ask"}, false},
		"reading asks":       {"", map[string]string{"read_findings": "ask"}, false},
		"unknown group":      {"", map[string]string{"new": "never"}, false},
		"unknown way":        {"", map[string]string{"comment": "maybe"}, false},
		"the person's own":   {"", map[string]string{"status": "person"}, false},
	} {
		if err := ValidateChoice(c.mode, c.groups); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
