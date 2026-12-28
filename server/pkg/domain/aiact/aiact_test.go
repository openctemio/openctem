package aiact

import "testing"

func TestDecide(t *testing.T) {
	const comment, assign, scan, approve, read = "findings:comment", "findings:assign", "scans:execute", "findings:approve", "findings:read"
	set := func(g Group, w Way) map[Group]Way { return map[Group]Way{g: w} }
	on := map[Group]bool{GroupAssign: true, GroupTasks: true, GroupScans: true}
	for name, c := range map[string]struct {
		s    Settings
		perm string
		also []Group
		want Way
	}{
		"nothing chosen, comment":            {Settings{}, comment, nil, WayRun},
		"nothing chosen, assign":             {Settings{}, assign, nil, WayAsk},
		"person switched assign on":          {Settings{PersonGroups: on}, assign, nil, WayRun},
		"person cannot switch tasks on":      {Settings{PersonGroups: on}, "findings:remediation:write", nil, WayAsk},
		"person cannot pass the mode":        {Settings{Mode: ModeAskAll, PersonGroups: on}, assign, nil, WayAsk},
		"person cannot pass the group":       {Settings{Groups: set(GroupAssign, WayAsk), PersonGroups: on}, assign, nil, WayAsk},
		"organization lets assign run":       {Settings{Groups: set(GroupAssign, WayRun)}, assign, nil, WayRun},
		"fix asks whatever is set":           {Settings{Groups: set(GroupFix, WayRun)}, "findings:fix_apply", nil, WayAsk},
		"status asks whatever is set":        {Settings{Groups: set(GroupStatus, WayRun), PersonGroups: map[Group]bool{GroupStatus: true}}, "findings:status", nil, WayAsk},
		"severity asks whatever is set":      {Settings{Groups: set(GroupStatus, WayRun)}, "findings:severity", nil, WayAsk},
		"tasks ask whatever is set":          {Settings{Groups: set(GroupTasks, WayRun)}, "findings:remediation:write", nil, WayAsk},
		"assets ask whatever is set":         {Settings{Groups: set(GroupAssets, WayRun)}, "assets:write", nil, WayAsk},
		"pentest result asks":                {Settings{Groups: set(GroupPentestResult, WayRun)}, "pentest:retests:write", nil, WayAsk},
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

func TestBlocksReading(t *testing.T) {
	s := ParseSettings("read_only", map[string]string{"read_pentest": "never"})
	for perm, want := range map[string]bool{"findings:read": false, "pentest:findings:read": true,
		"findings:comment": false, "findings:approve": false, "findings:new": false} {
		if got := s.BlocksReading(perm); got != want {
			t.Errorf("%s: %v, want %v", perm, got, want)
		}
	}
	if ParseSettings("", nil).BlocksReading("pentest:findings:read") {
		t.Error("an organization that chose nothing keeps reading from AI")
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
		"comments may run":   {"normal", map[string]string{"comment": "run"}, true},
		"fixes may not run":  {"normal", map[string]string{"fix": "run"}, false},
		"tasks may not run":  {"normal", map[string]string{"tasks": "run"}, false},
		"fixes off":          {"normal", map[string]string{"fix": "never"}, true},
		"scans off":          {"normal", map[string]string{"scans": "never"}, true},
		"unknown mode":       {"wild", nil, false},
		"scans may not run":  {"normal", map[string]string{"scans": "run"}, false},
		"delete may not run": {"", map[string]string{"delete": "run"}, false},
		"approving":          {"", map[string]string{"decide": "ask"}, false},
		"reading asks":       {"", map[string]string{"read_findings": "ask"}, false},
		"unknown group":      {"", map[string]string{"new": "never"}, false},
		"unknown way":        {"", map[string]string{"comment": "maybe"}, false},
		"the person's own":   {"", map[string]string{"assign": "person"}, false},
	} {
		if err := ValidateChoice(c.mode, c.groups); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestChoices(t *testing.T) {
	all := make([]Group, 0, len(rules))
	for g := range rules {
		all = append(all, g)
	}
	if len(order) != len(rules) {
		t.Fatalf("%d kinds of work are listed, there are %d", len(order), len(rules))
	}
	got := map[Group]Choice{}
	for _, c := range Choices(all) {
		got[c.Group] = c
	}
	for _, g := range []Group{GroupDecide, GroupSecrets, GroupAdmin} {
		if _, shown := got[g]; shown {
			t.Errorf("%s can be set", g)
		}
	}
	if c := got[GroupComment]; c.ByMode[ModeNormal] != WayRun || c.ByMode[ModeAskAll] != WayAsk || c.ByMode[ModeReadOnly] != WayNever || len(c.Allowed) != 3 {
		t.Errorf("comments: %+v", c)
	}
	if c := got[GroupScans]; len(c.Allowed) != 2 || c.Allowed[0] != WayAsk {
		t.Errorf("scans may run without asking: %+v", c)
	}
	if c := got[GroupReadAssets]; !c.Reads || len(c.Allowed) != 2 || c.Allowed[1] != WayNever {
		t.Errorf("reading assets: %+v", c)
	}
	if len(Choices([]Group{GroupComment})) != 1 {
		t.Error("a kind nobody uses is listed")
	}
}

// Taking work a person gave is a kind of its own: what an organization sets for
// comments does not touch it, and "read only" ends it.
func TestTakingWorkIsItsOwnKind(t *testing.T) {
	const take = "ai_work:take"
	comments := func(w Way) Settings { return Settings{Groups: map[Group]Way{GroupComment: w}} }
	for name, c := range map[string]struct {
		s    Settings
		want Way
	}{
		"nothing chosen":             {Settings{}, WayRun},
		"comments ask":               {comments(WayAsk), WayRun},
		"comments off":               {comments(WayNever), WayRun},
		"this kind off":              {Settings{Groups: map[Group]Way{GroupTakeWork: WayNever}}, WayNever},
		"read only":                  {Settings{Mode: ModeReadOnly}, WayNever},
		"a connection that may read": {Settings{ConnectionReads: true}, WayNever},
	} {
		if got := Decide(c.s, take); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
