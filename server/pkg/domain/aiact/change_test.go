package aiact

import (
	"fmt"
	"maps"
	"slices"
	"testing"
)

// The decision without a change mode, written out again: with the mode page
// every answer must be this one.
func wayOfBefore(s Settings, g Group) Way {
	r, ok := rules[g]
	if !ok {
		return WayNever
	}
	if !r.reads && s.ConnectionReads {
		return WayNever
	}
	way := r.way
	if !r.reads {
		switch s.Mode {
		case "", ModeNormal:
		case ModeAskAll:
			if !r.given {
				way = stricterBefore(way, WayAsk)
			}
		default:
			return WayNever
		}
	}
	if set, ok := s.Groups[g]; ok {
		way = set
		if r.given && way == WayAsk {
			way = WayNever
		}
	}
	return stricterBefore(way, r.floor)
}

func stricterBefore(a, b Way) Way {
	rank := func(w Way) int {
		switch w {
		case WayRun:
			return 0
		case WayAsk:
			return 1
		default:
			return 2
		}
	}
	if rank(a) >= rank(b) {
		if rank(a) == 2 {
			return WayNever
		}
		return a
	}
	return stricterBefore(b, a)
}

func decideBefore(s Settings, perm string, acts ...Group) Way {
	kinds := KindsOf(perm, acts...)
	if len(kinds) == 0 {
		return WayNever
	}
	way := WayRun
	for _, g := range kinds {
		way = stricterBefore(way, wayOfBefore(s, g))
	}
	// Both can widen the scan scope; no connection carries the third.
	if perm == "attack_surface:programs:write" || perm == "attack_surface:scope:write" || perm == "ai:work:assign" {
		way = stricterBefore(way, WayAsk)
	}
	return way
}

// What is confirmed on our page whatever the connection chose, written out so
// that a new permission of these kinds has to be looked at. Approvals, secrets
// and administration are never an AI's at all.
var pageOnlyPermissions = []string{
	"assets:export",
	"assets:groups:delete",
	"attack_surface:programs:write",
	"attack_surface:scope:write",
	"findings:delete",
	"findings:export",
	"findings:exposures:delete",
	"pentest:campaigns:delete",
	"pentest:findings:delete",
	"reports:manage",
	"scans:delete",
}

var actSets = [][]Group{
	nil,
	{GroupReadFindings},
	{GroupAssets},
	{GroupScans},
	{GroupBulk},
	{GroupExport},
	{GroupDelete},
}

// plain are the facts of one ordinary change to one record.
var plain = Facts{Records: 1, Dismisses: No, Critical: No, Recoverable: Yes}

var factCases = map[string]struct {
	f Facts
	// page: these facts alone keep the confirmation on our page.
	page bool
}{
	"one ordinary record":     {f: plain},
	"nothing stated":          {f: Facts{}, page: true},
	"number not known":        {f: Facts{Dismisses: No, Critical: No, Recoverable: Yes}, page: true},
	"a negative number":       {f: Facts{Records: -1, Dismisses: No, Recoverable: Yes}, page: true},
	"the most at once":        {f: Facts{Records: MaxRecords, Dismisses: No, Recoverable: Yes}},
	"too many at once":        {f: Facts{Records: MaxRecords + 1, Dismisses: No, Recoverable: Yes}, page: true},
	"dismissal not stated":    {f: Facts{Records: 1, Critical: No, Recoverable: Yes}, page: true},
	"dismiss one":             {f: Facts{Records: 1, Dismisses: Yes, Critical: No, Recoverable: Yes}},
	"dismiss many":            {f: Facts{Records: 2, Dismisses: Yes, Critical: No, Recoverable: Yes}, page: true},
	"dismiss a critical one":  {f: Facts{Records: 1, Dismisses: Yes, Critical: Yes, Recoverable: Yes}, page: true},
	"dismiss, severity blank": {f: Facts{Records: 1, Dismisses: Yes, Recoverable: Yes}, page: true},
	"change a critical one":   {f: Facts{Records: 1, Dismisses: No, Critical: Yes, Recoverable: Yes}},
	"cannot be brought back":  {f: Facts{Records: 1, Dismisses: No, Critical: No, Recoverable: No}, page: true},
}

// settingsOfAll are every organization mode, every way stored for one of the
// act's kinds (also values that may not be stored) and a connection that only
// reads.
func settingsOfAll(kinds []Group) []Settings {
	out := []Settings{}
	for _, mode := range []Mode{"", ModeNormal, ModeAskAll, ModeReadOnly, "later"} {
		groups := []map[Group]Way{nil}
		for _, g := range kinds {
			for _, w := range []Way{WayRun, WayAsk, WayNever, WayAskApp, "person", "later"} {
				groups = append(groups, map[Group]Way{g: w})
			}
		}
		for _, set := range groups {
			for _, reads := range []bool{false, true} {
				out = append(out, Settings{Mode: mode, Groups: set, ConnectionReads: reads})
			}
		}
	}
	return out
}

// organizationAsks: the organization chose to be asked, for everything or for
// one of these kinds.
func organizationAsks(s Settings, kinds []Group) bool {
	return s.Mode == ModeAskAll || slices.ContainsFunc(kinds, func(g Group) bool { return s.Groups[g] == WayAsk })
}

// Every permission, in every change mode, under every organization choice.
func TestChangeModeTable(t *testing.T) {
	cells, wrong := 0, 0
	check := func(want, got Way, format string, args ...any) {
		cells++
		if got == want {
			return
		}
		if wrong++; wrong <= 20 {
			t.Errorf(format+": %s, want %s", append(args, got, want)...)
		}
	}
	for _, perm := range slices.Sorted(maps.Keys(groupOf)) {
		seen := map[string]bool{}
		for _, acts := range actSets {
			kinds := KindsOf(perm, acts...)
			// Two lists of acts that come to the same kinds are one case.
			if key := fmt.Sprint(kinds); seen[key] {
				continue
			} else {
				seen[key] = true
			}
			pageOnly := slices.Contains(pageOnlyPermissions, perm) ||
				slices.Contains(kinds, GroupExport) ||
				(slices.Contains(kinds, GroupDelete) && perm != "assets:delete")
			for _, s := range settingsOfAll(kinds) {
				before := decideBefore(s, perm, acts...)
				keep := pageOnly || organizationAsks(s, kinds)
				for name, fc := range factCases {
					for _, change := range []ChangeMode{"", ChangeOnPage, "later", ChangeInApp, ChangeAtOnce} {
						s.Change = change
						want := before
						// A delete asks for a stated way back.
						deleteUnstated := slices.Contains(kinds, GroupDelete) && fc.f.Recoverable != Yes
						if before == WayAsk && !keep && !fc.page && !deleteUnstated {
							switch change {
							case ChangeInApp:
								want = WayAskApp
							case ChangeAtOnce:
								want = WayRun
							}
						}
						check(want, DecideAct(s, perm, fc.f, acts...), "%s %v change=%q org=%s %v reads=%t %s",
							perm, acts, change, s.Mode, s.Groups, s.ConnectionReads, name)
					}
				}
			}
		}
	}
	if wrong > 0 {
		t.Errorf("%d of %d cells wrong", wrong, cells)
	}
	t.Logf("%d cells", cells)
}

// The rows of the specification, readable.
func TestChangeModeRows(t *testing.T) {
	one := plain
	dismiss := Facts{Records: 1, Dismisses: Yes, Critical: No, Recoverable: Yes}
	for name, c := range map[string]struct {
		perm            string
		facts           Facts
		page, app, none Way
	}{
		"comment":                        {"findings:comment", one, WayRun, WayRun, WayRun},
		"take work":                      {"ai:work:assign_own", one, WayRun, WayRun, WayRun},
		"file a request":                 {"findings:request", one, WayRun, WayRun, WayRun},
		"draft a pentest finding":        {"pentest:findings:write", one, WayRun, WayRun, WayRun},
		"change a status":                {"findings:status", one, WayRun, WayRun, WayRun},
		"say a finding is fixed":         {"findings:fix_apply", one, WayRun, WayRun, WayRun},
		"assign":                         {"findings:assign", one, WayRun, WayRun, WayRun},
		"lower a severity":               {"findings:severity", one, WayRun, WayRun, WayRun},
		"dismiss one":                    {"findings:status", dismiss, WayRun, WayRun, WayRun},
		"dismiss a Critical one":         {"findings:status", Facts{Records: 1, Dismisses: Yes, Critical: Yes}, WayRun, WayRun, WayRun},
		"dismiss many":                   {"findings:bulk_update", Facts{Records: 50, Dismisses: Yes, Critical: No}, WayRun, WayRun, WayRun},
		"change 200 at once":             {"findings:bulk_update", Facts{Records: 200, Dismisses: No}, WayRun, WayRun, WayRun},
		"add an asset":                   {"assets:write", one, WayRun, WayRun, WayRun},
		"delete an asset (recoverable)":  {"assets:delete", one, WayAsk, WayAskApp, WayRun},
		"delete a finding":               {"findings:delete", one, WayAsk, WayAsk, WayAsk},
		"start a scan":                   {"scans:execute", one, WayRun, WayRun, WayRun},
		"export":                         {"findings:export", one, WayRun, WayRun, WayRun},
		"widen the scope":                {"attack_surface:scope:write", one, WayNever, WayNever, WayNever},
		"join a program":                 {"attack_surface:programs:write", one, WayAsk, WayAsk, WayAsk},
		"approve":                        {"findings:approve", one, WayNever, WayNever, WayNever},
		"secrets":                        {"findings:credentials:reveal", one, WayNever, WayNever, WayNever},
		"members":                        {"team:members:write", one, WayNever, WayNever, WayNever},
		"roles":                          {"team:roles:assign", one, WayNever, WayNever, WayNever},
		"settings":                       {"settings:write", one, WayNever, WayNever, WayNever},
		"integrations":                   {"integrations:manage", one, WayNever, WayNever, WayNever},
		"automations":                    {"automations:write", one, WayNever, WayNever, WayNever},
		"sensors":                        {"sensors:write", one, WayNever, WayNever, WayNever},
		"service accounts":               {"service_accounts:manage", one, WayNever, WayNever, WayNever},
		"a permission nobody classified": {"findings:new_thing", one, WayNever, WayNever, WayNever},
	} {
		for change, want := range map[ChangeMode]Way{ChangeOnPage: c.page, ChangeInApp: c.app, ChangeAtOnce: c.none} {
			if got := DecideAct(Settings{Change: change}, c.perm, c.facts); got != want {
				t.Errorf("%s, change=%s: %s, want %s", name, change, got, want)
			}
		}
	}
}

// A question that states no facts is never answered more easily.
func TestDecideWithoutFactsNeverLoosens(t *testing.T) {
	for perm := range groupOf {
		for _, change := range []ChangeMode{ChangeInApp, ChangeAtOnce} {
			if got, want := Decide(Settings{Change: change}, perm), Decide(Settings{}, perm); got != want {
				t.Errorf("%s, change=%s: %s, want %s", perm, change, got, want)
			}
		}
	}
}

// Only a person's own connection has a choice; anything else is on our page.
func TestChangeModeOf(t *testing.T) {
	for _, c := range []struct {
		stored string
		person bool
		want   ChangeMode
	}{
		{"page", true, ChangeOnPage},
		{"app", true, ChangeInApp},
		{"none", true, ChangeAtOnce},
		{"", true, ChangeOnPage},
		{"later", true, ChangeOnPage},
		{"app", false, ChangeOnPage},
		{"none", false, ChangeOnPage},
	} {
		if got := ChangeModeOf(c.stored, c.person); got != c.want {
			t.Errorf("stored %q, person %t: %q, want %q", c.stored, c.person, got, c.want)
		}
	}
}
