package aiact

import (
	"maps"
	"slices"
	"testing"
)

// Every kind of change runs at once for an organization that chose nothing;
// only a permanent delete and what can widen the scan scope still ask, and
// what is never an AI's stays never (docs/specs/ai-acts.md).

// scopeWideners can add a target to what is scanned.
var scopeWideners = []string{"attack_surface:programs:write", "attack_surface:scope:write"}

func TestEveryChangeRunsAtOnceByDefault(t *testing.T) {
	for _, mode := range []Mode{"", ModeNormal} {
		for perm, g := range groupOf {
			want := WayRun
			switch {
			case g == GroupDecide || g == GroupSecrets || g == GroupAdmin:
				want = WayNever
			case g == GroupDelete || slices.Contains(scopeWideners, perm):
				want = WayAsk
			}
			if got := Decide(Settings{Mode: mode}, perm); got != want {
				t.Errorf("mode %q, %s (%s): %s, want %s", mode, perm, g, got, want)
			}
		}
	}
	// Many at once and sending out are changes too.
	for _, g := range []Group{GroupBulk, GroupExport, GroupScans, GroupStatus} {
		if got := DecideAct(Settings{}, "findings:comment", Facts{}, g); got != WayRun {
			t.Errorf("with %s: %s", g, got)
		}
	}
}

// shippedBefore is the table as organizations made their choices under it.
var shippedBefore = map[Group]Way{
	GroupComment: WayRun, GroupTakeWork: WayRun, GroupRequest: WayRun, GroupPentestDraft: WayRun,
	GroupAssign: WayAsk, GroupFix: WayAsk, GroupStatus: WayAsk, GroupTasks: WayAsk, GroupPentestResult: WayAsk,
	GroupAssets: WayAsk, GroupScans: WayAsk, GroupBulk: WayAsk, GroupExport: WayAsk, GroupDelete: WayAsk,
	GroupDecide: WayNever, GroupSecrets: WayNever, GroupAdmin: WayNever,
}

// What an organization stored means what it meant: ask, ask before every
// change, read only, never and an unknown value, cell by cell.
func TestAStoredChoiceKeepsItsMeaning(t *testing.T) {
	before := func(s Settings, g Group) Way {
		way, change := shippedBefore[g]
		if !change {
			return WayRun
		}
		switch s.Mode {
		case "", ModeNormal:
		case ModeAskAll:
			if g != GroupTakeWork {
				way = stricter(way, WayAsk)
			}
		default:
			return WayNever
		}
		if set, ok := s.Groups[g]; ok {
			way = set
			if g == GroupTakeWork && way == WayAsk {
				way = WayNever
			}
		}
		if shippedBefore[g] == WayNever {
			return WayNever
		}
		// The floor of before.
		if shippedBefore[g] == WayAsk && g != GroupAssign {
			way = stricter(way, WayAsk)
		}
		return way
	}
	cells := 0
	for _, perm := range slices.Sorted(maps.Keys(groupOf)) {
		g := groupOf[perm]
		var stored []map[Group]Way
		for _, w := range []Way{WayAsk, WayNever, "later"} {
			stored = append(stored, map[Group]Way{g: w})
		}
		for _, mode := range []Mode{"", ModeNormal, ModeAskAll, ModeReadOnly, "later"} {
			sets := stored
			// A mode that is itself a stored choice counts with nothing else.
			if mode == ModeAskAll || mode == ModeReadOnly || mode == "later" {
				sets = append([]map[Group]Way{nil}, stored...)
			}
			for _, set := range sets {
				s := Settings{Mode: mode, Groups: set}
				cells++
				if got, want := Decide(s, perm), before(s, g); got != want {
					t.Errorf("mode %q %v, %s: %s, want %s", mode, set, perm, got, want)
				}
			}
		}
	}
	t.Logf("%d cells", cells)
}

// An organization may let any kind of change run, ask or stop, except a
// permanent delete, which always asks or never runs.
func TestAnOrganizationCanSwitchAskingBackOn(t *testing.T) {
	for g := range shippedBefore {
		if rules[g].floor == WayNever {
			continue
		}
		want := []Way{WayRun, WayAsk, WayNever}
		switch g {
		case GroupDelete:
			want = []Way{WayAsk, WayNever}
		case GroupTakeWork:
			want = []Way{WayRun, WayNever}
		}
		c := Choices([]Group{g})
		if len(c) != 1 || !slices.Equal(c[0].Allowed, want) {
			t.Errorf("%s: %+v, want %v", g, c, want)
		}
	}
}
