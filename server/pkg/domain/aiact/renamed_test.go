package aiact

import (
	"slices"
	"testing"
)

// docs/specs/ai-permission-names.md: a caller that still names a permission the
// earlier way gets the same decision. ai:work:assign must never run unasked.
func TestRenamedAI_SameDecision(t *testing.T) {
	renamed := [][2]string{
		{"ai_triage:trigger", "ai:work:assign"},
		{"ai_work:take", "ai:work:assign_own"},
		{"ai_triage:read", "ai:runs:read"},
		{"ai_knowledge:read", "ai:knowledge:read"},
		{"ai_knowledge:manage", "ai:knowledge:manage"},
		{"ai_settings:read", "ai:settings:read"},
		{"ai_settings:limit", "ai:settings:limit"},
		{"ai_access:manage", "ai:access:manage"},
		{"ai_connections:manage", "ai:connections:manage"},
	}
	groups := []Group{}
	for g := range rules {
		groups = append(groups, g)
	}
	var settings []Settings
	for _, mode := range []Mode{"", ModeNormal, ModeAskAll, ModeReadOnly} {
		for _, change := range []ChangeMode{ChangeOnPage, ChangeInApp, ChangeAtOnce} {
			for _, reads := range []bool{false, true} {
				settings = append(settings, Settings{Mode: mode, Change: change, ConnectionReads: reads})
				for _, g := range groups {
					for _, w := range []Way{WayRun, WayAsk, WayNever} {
						settings = append(settings, Settings{Mode: mode, Change: change, ConnectionReads: reads, Groups: map[Group]Way{g: w}})
					}
				}
			}
		}
	}
	for _, p := range renamed {
		old, now := p[0], p[1]
		if a, b := KindsOf(old), KindsOf(now); !slices.Equal(a, b) {
			t.Errorf("kinds: %s %v, %s %v", old, a, now, b)
		}
		for _, s := range settings {
			if a, b := Decide(s, old), Decide(s, now); a != b {
				t.Fatalf("Decide under %+v: %s %s, %s %s", s, old, a, now, b)
			}
			if a, b := DecideAct(s, old, Facts{}), DecideAct(s, now, Facts{}); a != b {
				t.Fatalf("DecideAct under %+v: %s %s, %s %s", s, old, a, now, b)
			}
			if a, b := s.BlocksReading(old), s.BlocksReading(now); a != b {
				t.Fatalf("BlocksReading under %+v: %s %v, %s %v", s, old, a, now, b)
			}
		}
	}
}
