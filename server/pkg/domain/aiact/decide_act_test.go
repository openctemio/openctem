package aiact_test

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
)

func TestDecideAct(t *testing.T) {
	off := aiact.Settings{Groups: map[aiact.Group]aiact.Way{aiact.GroupReadFindings: aiact.WayNever}}
	statusAsks := aiact.Settings{Groups: map[aiact.Group]aiact.Way{aiact.GroupStatus: aiact.WayAsk}}
	for name, c := range map[string]struct {
		set  aiact.Settings
		perm string
		acts []aiact.Group
		want aiact.Way
	}{
		"its permission alone":                      {perm: "findings:write", want: aiact.WayRun},
		"a kind that asks makes it ask":             {set: statusAsks, perm: "findings:write", acts: []aiact.Group{aiact.GroupStatus}, want: aiact.WayAsk},
		"a status change runs":                      {perm: "findings:write", acts: []aiact.Group{aiact.GroupStatus}, want: aiact.WayRun},
		"a kind that runs does not loosen it":       {perm: "findings:delete", acts: []aiact.Group{aiact.GroupComment}, want: aiact.WayAsk},
		"a retest runs":                             {perm: "findings:verify", acts: []aiact.Group{aiact.GroupScans}, want: aiact.WayRun},
		"accepting a fix is a person's":             {perm: "findings:verify", want: aiact.WayNever},
		"another kind does not open the permission": {perm: "findings:verify", acts: []aiact.Group{aiact.GroupComment}, want: aiact.WayNever},
		"asking to change the scope":                {perm: "attack_surface:scope:write", acts: []aiact.Group{aiact.GroupAssets}, want: aiact.WayAsk},
		"an approval has no narrower act":           {perm: "findings:approve", acts: []aiact.Group{aiact.GroupScans}, want: aiact.WayNever},
		"names and counts of leaked accounts":       {perm: "findings:credentials:read", acts: []aiact.Group{aiact.GroupReadFindings}, want: aiact.WayRun},
		"nobody placed it":                          {perm: "no:such", acts: []aiact.Group{aiact.GroupComment}, want: aiact.WayNever},
		"a kind nobody knows":                       {perm: "findings:comment", acts: []aiact.Group{"later"}, want: aiact.WayNever},
		"sending a report out":                      {perm: "reports:manage", want: aiact.WayRun},
	} {
		if got := aiact.DecideAct(c.set, c.perm, aiact.Facts{}, c.acts...); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	// An organization that keeps findings from AI keeps leaked accounts too.
	if !off.BlocksReading("findings:credentials:read") {
		t.Error("leaked accounts are read although findings are not")
	}
}
