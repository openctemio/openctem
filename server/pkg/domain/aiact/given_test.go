package aiact_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Taking work was confirmed when the person gave it, so the general choice
// "ask before every change" does not ask again. Set for this kind alone, "ask"
// can only mean that somebody did not want it to run.
func TestTakingGivenWorkRunsOrNot(t *testing.T) {
	kind := string(aiact.GroupTakeWork)
	for name, c := range map[string]struct {
		mode   aiact.Mode
		groups map[string]string
		reads  bool
		want   aiact.Way
	}{
		"nothing chosen":                      {want: aiact.WayRun},
		"ask before every change":             {mode: aiact.ModeAskAll, want: aiact.WayRun},
		"read only":                           {mode: aiact.ModeReadOnly, want: aiact.WayNever},
		"a connection that only reads":        {reads: true, want: aiact.WayNever},
		"never for this kind":                 {groups: map[string]string{kind: "never"}, want: aiact.WayNever},
		"ask stored for this kind":            {groups: map[string]string{kind: "ask"}, want: aiact.WayNever},
		"ask stored, and before every change": {mode: aiact.ModeAskAll, groups: map[string]string{kind: "ask"}, want: aiact.WayNever},
		"comments never":                      {groups: map[string]string{string(aiact.GroupComment): "never"}, want: aiact.WayRun},
	} {
		s := aiact.ParseSettings(string(c.mode), c.groups)
		s.ConnectionReads = c.reads
		if got := aiact.Decide(s, "ai:work:assign_own"); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if got := aiact.Decide(aiact.Settings{Mode: aiact.ModeAskAll}, "findings:comment"); got != aiact.WayAsk {
		t.Errorf("a comment under ask before every change: %s", got)
	}
	if err := aiact.ValidateChoice("normal", map[string]string{kind: "ask"}); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("ask can be stored: %v", err)
	}
	c := aiact.Choices([]aiact.Group{aiact.GroupTakeWork})
	if len(c) != 1 || !slices.Equal(c[0].Allowed, []aiact.Way{aiact.WayRun, aiact.WayNever}) || c[0].ByMode[aiact.ModeAskAll] != aiact.WayRun {
		t.Errorf("the page offers %+v", c)
	}
}
