package aicheck

import (
	"testing"

	"github.com/stretchr/testify/require"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What a page offers is what the service would do for this reader.
func TestActions(t *testing.T) {
	who, other := shared.NewID(), shared.NewID()
	runner := Caller{Person: who, MayAsk: true, MayDecide: true}
	admin := Caller{Person: other, Admin: true, MayAsk: true, MayDecide: true}
	s := func(state aicheckdom.State, change func(*aicheckdom.Stored)) *aicheckdom.Stored {
		x := &aicheckdom.Stored{Check: aicheckdom.Check{State: state}, StartedBy: who, Runner: who, Prepare: true, LimitTokens: 10}
		if change != nil {
			change(x)
		}
		return x
	}
	for name, tc := range map[string]struct {
		s    *aicheckdom.Stored
		c    Caller
		want []string
	}{
		"ready":                   {s(aicheckdom.StateReady, nil), runner, []string{"start", "suspend", "cancel", "change"}},
		"ready without a limit":   {s(aicheckdom.StateReady, func(x *aicheckdom.Stored) { x.LimitTokens = 0 }), runner, []string{"suspend", "cancel", "change"}},
		"trial":                   {s(aicheckdom.StateTrial, func(x *aicheckdom.Stored) { x.TrialLeft = 2 }), runner, []string{"suspend", "cancel", "change", "judge"}},
		"trial to be judged":      {s(aicheckdom.StateReview, func(x *aicheckdom.Stored) { x.TrialLeft = 2 }), runner, []string{"enlarge", "suspend", "cancel", "change", "judge", "decide"}},
		"trial judged":            {s(aicheckdom.StateReview, nil), runner, []string{"run", "enlarge", "suspend", "cancel", "change", "decide"}},
		"paused":                  {s(aicheckdom.StateRunning, func(x *aicheckdom.Stored) { x.Held = aicheckdom.HeldPerson }), runner, []string{"reactivate", "cancel", "change", "decide"}},
		"an administrator":        {s(aicheckdom.StateRunning, nil), admin, []string{"suspend", "cancel", "decide"}},
		"the person is gone":      {s(aicheckdom.StateRunning, func(x *aicheckdom.Stored) { x.Held = aicheckdom.HeldNoAccess }), admin, []string{"cancel", "claim", "decide"}},
		"nobody opened it":        {s(aicheckdom.StateRunning, func(x *aicheckdom.Stored) { x.Held = aicheckdom.HeldNotOpened }), runner, []string{"reactivate", "cancel", "change", "decide"}},
		"nor an administrator":    {s(aicheckdom.StateRunning, func(x *aicheckdom.Stored) { x.Held = aicheckdom.HeldNotOpened }), admin, []string{"cancel", "claim", "decide"}},
		"done":                    {s(aicheckdom.StateDone, nil), runner, []string{"change", "decide"}},
		"done, advice only":       {s(aicheckdom.StateDone, func(x *aicheckdom.Stored) { x.Prepare = false }), runner, []string{"change"}},
		"a reader":                {s(aicheckdom.StateRunning, nil), Caller{Person: who}, nil},
		"a program":               {s(aicheckdom.StateRunning, nil), Caller{Person: who, MayAsk: true, MayDecide: true, ByAutomation: true}, nil},
		"who started, taken over": {s(aicheckdom.StateRunning, func(x *aicheckdom.Stored) { x.Runner = other }), runner, []string{"suspend", "cancel", "decide"}},
	} {
		require.Equal(t, tc.want, Actions(tc.s, tc.c), name)
	}
}
