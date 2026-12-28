package aicheck

import (
	"encoding/json"
	"os"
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
	noLimit := func(x *aicheckdom.Stored) { x.LimitTokens = 0 }
	for name, tc := range map[string]struct {
		s    *aicheckdom.Stored
		c    Caller
		want []string
	}{
		"ready":                   {s(aicheckdom.StateReady, nil), runner, []string{"start", "suspend", "cancel", "change"}},
		"ready without a limit":   {s(aicheckdom.StateReady, noLimit), runner, []string{"start", "suspend", "cancel", "change"}},
		"no limit, another":       {s(aicheckdom.StateReady, noLimit), Caller{Person: other, MayAsk: true}, []string{"suspend", "cancel"}},
		"no limit, without AI":    {s(aicheckdom.StateReady, noLimit), Caller{Person: who, MayDecide: true}, nil},
		"no limit, a program":     {s(aicheckdom.StateReady, noLimit), Caller{Person: who, MayAsk: true, ByAutomation: true}, nil},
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

// The page's test draws the ready screen with this file: it has to stay the
// answer the server gives. The limit is typed on that screen, so "start" is
// offered before there is one.
func TestActions_ReadyWithoutALimit_IsWhatThePageIsTestedWith(t *testing.T) {
	raw, err := os.ReadFile("../../../../web/src/features/ai-checks/__tests__/ready-actions.json")
	require.NoError(t, err)
	var page []string
	require.NoError(t, json.Unmarshal(raw, &page))
	who := shared.NewID()
	ready := &aicheckdom.Stored{Check: aicheckdom.Check{State: aicheckdom.StateReady}, StartedBy: who, Runner: who, Prepare: true}
	require.Equal(t, page, Actions(ready, Caller{Person: who, MayAsk: true, MayDecide: true}))
}
