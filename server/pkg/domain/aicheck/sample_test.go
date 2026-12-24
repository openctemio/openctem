package aicheck

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The check stands still once after the first 500 findings of the rest.
func TestCheck_StandsStillOnceAfterTheFirstPart(t *testing.T) {
	c := Check{State: StateRunning, AskedAfterTrial: FirstPart - 1}
	require.False(t, c.FirstPartDone())
	c.AskedAfterTrial = FirstPart
	require.True(t, c.FirstPartDone())
	require.NoError(t, c.Hold(HeldFirst))
	require.False(t, c.Asks())
	require.False(t, c.ContinuesByItself())
	require.NoError(t, c.Continue())
	require.Equal(t, StateRunning, c.State)
	require.False(t, c.FirstPartDone(), "not a second time")

	// A pause by a person before that does not count as having looked.
	d := Check{State: StateRunning, Held: HeldPerson, AskedAfterTrial: 200}
	require.NoError(t, d.Continue())
	d.AskedAfterTrial = FirstPart
	require.True(t, d.FirstPartDone())
}

func group(reasons ...int) (out []GroupItem) {
	for i, n := range reasons {
		for range n {
			out = append(out, GroupItem{Finding: shared.NewID(), Reason: fmt.Sprintf("r%02d", i)})
		}
	}
	return out
}

func TestSample(t *testing.T) {
	for name, tc := range map[string]struct {
		group     []GroupItem
		size      int
		reasons   int
		perReason bool
	}{
		"one reason":      {group(400), 3, 1, false},
		"two findings":    {group(1, 1), 2, 2, false},
		"five reasons":    {group(20, 10, 5, 4, 1), 5, 5, false},
		"ten reasons":     {group(9, 8, 7, 6, 5, 4, 3, 2, 2, 1), 10, 10, false},
		"eleven reasons":  {group(1, 9, 8, 7, 6, 5, 4, 3, 2, 2, 2), 10, 10, true},
		"nothing in it":   {nil, 0, 0, false},
		"two reasons, 12": {group(11, 1), 3, 2, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, perReason := Sample(tc.group)
			require.Len(t, got, tc.size)
			require.Equal(t, tc.perReason, perReason)
			seen, reasons := map[shared.ID]bool{}, map[string]bool{}
			for _, a := range got {
				require.False(t, seen[a.Finding])
				seen[a.Finding], reasons[a.Reason] = true, true
			}
			require.Len(t, reasons, tc.reasons)
			again, _ := Sample(tc.group)
			require.Equal(t, got, again, "the same on every read, or it could never be opened whole")
		})
	}
	got, _ := Sample(group(1, 9, 8, 7, 6, 5, 4, 3, 2, 2, 2))
	for _, a := range got {
		require.NotEqual(t, "r00", a.Reason, "the rarest is the one left out")
	}
}

func TestMayDecide(t *testing.T) {
	g := group(20, 10, 5, 4, 1)
	sample, _ := Sample(g)
	opened := map[shared.ID]bool{}
	for i, a := range sample {
		require.ErrorIs(t, MayDecide(g, opened), ErrNotOpened, "%d of 5 opened", i)
		opened[a.Finding] = true
	}
	require.NoError(t, MayDecide(g, opened))

	many := group(1, 9, 8, 7, 6, 5, 4, 3, 2, 2, 2)
	all := map[shared.ID]bool{}
	for _, a := range many {
		all[a.Finding] = true
	}
	require.ErrorIs(t, MayDecide(many, all), ErrPerReason)
	require.ErrorIs(t, MayDecide(nil, all), ErrNotNow, "nothing to decide")
}

func TestReasonKey(t *testing.T) {
	same := ReasonKey("HTTP/1.1 404 Not Found on web-01.example.com at 10:22:31", "web-01.example.com")
	require.Equal(t, same, ReasonKey("http/1.1  404 not found on db.example.com at 09:01:59", "db.example.com"))
	require.NotEqual(t, same, ReasonKey("The page asks for a sign-in", "web-01.example.com"))
	require.NotEqual(t, ReasonKey("HTTP/1.1 404 Not Found"), ReasonKey("HTTP/1.1 200 OK"))
	require.NotEmpty(t, ReasonKey("12345678"), "only numbers is still a reason")
}
