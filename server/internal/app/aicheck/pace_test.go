package aicheck

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type paceReads struct {
	aicheckdom.Reads
	speed aicheckdom.Speed
	at    aicheckdom.At
}

func (r paceReads) Speed(context.Context, shared.ID, shared.ID, string) (aicheckdom.Speed, error) {
	return r.speed, nil
}

func (r paceReads) AtIt(context.Context, shared.ID, shared.ID, *shared.DataScope) (aicheckdom.At, error) {
	return r.at, nil
}

type paceStore struct {
	aicheckdom.Store
	check aicheckdom.Stored
}

func (s paceStore) Get(context.Context, shared.ID, shared.ID) (*aicheckdom.Stored, error) {
	return &s.check, nil
}

// What is told of the pace depends on why the check works or does not.
func TestPace(t *testing.T) {
	now := time.Now().UTC()
	last := now.Add(-time.Minute)
	reads := paceReads{speed: aicheckdom.Speed{Left: 10, LastAnswer: last, Hour: aicheckdom.Ended{N: 21, First: last.Add(-time.Minute), Last: last}}}
	k := NewChecks(nil, reads, nil, nil)
	stored := func(state aicheckdom.State, held aicheckdom.Held, hours aicheckdom.Hours) *aicheckdom.Stored {
		s := &aicheckdom.Stored{Connection: "one"}
		s.State, s.Held, s.Hours = state, held, hours
		return s
	}
	pace := func(s *aicheckdom.Stored) Pace {
		p, err := k.Pace(context.Background(), shared.NewID(), s)
		require.NoError(t, err)
		return p
	}

	p := pace(stored(aicheckdom.StateRunning, "", aicheckdom.Hours{}))
	require.Equal(t, 20, p.PerMinute)
	require.NotNil(t, p.SecondsLeft)
	require.Equal(t, last, *p.LastAnswer)
	require.Nil(t, p.HoursOpenAt)

	p = pace(stored(aicheckdom.StateRunning, aicheckdom.HeldAway, aicheckdom.Hours{}))
	require.Zero(t, p.PerMinute)
	require.Nil(t, p.SecondsLeft)
	require.Equal(t, last, *p.LastAnswer, "standing still, it still says when it last answered")

	m := now.Hour()*60 + now.Minute()
	closed := aicheckdom.Hours{From: (m + 120) % 1440, To: (m + 180) % 1440, Zone: time.UTC}
	p = pace(stored(aicheckdom.StateRunning, "", closed))
	require.Zero(t, p.PerMinute)
	require.NotNil(t, p.HoursOpenAt)
	require.WithinDuration(t, now.Add(2*time.Hour), *p.HoursOpenAt, time.Minute)
	require.Nil(t, pace(stored(aicheckdom.StateReady, "", closed)).HoursOpenAt, "not started")
	require.Nil(t, pace(stored(aicheckdom.StateDone, "", aicheckdom.Hours{})).LastAnswer)
}

// SECURITY: the link to the work is told only to who may open it.
func TestAtItNamesTheWorkOnlyToWhoMayOpenIt(t *testing.T) {
	starter, check := shared.NewID(), shared.NewID()
	store := paceStore{}
	store.check.StartedBy = starter
	k := NewChecks(store, paceReads{at: aicheckdom.At{State: aicheckdom.AtWaiting, Check: check}}, nil, nil)
	named := func(c Caller) shared.ID {
		a, err := k.AtIt(context.Background(), c, shared.NewID())
		require.NoError(t, err)
		require.Equal(t, aicheckdom.AtWaiting, a.State)
		return a.Check
	}
	require.Equal(t, check, named(Caller{Person: starter}))
	require.Equal(t, check, named(Caller{Person: shared.NewID(), Admin: true}))
	require.True(t, named(Caller{Person: shared.NewID()}).IsZero())
}
