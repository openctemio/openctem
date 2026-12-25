package aicheck

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestCheck_TheRestNeedsTheTrial(t *testing.T) {
	c := Check{State: StateReady}
	require.ErrorIs(t, c.Run(), ErrNotNow, "not without a trial")
	require.NoError(t, c.Start())
	require.Equal(t, StateTrial, c.State)
	require.ErrorIs(t, c.Run(), ErrNotNow)
	require.NoError(t, c.TrialAnswered(50))
	require.Equal(t, StateReview, c.State)
	c.TrialLeft = 1
	require.ErrorIs(t, c.Run(), ErrTrialOpen, "49 of 50 judged")
	require.Equal(t, StateReview, c.State)
	c.TrialLeft = 0
	require.NoError(t, c.Run())
	require.Equal(t, StateRunning, c.State)
	require.ErrorIs(t, c.Start(), ErrNotNow, "no second start")
	require.True(t, errors.Is(ErrNotNow, shared.ErrConflict))
}

func TestCheck_PauseContinueStopCanBeSentTwice(t *testing.T) {
	c := Check{State: StateRunning}
	for range 2 {
		require.NoError(t, c.Hold(HeldPerson))
		require.Equal(t, HeldPerson, c.Held)
		require.Equal(t, StateRunning, c.State, "it goes on where it was")
	}
	require.False(t, c.Asks())
	for range 2 {
		require.NoError(t, c.Continue())
		require.Empty(t, c.Held)
	}
	require.True(t, c.Asks())
	for range 2 {
		require.NoError(t, c.Stop())
		require.Equal(t, StateStopped, c.State)
	}
	require.ErrorIs(t, c.Continue(), ErrNotNow)
	require.ErrorIs(t, c.Hold(HeldPerson), ErrNotNow)

	done := Check{State: StateDone}
	require.ErrorIs(t, done.Stop(), ErrNotNow)
}

// The first reason stays: a person's pause is not lifted when there is budget
// again.
func TestCheck_WhatContinuesByItself(t *testing.T) {
	for held, itself := range map[Held]bool{
		HeldBudget: true, HeldAway: true, HeldProvider: true, HeldFirst: false, HeldPerson: false, HeldLimit: false, HeldAnswersFail: false,
		HeldNotAllowed: false, HeldNoAccess: false, HeldChanged: false, HeldNotOpened: false,
	} {
		c := Check{State: StateRunning, Held: held}
		require.Equal(t, itself, c.ContinuesByItself(), held)
	}
	c := Check{State: StateRunning, Held: HeldPerson}
	require.NoError(t, c.Hold(HeldBudget))
	require.Equal(t, HeldPerson, c.Held)
	// Paused while it would have gone on by itself: now it waits for the person.
	for _, h := range []Held{HeldBudget, HeldAway, HeldProvider} {
		for _, why := range []Held{HeldPerson, HeldNotOpened, HeldNotAllowed, HeldNoAccess, HeldChanged} {
			c = Check{State: StateRunning, Held: h}
			require.NoError(t, c.Hold(why))
			require.Equal(t, why, c.Held)
			require.ErrorIs(t, c.GoOn(), ErrNotNow, "a person continues it")
			require.Equal(t, why, c.Held)
		}
	}
	c = Check{State: StateRunning, Held: HeldLimit}
	require.NoError(t, c.Hold(HeldNotOpened))
	require.Equal(t, HeldLimit, c.Held, "it waits for a person already")
	c = Check{State: StateRunning, Held: HeldChanged}
	require.NoError(t, c.Hold(HeldPerson))
	require.Equal(t, HeldChanged, c.Held, "it still needs a new trial")
}

// People hear once that the connection refuses. An answer ends that, and a person
// who continues: what they did may have been wrong.
func TestCheck_Refusing(t *testing.T) {
	c := Check{State: StateRunning}
	require.NoError(t, c.Hold(HeldProvider))
	require.True(t, c.Refusing)
	require.NoError(t, c.GoOn())
	require.Equal(t, Check{State: StateRunning, Refusing: true}, c)
	require.ErrorIs(t, c.GoOn(), ErrNotNow, "it does not stand still")
	require.NoError(t, c.Hold(HeldProvider))
	require.NoError(t, c.Continue())
	require.Equal(t, Check{State: StateRunning}, c)
}

// When it tries again, and that nobody waits for it where a person has to act.
func TestStored_NextTry(t *testing.T) {
	since := time.Date(2026, 3, 1, 2, 0, 0, 0, time.UTC)
	later := since.Add(KeyRetry)
	for held, want := range map[Held]time.Time{HeldAway: since.Add(10 * time.Minute), HeldProvider: since.Add(30 * time.Minute)} {
		s := Stored{Check: Check{Held: held}, HeldSince: &since}
		require.Equal(t, want, *s.NextTry(), held)
	}
	for _, held := range []Held{HeldAway, HeldProvider} { // it asks first
		s := Stored{Check: Check{Held: held, Refusing: true}, HeldSince: &since, TryAt: &later}
		require.Equal(t, later, *s.NextTry())
	}
	for _, held := range []Held{"", HeldPerson, HeldBudget, HeldAnswersFail, HeldFirst, HeldNotOpened, HeldChanged} {
		s := Stored{Check: Check{Held: held}, HeldSince: &since, TryAt: &later}
		require.Nil(t, s.NextTry(), held)
	}
}

// Another model or connection than in the trial needs a new trial: a person's
// Continue leads there and not to the rest.
func TestCheck_ChangedConnectionNeedsANewTrial(t *testing.T) {
	c := Check{State: StateRunning, Held: HeldChanged}
	require.NoError(t, c.Continue())
	require.Equal(t, StateTrial, c.State)
}

func TestHoldAfter(t *testing.T) {
	rep := func(n int, o ...Outcome) (out []Outcome) {
		for range n {
			out = append(out, o...)
		}
		return out
	}
	for name, tc := range map[string]struct {
		newest []Outcome
		want   Held
	}{
		"nothing yet":                       {nil, ""},
		"three refusals in a row":           {rep(3, Refused), HeldProvider},
		"two refusals":                      {rep(2, Refused), ""},
		"an answer in between":              {[]Outcome{Refused, Refused, Answered, Refused}, ""},
		"what was not asked does not count": {[]Outcome{Refused, NotAsked, Refused, NotAsked, Refused}, HeldProvider},
		"every second answer fails":         {rep(10, Failed, Answered), HeldAnswersFail},
		"the same, too few to say":          {rep(9, Failed, Answered), ""},
		"9 of 20 fail":                      {append(rep(9, Failed, Answered), Answered, Answered), ""},
		// Errors and unusable answers together: another model would not help.
		"errors and unusable answers": {append(rep(4, Failed, Answered, OwnFault), rep(4, OwnFault, Answered)...), HeldAway},
		"errors alone":                {rep(10, OwnFault, Answered), HeldAway},
		"unusable ones among errors":  {rep(10, Failed, OwnFault), HeldAnswersFail},
		"old failures are over":       {append(rep(20, Answered), rep(20, Failed)...), ""},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, tc.want, HoldAfter(tc.newest)) })
	}
}

// At least 10 of the last 20 without an answer: the connection, whoever was
// answered in between.
func TestMostlyAway(t *testing.T) {
	rep := func(n int, o Outcome) (out []Outcome) {
		for range n {
			out = append(out, o)
		}
		return out
	}
	for name, tc := range map[string]struct {
		newest []Outcome
		want   bool
	}{
		"3 of 20":                 {append(rep(3, OwnFault), rep(17, Answered)...), false},
		"9 of 20":                 {append(rep(9, OwnFault), rep(11, Answered)...), false},
		"10 of 20":                {append(rep(10, OwnFault), rep(10, Answered)...), true},
		"both kinds":              {append(append(rep(5, Refused), rep(5, OwnFault)...), rep(10, Answered)...), true},
		"5 of 5 is too few":       {rep(5, OwnFault), false},
		"older ones do not count": {append(rep(15, Answered), rep(20, OwnFault)...), false},
		"unusable answers do not": {rep(20, Failed), false},
		"not asked does not":      {append(rep(20, NotAsked), rep(10, OwnFault)...), true},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, tc.want, MostlyAway(tc.newest)) })
	}
	a, x := strings.Repeat(EndAnswered, 15), strings.Repeat(EndNone, 4)
	require.False(t, Steady(a+x+EndNone))
	require.True(t, Steady(a+x+EndUnusable))
	require.False(t, Steady(a+x), "too early to say")
}

func TestPace(t *testing.T) {
	for _, tc := range []struct {
		groups  int
		slow    bool
		portion int
		nowSlow bool
	}{
		{0, false, 20, false}, {5000, false, 20, false}, {5001, false, 5, true},
		{4500, true, 5, true}, {4000, true, 5, true}, {3999, true, 20, false},
	} {
		portion, slow := Pace(tc.groups, tc.slow)
		require.Equal(t, tc.portion, portion, "%+v", tc)
		require.Equal(t, tc.nowSlow, slow, "%+v", tc)
	}
}

// A check ends once, from its rest, and nothing makes it go on.
func TestCheck_Finish(t *testing.T) {
	for _, s := range []State{StatePreparing, StateReady, StateLine, StateTrial, StateReview, StateDone, StateStopped} {
		if err := (&Check{State: s}).Finish(); err == nil {
			t.Errorf("%s: finished", s)
		}
	}
	c := Check{State: StateRunning, Held: HeldAway}
	if err := c.Finish(); err != nil || c.State != StateDone || c.Held != "" {
		t.Errorf("got %+v, %v", c, err)
	}
	if c.Continue() == nil || c.Hold(HeldPerson) == nil || c.Asks() {
		t.Error("a finished check goes on")
	}
}

// After a refusal the reason changes with what the small question says. A check
// that only waits for a slow model is not asked first.
func TestCheck_Turn(t *testing.T) {
	c := Check{State: StateRunning}
	require.NoError(t, c.Hold(HeldProvider))
	require.True(t, c.AsksFirst())
	require.False(t, c.Turn(HeldProvider))
	require.False(t, c.Turn(HeldBudget))
	require.True(t, c.Turn(HeldAway))
	require.True(t, c.AsksFirst())
	require.True(t, c.ContinuesByItself())
	require.True(t, c.Turn(HeldProvider))
	away := Check{State: StateRunning, Held: HeldAway}
	require.False(t, away.AsksFirst())
	require.False(t, away.Turn(HeldProvider))
}
