package integration

// A connection that refuses for a while: the check goes on without a person
// (docs/specs/ai-check-findings.md, R7 and R55).

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// refused makes a check of 30 stand still because the connection refuses.
func (g *engineRig) refused(small *smallQuestion, code string) shared.ID {
	g.t.Helper()
	g.engine.SetProber(small)
	check := g.made(g.findings(30)...)
	g.start(check)
	require.Equal(g.t, aicheck.HeldProvider, g.goOn(check, code, aicheck.StateReview).Held)
	small.n = 0
	return check
}

func TestAICheckEngine_TheConnectionTakesItAgain(t *testing.T) {
	for _, code := range []string{"not_an_ai_answer", "wrong_address", "certificate", "model_not_available", "provider_quota_exceeded", "provider_auth_failed"} {
		t.Run(code, func(t *testing.T) {
			g := newEngineRig(t)
			small := &smallQuestion{known: true}
			check := g.refused(small, code)
			require.Zero(t, g.counts(check).InQueue, "nothing waits at a connection that refuses")
			// A night of it: one small question each half hour, no finding, nobody told again.
			g.later(time.Minute) // the database rounds the time of the next try
			for range 12 {
				g.step(check)
				g.later(5 * time.Minute)
			}
			g.later(time.Minute)
			g.step(check)
			require.Equal(t, 2, small.n)
			require.Zero(t, g.counts(check).InQueue)
			require.Equal(t, aicheck.HeldProvider, g.state(check).Held)
			small.yes = true
			g.later(31 * time.Minute)
			g.step(check)
			require.Empty(t, g.state(check).Held)
			require.Equal(t, 3, small.n)
			require.Equal(t, aicheck.FewPortion, g.counts(check).InQueue, "few at once until it is steady")
			require.Len(t, g.news(), 1)
			g.finish("")
			g.step(check)
			require.Equal(t, []aicheckapp.News{{What: aicheckapp.StandsStill, Why: aicheck.HeldProvider}, {What: aicheckapp.GoesOn}}, g.news())
			require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
			require.Equal(t, 30, g.counts(check).Answered)
			require.Len(t, g.news(), 3, "and that the trial waits")
		})
	}
}

// A refused key is tried after 30 minutes, then every two hours.
func TestAICheckEngine_ARefusedKeyIsTriedSeldom(t *testing.T) {
	g := newEngineRig(t)
	small := &smallQuestion{known: true, key: true}
	check := g.refused(small, "provider_auth_failed")
	for i := range 6 * 12 { // six hours
		g.step(check)
		if i == 5 {
			require.Zero(t, small.n)
		}
		g.later(5 * time.Minute)
	}
	require.Equal(t, 3, small.n)
	require.Len(t, g.news(), 1)
}

// Whoever saves the connection may have put it right: it is tried at once, and
// once for each time it is saved.
func TestAICheckEngine_ANewKeyIsTriedAtOnce(t *testing.T) {
	g := newEngineRig(t)
	small := &smallQuestion{known: true, key: true}
	check := g.refused(small, "provider_auth_failed")
	g.later(31 * time.Minute)
	g.step(check)
	require.Equal(t, 1, small.n)
	g.later(5 * time.Minute)
	g.step(check)
	require.Equal(t, 1, small.n)
	g.world.place.SavedAt = g.world.now // still a wrong key
	for range 3 {
		g.later(time.Minute)
		g.step(check)
	}
	require.Equal(t, 2, small.n)
	require.Equal(t, aicheck.HeldProvider, g.state(check).Held)
	small.yes, small.key, g.world.place.SavedAt = true, false, g.world.now
	g.later(time.Minute)
	g.step(check)
	require.Empty(t, g.state(check).Held)
	require.Equal(t, aicheck.FewPortion, g.counts(check).InQueue)
}

// The clock was set back after the connection was saved: that it was saved says
// nothing until the clock is there again, and does not ask at every step.
func TestAICheckEngine_SavedInTheFuture(t *testing.T) {
	g := newEngineRig(t)
	small := &smallQuestion{known: true, key: true}
	check := g.refused(small, "provider_auth_failed")
	g.world.place.SavedAt = g.world.now.Add(time.Hour)
	for range 10 {
		g.step(check)
		g.later(4 * time.Minute)
	}
	require.Equal(t, 1, small.n, "after 30 minutes")
	g.later(21 * time.Minute)
	for range 10 {
		g.step(check)
		g.later(time.Minute)
	}
	require.Equal(t, 2, small.n, "the clock has passed it")
}

// It takes the small question and none of the findings: nobody hears it again at
// every try, and it tries seldom.
func TestAICheckEngine_OnlyTheSmallQuestionIsTaken(t *testing.T) {
	g := newEngineRig(t)
	check := g.refused(&smallQuestion{known: true, yes: true}, "provider_quota_exceeded")
	asked := g.one(`SELECT count(*) FROM ai_triage_results`)
	for range 5 * 12 { // five hours
		g.step(check)
		g.finish("provider_quota_exceeded")
		g.later(5 * time.Minute)
	}
	require.Len(t, g.news(), 1)
	require.Zero(t, g.counts(check).Failed)
	require.Equal(t, "15", g.one(`SELECT (count(*) - $1::int)::text FROM ai_triage_results`, asked), "after 30 minutes and twice after two hours")
}

// Whatever else has to stop the check stops the small question too.
func TestAICheckEngine_NoSmallQuestionWhenItMayNotGoOn(t *testing.T) {
	for name, stop := range map[string]func(*engineRig, shared.ID){
		"a person paused it": func(g *engineRig, c shared.ID) {
			g.change(c, func(k *aicheck.Check) error { return k.Hold(aicheck.HeldPerson) })
		},
		"an administrator paused":  func(g *engineRig, _ shared.ID) { g.world.place.Paused = true },
		"AI is off":                func(g *engineRig, _ shared.ID) { g.world.place.Held = aicheck.HeldNotAllowed },
		"the budget is used up":    func(g *engineRig, _ shared.ID) { g.world.place.Held = aicheck.HeldBudget },
		"another connection":       func(g *engineRig, _ shared.ID) { g.world.place.Fingerprint = "two" },
		"the person has lost it":   func(g *engineRig, _ shared.ID) { g.world.gone[g.who] = true },
		"nobody opened it, 3 days": func(g *engineRig, _ shared.ID) { g.exec(`UPDATE ai_checks SET seen_at = now() - interval '73 hours'`) },
		"its own limit is reached": func(g *engineRig, _ shared.ID) { g.exec(`UPDATE ai_checks SET used_tokens = limit_tokens`) },
		"stopped":                  func(g *engineRig, c shared.ID) { g.change(c, (*aicheck.Check).Stop) },
	} {
		t.Run(name, func(t *testing.T) {
			g := newEngineRig(t)
			small := &smallQuestion{known: true, yes: true}
			check := g.refused(small, "not_an_ai_answer")
			g.exec(`UPDATE ai_checks SET connection = 'one' WHERE id = $1`, check.String())
			stop(g, check)
			for range 3 {
				g.later(3 * time.Hour)
				g.step(check)
			}
			require.Zero(t, small.n)
			require.Zero(t, g.counts(check).InQueue)
			if name == "a person paused it" {
				require.Equal(t, aicheck.HeldPerson, g.state(check).Held)
			}
		})
	}
}

// The connection is shared: one check asks it, the others go by the answer.
func TestAICheckStore_OneSmallQuestionForAConnection(t *testing.T) {
	g := newEngineRig(t)
	now, held := time.Now(), time.Now().Add(-time.Hour)
	var saved time.Time
	take := func(at, since time.Time) (bool, bool, time.Time) {
		took, answered, next, err := g.checks.TakeTry(g.ctx, g.conn, at, since, saved)
		require.NoError(t, err)
		return took, answered, next
	}
	took, _, _ := take(now, held)
	require.True(t, took)
	took, answered, _ := take(now, held)
	require.False(t, took || answered, "it is being asked")
	require.NoError(t, g.checks.Tried(g.ctx, g.conn, false, now.Add(30*time.Minute)))
	took, answered, next := take(now.Add(29*time.Minute), held)
	require.False(t, took || answered)
	require.WithinDuration(t, now.Add(30*time.Minute), next, time.Millisecond)
	took, _, _ = take(now.Add(30*time.Minute), held)
	require.True(t, took)
	require.NoError(t, g.checks.Tried(g.ctx, g.conn, true, now.Add(time.Hour)))
	took, answered, _ = take(now.Add(31*time.Minute), held)
	require.False(t, took)
	require.True(t, answered, "the others go on without asking")
	other := g.conn + "-other"
	took, answered, _, err := g.checks.TakeTry(g.ctx, other, now, held, saved)
	require.NoError(t, err)
	require.True(t, took && !answered, "another connection has its own")
	// It refused another check after that answer.
	took, answered, _ = take(now.Add(40*time.Minute), now.Add(35*time.Minute))
	require.False(t, took || answered)
	// The server died while it asked.
	took, _, _ = take(now.Add(time.Hour), now.Add(35*time.Minute))
	require.True(t, took)
	took, _, _ = take(now.Add(62*time.Minute), now.Add(35*time.Minute))
	require.True(t, took)
}

// A page in place of an answer to one text only: a filter. It goes to a person,
// and the others go on.
func TestAICheckEngine_APageForOneText(t *testing.T) {
	g := newEngineRig(t)
	g.engine.SetProber(&smallQuestion{yes: true, known: true})
	f := g.findings(20)
	check := g.made(f...)
	g.start(check)
	for range 20 {
		g.step(check)
		g.fail("not_an_ai_answer", f[3])
		g.finish("")
		require.Empty(t, g.state(check).Held)
		g.later(11 * time.Minute)
	}
	require.Equal(t, 19, g.counts(check).Answered)
	require.Equal(t, 1, g.counts(check).Failed)
	require.Equal(t, aicheck.StateReview, g.state(check).State)
}

// A fault of the platform itself for some minutes, and answers that break off:
// no other model is needed, and nothing goes to a person for it.
func TestAICheckEngine_AFaultThatPasses(t *testing.T) {
	for _, code := range []string{"internal_error", "stuck_timeout", "provider_unavailable"} {
		t.Run(code, func(t *testing.T) {
			g := newEngineRig(t)
			g.engine.SetProber(&smallQuestion{known: true})
			check := g.made(g.findings(30)...)
			g.start(check)
			for range 3 {
				g.step(check)
				g.finish(code)
				g.step(check)
				require.Equal(t, aicheck.HeldAway, g.state(check).Held)
				g.later(11 * time.Minute)
			}
			require.Zero(t, g.counts(check).Failed)
			require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
			require.Equal(t, 30, g.counts(check).Answered)
		})
	}
}
