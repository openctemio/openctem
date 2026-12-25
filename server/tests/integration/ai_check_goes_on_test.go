package integration

// A connection that refuses for a while: the check goes on without a person
// (docs/specs/ai-check-findings.md, R7 and R55).

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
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

// After a refusal nobody knows what stands at the address. When nobody answers the
// small question there, the check waits as for a model that is away: people hear
// it once, it is asked every 10 minutes, and no finding goes there.
func TestAICheckEngine_NobodyAnswersAfterARefusal(t *testing.T) {
	for _, code := range []string{"not_an_ai_answer", "provider_auth_failed"} {
		t.Run(code, func(t *testing.T) {
			g := newEngineRig(t)
			small := &smallQuestion{known: true, away: true}
			check := g.refused(small, code)
			runs := g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String())
			g.later(31 * time.Minute)
			g.step(check)
			require.Equal(t, 1, small.n)
			require.Equal(t, aicheck.HeldAway, g.state(check).Held)
			for n := 2; n <= 7; n++ { // an hour of it
				require.WithinDuration(t, g.world.now.Add(aicheck.AwayRetry), *g.state(check).NextTry(), time.Minute, "the page shows the next try")
				g.later(9 * time.Minute)
				g.step(check)
				require.Equal(t, n-1, small.n)
				g.later(2 * time.Minute)
				g.step(check)
				require.Equal(t, n, small.n)
			}
			require.Equal(t, runs, g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()), "no finding went out")
			require.Zero(t, g.counts(check).InQueue)
			require.Zero(t, g.counts(check).Failed)
			told := []aicheckapp.News{{What: aicheckapp.StandsStill, Why: aicheck.HeldProvider}, {What: aicheckapp.StandsStill, Why: aicheck.HeldAway}}
			require.Equal(t, told, g.news())
			// It refuses again: the page says so, and nobody is told again.
			small.away = false
			g.later(11 * time.Minute)
			g.step(check)
			require.Equal(t, aicheck.HeldProvider, g.state(check).Held)
			require.Equal(t, told, g.news())
			// It is back.
			small.yes = true
			g.later(31 * time.Minute)
			g.step(check)
			require.Empty(t, g.state(check).Held)
			g.step(check)
			require.Positive(t, g.counts(check).InQueue)
			require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
			require.Equal(t, 30, g.counts(check).Answered)
		})
	}
}

// The findings that went out after the small question get no answer: it is asked
// first again.
func TestAICheckEngine_AwayRightAfterItAnswered(t *testing.T) {
	g := newEngineRig(t)
	small := &smallQuestion{known: true, yes: true}
	check := g.refused(small, "not_an_ai_answer")
	g.later(31 * time.Minute)
	g.step(check)
	require.Empty(t, g.state(check).Held)
	small.yes, small.away = false, true
	g.finish("provider_unavailable")
	g.step(check)
	// Since the clock of the test, not that of the database: after it had answered.
	g.exec(`UPDATE ai_checks SET held_since = $2 WHERE id = $1 AND held = 'model_away'`, check.String(), g.world.now.Add(time.Second))
	require.Equal(t, aicheck.HeldAway, g.state(check).Held)
	require.Equal(t, 2, small.n, "once to go on, once about the questions without an answer")
	for m := 2; m <= 12; m += 2 {
		g.later(2 * time.Minute)
		g.step(check)
		require.Equal(t, m >= 10, small.n == 3, "after 10 minutes, though it answered a moment before")
	}
	require.Equal(t, aicheck.HeldAway, g.state(check).Held)
	g.finish("provider_unavailable")
	asked := small.n
	g.later(11 * time.Minute)
	g.step(check)
	require.Equal(t, asked+1, small.n)
	require.Equal(t, aicheck.HeldAway, g.state(check).Held)
	require.Zero(t, g.counts(check).InQueue)
}

// slowProber answers when it is let go. began has one entry for each question.
type slowProber struct{ began, letGo chan struct{} }

func (p slowProber) Answers(ctx context.Context, _ shared.ID) (aicheck.Tried, error) {
	p.began <- struct{}{}
	select {
	case <-p.letGo:
		return aicheck.Tried{Answered: true, Known: true}, nil
	case <-ctx.Done():
		return aicheck.Tried{}, ctx.Err()
	}
}

// The server stops while the small question is under way: it does not wait for the
// model, and the next one asks a minute later.
func TestAICheckEngine_TheSmallQuestionStopsWithTheServer(t *testing.T) {
	g := newEngineRig(t)
	check := g.refused(&smallQuestion{known: true}, "not_an_ai_answer")
	p := slowProber{began: make(chan struct{}, 9), letGo: make(chan struct{})}
	step := func(ctx context.Context) *aicheckapp.Engine {
		e := aicheckapp.NewEngine(g.checks, g.world, g.world, g.world, logger.NewNop())
		e.SetProber(p)
		now := g.world.now
		e.SetClock(func() time.Time { return now })
		require.NoError(t, e.Step(ctx, aicheck.Working{Tenant: g.tenant, Check: check, State: g.state(check).State}))
		return e
	}
	g.later(31 * time.Minute)
	ctx, stop := context.WithCancel(g.ctx)
	one := step(ctx)
	<-p.began
	stop() // as Stop does for an engine that was started
	ended := make(chan struct{})
	go func() { one.Stop(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		require.Fail(t, "it still waits for the model")
	}
	require.Equal(t, aicheck.HeldProvider, g.state(check).Held)
	step(g.ctx).Stop()
	require.Empty(t, p.began, "not in the same minute")
	g.later(2 * time.Minute)
	close(p.letGo)
	step(g.ctx).Stop()
	require.Len(t, p.began, 1)
	step(g.ctx).Stop()
	require.Empty(t, g.state(check).Held)
	require.Len(t, p.began, 1)
}

// A small question can take minutes. Meanwhile the server moves other checks on,
// and a second server does not ask.
func TestAICheckEngine_TheSmallQuestionHoldsUpNobody(t *testing.T) {
	g := newEngineRig(t)
	check := g.refused(&smallQuestion{known: true}, "not_an_ai_answer")
	g.later(31 * time.Minute)
	p := slowProber{began: make(chan struct{}, 9), letGo: make(chan struct{})}
	server := func() *aicheckapp.Engine {
		e := aicheckapp.NewEngine(g.checks, g.world, g.world, g.world, logger.NewNop())
		e.SetNews(g.world)
		e.SetProber(p)
		now := g.world.now
		e.SetClock(func() time.Time { return now })
		return e
	}
	one, two := server(), server()
	step := func(e *aicheckapp.Engine) {
		began := time.Now()
		require.NoError(t, e.Step(g.ctx, aicheck.Working{Tenant: g.tenant, Check: check, State: g.state(check).State}))
		require.Less(t, time.Since(began), 10*time.Second)
	}
	step(one)
	<-p.began
	step(two)
	step(one)
	require.Empty(t, p.began, "one server asks")
	require.Equal(t, aicheck.HeldProvider, g.state(check).Held)
	require.Zero(t, g.counts(check).InQueue)
	close(p.letGo)
	one.Stop() // waits for the question
	step(two)
	require.Empty(t, g.state(check).Held, "the other server goes on with what it said")
	g.step(check)
	require.Positive(t, g.counts(check).InQueue)
	require.Empty(t, p.began)
}

// panicsOnce breaks at the first small question. n counts them all.
type panicsOnce struct{ smallQuestion }

func (p *panicsOnce) Answers(ctx context.Context, tenant shared.ID) (aicheck.Tried, error) {
	if p.n == 0 {
		p.n++
		panic("a fault in the client")
	}
	return p.smallQuestion.Answers(ctx, tenant)
}

// A small question that never ends well is asked again: about a question that
// failed after a minute, to a connection that refused when its time is over.
func TestAICheckEngine_TheSmallQuestionPanics(t *testing.T) {
	recovers := func(g *engineRig) {
		g.engine.SetSpawn(func(f func()) {
			defer func() { _ = recover() }()
			f()
		})
	}
	t.Run("about a question that failed", func(t *testing.T) {
		g := newEngineRig(t)
		recovers(g)
		small := &panicsOnce{smallQuestion{yes: true, known: true}}
		g.engine.SetProber(small)
		f := g.findings(3)
		check := g.made(f...)
		g.start(check)
		g.step(check)
		g.fail("provider_unavailable", f[0])
		once := aicheck.Working{Tenant: g.tenant, Check: check, State: aicheck.StateTrial}
		require.Error(t, g.engine.Step(g.ctx, once))
		require.Equal(t, 1, small.n)
		require.Equal(t, 3, g.counts(check).TrialAsked)
		g.later(2 * time.Minute)
		g.step(check)
		require.Equal(t, 2, small.n)
		require.Equal(t, 2, g.counts(check).TrialAsked)
	})
	t.Run("to a connection that refused", func(t *testing.T) {
		g := newEngineRig(t)
		check := g.refused(&smallQuestion{known: true}, "not_an_ai_answer")
		recovers(g)
		small := &panicsOnce{smallQuestion{yes: true, known: true}}
		g.engine.SetProber(small)
		g.later(31 * time.Minute)
		g.step(check)
		g.step(check)
		require.Equal(t, 1, small.n)
		require.Equal(t, aicheck.HeldProvider, g.state(check).Held)
		g.later(6 * time.Minute)
		g.step(check)
		g.step(check)
		require.Equal(t, 2, small.n)
		require.Empty(t, g.state(check).Held)
	})
}

// A model that is away without a refusal before: the check goes on after 10
// minutes without a small question first, as ever.
func TestAICheckEngine_AnOrdinaryOutage(t *testing.T) {
	g := newEngineRig(t)
	small := &smallQuestion{known: true, away: true}
	g.engine.SetProber(small)
	check := g.made(g.findings(30)...)
	g.start(check)
	s := g.goOn(check, "provider_unavailable", aicheck.StateReview)
	require.Equal(t, aicheck.HeldAway, s.Held)
	require.False(t, s.Refusing || s.AsksFirst())
	require.Nil(t, s.TryAt)
	require.Equal(t, s.HeldSince.Add(aicheck.AwayRetry), *s.NextTry())
	asked := small.n
	g.later(11 * time.Minute)
	g.step(check)
	require.Empty(t, g.state(check).Held)
	require.Nil(t, g.state(check).TryAt)
	require.Equal(t, asked, small.n)
	g.step(check)
	require.Positive(t, g.counts(check).InQueue)
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 30, g.counts(check).Answered)
}

// While the small question is under way about a question that failed, nothing is
// decided about it.
func TestAICheckEngine_NothingIsDecidedMeanwhile(t *testing.T) {
	g := newEngineRig(t)
	var ask func()
	g.engine.SetSpawn(func(f func()) { ask = f })
	small := &smallQuestion{yes: true, known: true}
	g.engine.SetProber(small)
	f := g.findings(3)
	check := g.made(f...)
	g.start(check)
	g.step(check)
	g.fail("provider_unavailable", f[0])
	g.step(check)
	g.step(check)
	require.NotNil(t, ask)
	require.Zero(t, small.n)
	require.Equal(t, 3, g.counts(check).TrialAsked)
	ask()
	g.step(check)
	require.Equal(t, 1, small.n)
	require.Equal(t, 2, g.counts(check).TrialAsked, "asked again later")
	require.Empty(t, g.state(check).Held)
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
	g.step(check)
	require.Positive(t, g.counts(check).InQueue)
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
	now := time.Now().Truncate(time.Microsecond)
	held, asked := now.Add(-time.Hour), now
	var saved time.Time
	take := func(at, since time.Time) (bool, bool, time.Time) {
		try, err := g.checks.TakeTry(g.ctx, g.conn, at, at.Add(time.Minute), since, saved)
		require.NoError(t, err)
		if try.Take {
			asked = at
		}
		require.False(t, try.Away)
		return try.Take, try.Answered, try.Next
	}
	took, _, _ := take(now, held)
	require.True(t, took)
	took, answered, _ := take(now, held)
	require.False(t, took || answered, "it is being asked")
	require.NoError(t, g.checks.Tried(g.ctx, g.conn, asked, aicheck.Tried{Known: true}, now.Add(30*time.Minute)))
	took, answered, next := take(now.Add(29*time.Minute), held)
	require.False(t, took || answered)
	require.WithinDuration(t, now.Add(30*time.Minute), next, time.Millisecond)
	took, _, _ = take(now.Add(30*time.Minute), held)
	require.True(t, took)
	require.NoError(t, g.checks.Tried(g.ctx, g.conn, now, aicheck.Tried{Known: true, Away: true}, now.Add(3*time.Hour)), "an earlier one that ends late says nothing any more")
	require.NoError(t, g.checks.Tried(g.ctx, g.conn, asked, aicheck.Tried{Known: true, Answered: true}, now.Add(time.Hour)))
	took, answered, _ = take(now.Add(31*time.Minute), held)
	require.False(t, took)
	require.True(t, answered, "the others go on without asking")
	other := g.conn + "-other"
	try, err := g.checks.TakeTry(g.ctx, other, now, now.Add(time.Minute), held, saved)
	require.NoError(t, err)
	require.True(t, try.Take && !try.Answered, "another connection has its own")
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
