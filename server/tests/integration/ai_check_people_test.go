package integration

// What the person of a check does between the trial and the end
// (docs/specs/ai-check-findings.md, R5 and R42).

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type allOpen struct{}

func (allOpen) FilterFindings(context.Context, *shared.DataScope, []shared.ID) (func(shared.ID) bool, error) {
	return func(shared.ID) bool { return true }, nil
}

func (allOpen) FilterFindingCampaigns(context.Context, shared.ID, []shared.ID) (func(shared.ID) bool, error) {
	return func(shared.ID) bool { return true }, nil
}

func (g *groupRig) people() *aicheckapp.Checks {
	return aicheckapp.NewChecks(g.checks, g.checks, allOpen{}, func() {})
}

// The trial grows by 10 of one kind, is asked again, and waits for a person
// again. What was judged stays judged.
func TestAICheckPeople_EnlargeTheTrial(t *testing.T) {
	g := newGroupRig(t)
	web, code := g.lows(60), g.lows(3)
	for _, f := range code {
		g.world.kinds[f] = "code"
	}
	check := g.made(append(web, code...)...)
	_, err := g.checks.Start(g.ctx, g.tenant, check)
	require.NoError(t, err)
	p, me := g.people(), g.caller(g.who)
	require.ErrorIs(t, p.Enlarge(g.ctx, me, check, "web"), aicheck.ErrNotNow, "the trial still runs")
	g.goOn(check, "", aicheck.StateReview)

	trial := func() []aicheck.TrialItem {
		items, err := p.Trial(g.ctx, me, check)
		require.NoError(t, err)
		return items
	}
	first := trial()
	require.Len(t, first, 50)
	_, err = p.Judge(g.ctx, me, check, first[0].Finding, aicheck.Real)
	require.NoError(t, err)

	require.ErrorIs(t, p.Enlarge(g.ctx, me, check, "cloud"), shared.ErrValidation, "there is none")
	require.NoError(t, p.Enlarge(g.ctx, me, check, first[0].Kind))
	require.Equal(t, aicheck.StateTrial, g.state(check).State)
	g.goOn(check, "", aicheck.StateReview)
	second := trial()
	require.Len(t, second, 60)
	judged := 0
	for _, x := range second {
		require.True(t, x.Answered)
		if x.Judged != "" {
			judged++
		}
	}
	require.Equal(t, 1, judged)
	require.Equal(t, 59, g.state(check).TrialLeft)
}

// After the first part: how many likely false positives people looked at, and
// how many of those they called real, for each kind and for this reader.
func TestAICheckPeople_WhatWasLookedAt(t *testing.T) {
	g := newGroupRig(t)
	f := append(g.lows(5), g.findingIn(g.tenant, g.assetB, "new", "low", nil))
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	g.exec(`UPDATE ai_check_findings SET verdict = 'real' WHERE finding_id = $1`, f[4].String())
	g.exec(`UPDATE ai_check_findings SET kind = 'code' WHERE finding_id = $1`, f[3].String())
	g.open(check, g.who, f[0], f[1], f[4])
	g.exec(`UPDATE findings SET status = 'confirmed' WHERE id = $1`, f[1].String())

	got, err := g.checks.LookedAt(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Equal(t, []aicheck.Looked{{Kind: "code", FalsePositives: 1}, {Kind: "web", FalsePositives: 4, LookedAt: 2, Overturned: 1}}, got)
	g.exec(`UPDATE findings SET status = 'false_positive' WHERE id = $1`, f[0].String())
	got, err = g.checks.LookedAt(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Equal(t, aicheck.Looked{Kind: "web", FalsePositives: 4, LookedAt: 2, Overturned: 1, Confirmed: 1}, got[1])

	narrow := &shared.DataScope{TenantID: g.tenant, UserID: shared.NewID()}
	got, err = g.checks.LookedAt(g.ctx, g.tenant, check, narrow)
	require.NoError(t, err)
	require.Empty(t, got, "a reader without a finding gets no number")
}

// Before anything is sent the person sees what it will cost; after the trial
// the number comes from what was measured.
func TestAICheckPeople_Estimate(t *testing.T) {
	g := newGroupRig(t)
	g.world.tokens = 1000
	check := g.made(g.lows(60)...)
	e, err := g.checks.Estimate(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Equal(t, aicheck.Estimate{Questions: 60, Tokens: 60_000}, e)

	_, err = g.checks.Start(g.ctx, g.tenant, check)
	require.NoError(t, err)
	g.goOn(check, "", aicheck.StateReview)
	g.exec(`UPDATE ai_checks SET used_tokens = 50 * 300 WHERE id = $1`, check.String())
	e, err = g.checks.Estimate(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Equal(t, aicheck.Estimate{Questions: 10, Tokens: 3000, Measured: true}, e)

	// The questions that are left are ten times as long as those of the trial. What
	// was measured corrects the calculation; it does not replace it.
	g.exec(`UPDATE ai_check_questions SET tokens = 10000 WHERE check_id = $1 AND state IN ('waiting', 'asked')`, check.String())
	e, err = g.checks.Estimate(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Equal(t, aicheck.Estimate{Questions: 10, Tokens: 30_000, Measured: true}, e)
}

// An answer that still holds is not paid for twice: the same content, the same
// connection, and not one of a trial that nobody has judged.
func TestAICheckPeople_AnswersThatStillHold(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(3)
	first := g.answered(aicheck.Real, same, f...)
	run := g.answeredRun(f[0])
	g.exec(`UPDATE ai_checks SET connection = 'one' WHERE id = $1`, first.String())
	g.exec(`UPDATE ai_check_findings SET run_id = $2 WHERE check_id = $1`, first.String(), run)
	g.exec(`UPDATE ai_check_findings SET in_trial = true WHERE check_id = $1 AND finding_id = $2`, first.String(), f[1].String()) // nobody has judged it
	g.world.changed[f[2]] = true

	verdicts := func(check shared.ID) (n int) {
		require.NoError(t, g.db.QueryRowContext(g.ctx, `SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND verdict IS NOT NULL`, check.String()).Scan(&n))
		return n
	}
	second := g.made(f...)
	require.Equal(t, 1, verdicts(second), "only the first still holds")
	e, err := g.checks.Estimate(g.ctx, g.tenant, second)
	require.NoError(t, err)
	require.Equal(t, 2, e.Questions)

	g.exec(`UPDATE ai_check_findings SET this_only = true WHERE check_id = $1`, first.String())
	require.Zero(t, verdicts(g.made(f...)), "an answer that was for its own check only")
	g.exec(`UPDATE ai_check_findings SET this_only = false WHERE check_id = $1`, first.String())

	g.world.place.Fingerprint = "two"
	require.Zero(t, verdicts(g.made(f...)), "another connection")
	g.world.place.Fingerprint = "one"

	again := shared.NewID()
	_, err = g.checks.Create(g.ctx, aicheck.New{ID: again, Tenant: g.tenant, Person: g.who, Again: true, LimitTokens: 1000}, f)
	require.NoError(t, err)
	g.goOnPreparing(again)
	require.Zero(t, verdicts(again), "the person wants it asked again")

	// Nothing is left to ask: the check is done, with its answer.
	done := g.made(f[0])
	require.Equal(t, aicheck.StateDone, g.state(done).State)
	require.Equal(t, 1, verdicts(done))
}

func (g *groupRig) goOnPreparing(check shared.ID) {
	g.t.Helper()
	for range 20 {
		if g.state(check).State != aicheck.StatePreparing {
			return
		}
		g.step(check)
	}
	g.t.Fatal("never ready")
}

// answeredRun is a finished run of a check for the finding.
func (g *groupRig) answeredRun(finding shared.ID) string {
	id := shared.NewID().String()
	g.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, requested_by, requested_at, status, lane) VALUES ($1, $2, $3, 'bulk', $4, now(), 'completed', 4)`,
		id, g.tenant.String(), finding.String(), g.who.String())
	return id
}

// An answer to a finding that has changed since says so (R32). One that a
// person closed has not changed.
func TestAICheckPeople_AnAnswerThatNoLongerHolds(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(3)
	check := g.answered(aicheck.Real, same, f...)
	g.world.changed[f[1]] = true
	g.world.leftOut[f[2]] = aicheck.LeftOutClosed
	for i, changed := range []bool{false, true, false} {
		o, err := g.results.Open(g.ctx, g.caller(g.who), check, f[i])
		require.NoError(t, err)
		require.Equal(t, changed, o.Changed, i)
	}
}

// While a finding is being asked, whoever may open it sees that the AI is at it
// (R40), and nobody else does.
func TestAICheckPeople_TheAIIsAtIt(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(2)
	g.world.same[f[0]], g.world.same[f[1]] = "k", "k"
	check := g.made(f...)
	atIt := func(tenant, finding shared.ID, scope *shared.DataScope) bool {
		at, err := g.checks.AtIt(g.ctx, tenant, finding, scope)
		require.NoError(t, err)
		return at.Since != nil
	}
	require.False(t, atIt(g.tenant, f[0], nil))
	_, err := g.checks.Start(g.ctx, g.tenant, check)
	require.NoError(t, err)
	g.step(check)
	require.True(t, atIt(g.tenant, f[0], nil))
	require.True(t, atIt(g.tenant, f[1], nil), "it is answered together with the other")
	_, err = g.checks.AtIt(g.ctx, g.tenant, f[0], &shared.DataScope{TenantID: g.tenant, UserID: shared.NewID()})
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.checks.AtIt(g.ctx, shared.NewID(), f[0], nil)
	require.ErrorIs(t, err, shared.ErrNotFound)
	g.goOn(check, "", aicheck.StateReview)
	require.False(t, atIt(g.tenant, f[0], nil))
}

// A group with more than ten reasons is decided for one reason at a time, and
// the page says what to open for that one.
func TestAICheckPeople_OneReason(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(24)
	check := g.answered(aicheck.Real, func(i int) string { return string(rune('a' + i%12)) }, f...)
	me := g.caller(g.who)
	key := g.groups(check, g.who)[0].Key
	all, err := g.results.Group(g.ctx, me, check, key, aicheckapp.Part{})
	require.NoError(t, err)
	require.True(t, all.PerReason)
	require.Len(t, all.Reasons, 12)
	require.Equal(t, 2, all.Reasons[0].Findings)
	require.Equal(t, 2, all.Reasons[0].Waiting)
	require.NotEmpty(t, all.Findings[0].Title)
	require.NotEmpty(t, all.Findings[0].Location)

	one, err := g.results.Group(g.ctx, me, check, key, aicheckapp.Part{Reason: "c"})
	require.NoError(t, err)
	require.False(t, one.PerReason)
	require.Len(t, one.Findings, 2)
	require.NotEmpty(t, one.Sample)
	for _, x := range one.Findings {
		require.Equal(t, "c", x.Reason)
	}
	require.Equal(t, "c", one.Sample[0].Reason)
	require.NotEmpty(t, one.Sample[0].Title)
	require.False(t, one.Sample[0].Opened)
	alone, err := g.results.Group(g.ctx, me, check, key, aicheckapp.Part{OneByOne: true})
	require.NoError(t, err)
	require.Empty(t, alone.Findings, "low findings are decided together")
	order := aicheckapp.Order{Choice: aicheck.ChoiceReal, Reason: "c"}
	_, err = g.results.Preview(g.ctx, me, check, key, order)
	require.ErrorIs(t, err, aicheck.ErrNotOpened)
	g.open(check, g.who, idsOf(one.Sample)...)
	_, err = g.results.Preview(g.ctx, me, check, key, order)
	require.NoError(t, err, "what the page named is enough")
	_, err = g.results.Group(g.ctx, me, check, key, aicheckapp.Part{Reason: "none"})
	require.ErrorIs(t, err, shared.ErrNotFound)
}

// The limit is set once the person has seen the estimate.
func TestAICheckPeople_LimitAfterTheEstimate(t *testing.T) {
	g := newGroupRig(t)
	f, p, me := g.lows(2), g.people(), g.caller(g.who)
	id, _, err := p.Create(g.ctx, me, aicheck.New{Prepare: true}, f)
	require.NoError(t, err)
	g.goOnPreparing(id)
	require.ErrorIs(t, p.Start(g.ctx, me, id), aicheck.ErrNoLimit)
	limit := int64(5000)
	require.NoError(t, p.Update(g.ctx, me, id, aicheck.Settings{LimitTokens: &limit}))
	require.NoError(t, p.Start(g.ctx, me, id))
	_, _, err = p.Create(g.ctx, me, aicheck.New{LimitTokens: -1}, f)
	require.ErrorIs(t, err, shared.ErrValidation)
	next, _, err := p.Create(g.ctx, me, aicheck.New{LimitTokens: 10}, g.lows(1))
	require.NoError(t, err)
	g.goOnPreparing(next)
	require.NoError(t, p.Start(g.ctx, me, next))
	names, err := g.checks.NamesOf(g.ctx, g.tenant, next)
	require.NoError(t, err)
	require.Equal(t, 1, names.Position, "one runs, this one is the first in line")
}
