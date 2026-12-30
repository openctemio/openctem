package integration

// The store of an AI check of many findings on a real database
// (docs/specs/ai-check-findings.md).

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type checkRig struct {
	*queueRig
	checks *postgres.AIChecks
	who    shared.ID
}

func newCheckRig(t *testing.T, on ...*sql.DB) *checkRig {
	g := newQueueRig(t, on...)
	return &checkRig{queueRig: g, checks: postgres.NewAIChecks(&postgres.DB{DB: g.db}), who: g.person()}
}

// prepared makes a check of these findings, each a question of its own unless
// `same` gives several the same key.
func (g *checkRig) prepared(findings []shared.ID, same map[shared.ID]string) shared.ID {
	g.t.Helper()
	id := shared.NewID()
	known, err := g.checks.Create(g.ctx, aicheck.New{ID: id, Tenant: g.tenant, Person: g.who, Prepare: true, LimitTokens: 1_000_000}, findings)
	require.NoError(g.t, err)
	require.Equal(g.t, len(findings), known)
	for {
		next, err := g.checks.Unprepared(g.ctx, g.tenant, id, 100)
		require.NoError(g.t, err)
		if len(next) == 0 {
			break
		}
		items := make([]aicheck.Item, len(next))
		for i, f := range next {
			key := same[f]
			if key == "" {
				key = f.String()
			}
			items[i] = aicheck.Item{Finding: f, Kind: "web", Tool: "rt-tool", Check: "c", Input: "in-" + f.String(), Key: key}
		}
		require.NoError(g.t, g.checks.Prepare(g.ctx, g.tenant, id, items))
	}
	require.NoError(g.t, g.checks.Ready(g.ctx, g.tenant, id))
	return id
}

func (g *checkRig) counts(check shared.ID) aicheck.Counts {
	g.t.Helper()
	c, err := g.checks.Counts(g.ctx, g.tenant, check)
	require.NoError(g.t, err)
	return c
}

func (g *checkRig) change(check shared.ID, step func(*aicheck.Check) error) *aicheck.Stored {
	g.t.Helper()
	s, err := g.checks.Change(g.ctx, g.tenant, check, step)
	require.NoError(g.t, err)
	return s
}

func (g *checkRig) start(check shared.ID) *aicheck.Stored {
	g.t.Helper()
	s, err := g.checks.Start(g.ctx, g.tenant, check)
	require.NoError(g.t, err)
	return s
}

func (g *checkRig) asked(check shared.ID) int {
	g.t.Helper()
	n, err := g.checks.Ask(g.ctx, g.tenant, check, g.conn, aicheck.Portion)
	require.NoError(g.t, err)
	return n
}

// finish ends every run that waits: with an answer, or with a code.
func (g *checkRig) finish(code string) {
	if code != "" {
		g.exec(`UPDATE ai_triage_results SET status = 'failed', completed_at = now(), error_message = $2 WHERE tenant_id = $1 AND status IN ('pending', 'processing')`, g.tenant.String(), code)
		return
	}
	g.exec(`WITH r AS (UPDATE ai_triage_results SET status = 'completed', completed_at = now(), prompt_tokens = 90, completion_tokens = 10
			WHERE tenant_id = $1 AND status IN ('pending', 'processing') RETURNING id)
		INSERT INTO ai_triage_verdicts (run_id, tenant_id, verdict, reasons) SELECT r.id, $1, 'likely_false_positive', '[{"quote":"HTTP/1.1 404 Not Found"}]' FROM r`, g.tenant.String())
}

// settle writes how the ended questions ended, for every finding of them.
func (g *checkRig) settle(check shared.ID, o aicheck.Outcome) int {
	g.t.Helper()
	ended, err := g.checks.Ended(g.ctx, g.tenant, check)
	require.NoError(g.t, err)
	for _, q := range ended {
		s := aicheck.Settled{Question: q, Outcome: o, Reason: "r"}
		if o == aicheck.Answered {
			members, err := g.checks.Members(g.ctx, g.tenant, q.ID)
			require.NoError(g.t, err)
			for _, m := range members {
				s.Answered = append(s.Answered, m.Finding)
			}
		}
		require.NoError(g.t, g.checks.Settle(g.ctx, g.tenant, check, s))
	}
	return len(ended)
}

// Thousands of equal findings do not push the others out of the trial, the most
// dangerous are asked first, and what nobody sees is left out and counted.
func TestAICheck_PreparedAndTrialPicked(t *testing.T) {
	g := newCheckRig(t)
	same := map[shared.ID]string{}
	var all []shared.ID
	for range 120 {
		f := g.findingIn(g.tenant, g.assetA, "new", "low", nil)
		same[f], all = "low", append(all, f)
	}
	others := g.findings(8)
	hidden := g.findingIn(g.tenant, g.assetB, "new", "critical", nil)
	exploited := g.findingIn(g.tenant, g.assetA, "new", "medium", nil)
	g.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, exploited.String())
	g.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, hidden.String())
	check := g.prepared(append(append(all, others...), hidden, exploited), same)

	c := g.counts(check)
	require.Equal(t, 130, c.Total)
	require.Equal(t, 1, c.LeftOut)
	require.Equal(t, map[string]int{aicheck.LeftOutHidden: 1}, c.Reasons)
	require.Equal(t, 10, c.Questions, "120 equal ones are one question")
	require.Equal(t, "50", g.one(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND in_trial`, check.String()))
	require.Equal(t, "0", g.one(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND in_trial AND left_out IS NOT NULL`, check.String()))
	require.Equal(t, aicheck.StateTrial, g.start(check).State)
	require.Equal(t, 10, g.asked(check))
	require.Equal(t, exploited.String(), g.one(`SELECT finding_id FROM ai_triage_results WHERE tenant_id = $1 ORDER BY requested_at, id LIMIT 1`, g.tenant.String()))

	// Prepared once: a second Ready is refused, and nothing is left to prepare.
	require.ErrorIs(t, g.checks.Ready(g.ctx, g.tenant, check), shared.ErrConflict)
}

// At most 20 wait at once. Two servers that ask at the same moment, or one that
// starts again, ask nothing twice.
func TestAICheck_AsksAPortionOnce(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(45), nil)
	require.Zero(t, g.asked(check), "not started")
	g.start(check)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := g.checks.Ask(g.ctx, g.tenant, check, g.conn, aicheck.Portion); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, 20, g.counts(check).InQueue)
	rounds := 0
	for g.counts(check).TrialWaiting+g.counts(check).TrialAsked > 0 {
		g.finish("")
		g.settle(check, aicheck.Answered)
		require.Zero(t, g.settle(check, aicheck.Answered), "settled once")
		g.asked(check)
		rounds++
		require.Less(t, rounds, 10)
	}
	require.Equal(t, "45 45", g.one(`SELECT count(*) || ' ' || count(DISTINCT finding_id) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	require.Equal(t, 45, g.counts(check).Verdicts[aicheck.LikelyFalsePositive])
	s, err := g.checks.Get(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.EqualValues(t, 4500, s.UsedTokens)
}

// A person who pressed already has the finding in the queue: the check joins.
func TestAICheck_JoinsAPress(t *testing.T) {
	g := newCheckRig(t)
	f, person := g.findings(1), g.person()
	run, err := g.ask(person, aitriagedom.LanePress, f...)
	require.NoError(t, err)
	check := g.prepared(f, nil)
	g.start(check)
	require.Equal(t, 1, g.asked(check))
	require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	require.Equal(t, "pending 1 -", g.row(run[0].Run))
	// The check stops: the press stays.
	g.change(check, (*aicheck.Check).Stop)
	require.Equal(t, "pending 1 -", g.row(run[0].Run))
	require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_triage_waiters WHERE run_id = $1`, run[0].Run.String()))
}

// How a question can end without an answer.
func TestAICheck_QuestionsWithoutAnAnswer(t *testing.T) {
	newest := func(g *checkRig, check shared.ID) []aicheck.Outcome {
		out, err := g.checks.Newest(g.ctx, g.tenant, check)
		require.NoError(g.t, err)
		return out
	}
	t.Run("never reached the model: asked again, any number of times", func(t *testing.T) {
		g := newCheckRig(t)
		check := g.prepared(g.findings(1), nil)
		g.start(check)
		for range 4 {
			require.Equal(t, 1, g.asked(check))
			g.finish("waited_too_long")
			require.Equal(t, 1, g.settle(check, aicheck.NotAsked))
		}
		require.Equal(t, 1, g.counts(check).TrialWaiting)
		require.Empty(t, aicheck.HoldAfter(newest(g, check)))
	})
	t.Run("failed twice: a person looks at it", func(t *testing.T) {
		g := newCheckRig(t)
		check := g.prepared(g.findings(1), nil)
		g.start(check)
		for range 2 {
			require.Equal(t, 1, g.asked(check))
			g.finish("invalid_response")
			require.Equal(t, 1, g.settle(check, aicheck.Failed))
		}
		require.Zero(t, g.asked(check))
		require.Equal(t, 1, g.counts(check).Failed)
	})
	t.Run("one question refused three times holds the check, and a person continues it", func(t *testing.T) {
		g := newCheckRig(t)
		check := g.prepared(g.findings(1), nil)
		g.start(check)
		for i := range 3 {
			require.Empty(t, aicheck.HoldAfter(newest(g, check)), i)
			require.Equal(t, 1, g.asked(check))
			g.finish("provider_auth_failed")
			require.Equal(t, 1, g.settle(check, aicheck.Refused))
		}
		require.Equal(t, aicheck.HeldProvider, aicheck.HoldAfter(newest(g, check)))
		g.change(check, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldProvider) })
		require.Zero(t, g.asked(check))
		g.change(check, (*aicheck.Check).Continue)
		require.Empty(t, newest(g, check))
		require.Equal(t, 1, g.asked(check))
		require.Zero(t, g.counts(check).Failed, "a refusal is no failure")
	})
}

// A pause takes back what has not begun; nothing is lost.
func TestAICheck_PauseTakesBackWhatWaits(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(3), nil)
	g.start(check)
	require.Equal(t, 3, g.asked(check))
	require.Len(t, g.claim(1), 1)
	for range 2 { // sent twice
		g.change(check, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldPerson) })
	}
	require.Equal(t, "1 2", g.one(`SELECT count(*) FILTER (WHERE status = 'processing') || ' ' || count(*) FILTER (WHERE error_message = 'canceled') FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	g.finish("")
	ended, err := g.checks.Ended(g.ctx, g.tenant, check)
	require.NoError(t, err)
	done := 0
	for _, q := range ended {
		o, s := aicheck.NotAsked, []shared.ID(nil)
		if q.Done {
			members, err := g.checks.Members(g.ctx, g.tenant, q.ID)
			require.NoError(t, err)
			o, s, done = aicheck.Answered, []shared.ID{members[0].Finding}, done+1
			require.Equal(t, aicheck.LikelyFalsePositive, q.Verdict)
			require.Equal(t, "HTTP/1.1 404 Not Found", q.Quote)
			require.EqualValues(t, 100, q.Tokens)
		} else {
			require.Equal(t, "canceled", q.Code)
		}
		require.NoError(t, g.checks.Settle(g.ctx, g.tenant, check, aicheck.Settled{Question: q, Outcome: o, Answered: s}))
	}
	require.Equal(t, 1, done)
	g.change(check, (*aicheck.Check).Continue)
	require.Equal(t, 2, g.asked(check))
}

// One of an organization at a time; the next ones in the order they were started.
func TestAICheck_InLine(t *testing.T) {
	g := newCheckRig(t)
	a, b, c := g.prepared(g.findings(1), nil), g.prepared(g.findings(1), nil), g.prepared(g.findings(1), nil)
	require.Equal(t, aicheck.StateTrial, g.start(a).State)
	require.Equal(t, aicheck.StateLine, g.start(c).State)
	require.Equal(t, aicheck.StateLine, g.start(b).State)
	require.Equal(t, aicheck.StateLine, g.start(c).State, "sent twice")
	state := func(id shared.ID) aicheck.State {
		s, err := g.checks.Get(g.ctx, g.tenant, id)
		require.NoError(t, err)
		return s.State
	}
	require.NoError(t, g.checks.NextInLine(g.ctx, g.tenant))
	require.Equal(t, aicheck.StateLine, state(c))
	g.change(a, (*aicheck.Check).Stop)
	require.NoError(t, g.checks.NextInLine(g.ctx, g.tenant))
	require.NoError(t, g.checks.NextInLine(g.ctx, g.tenant))
	require.Equal(t, aicheck.StateTrial, state(c))
	require.Equal(t, aicheck.StateLine, state(b))
}

// A finding that was closed, hidden or deleted before its turn is not asked and
// is counted. An equal one is asked in its place.
func TestAICheck_ChangedBeforeItsTurn(t *testing.T) {
	g := newCheckRig(t)
	f := g.findings(5)
	check := g.prepared(f, map[shared.ID]string{f[0]: "k", f[1]: "k"})
	g.start(check)
	g.exec(`UPDATE findings SET status = 'resolved' WHERE id IN ($1, $2)`, f[0].String(), f[2].String())
	g.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, f[3].String())
	g.exec(`DELETE FROM findings WHERE id = $1`, f[4].String())
	require.Equal(t, 1, g.asked(check))
	require.Equal(t, f[1].String(), g.one(`SELECT finding_id FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	c := g.counts(check)
	require.Equal(t, map[string]int{aicheck.LeftOutClosed: 2, aicheck.LeftOutHidden: 1}, c.Reasons)
	require.Zero(t, c.Waiting)
}

// One of an equal group has changed: the others get the answer, it is asked by
// itself. One the starter may not open any more gets nothing.
func TestAICheck_EqualOnesAreLookedAtOneByOne(t *testing.T) {
	g := newCheckRig(t)
	f := g.findings(4)
	same := map[shared.ID]string{}
	for _, x := range f {
		same[x] = "k"
	}
	check := g.prepared(f, same)
	g.start(check)
	require.Equal(t, 1, g.asked(check))
	g.finish("")
	ended, err := g.checks.Ended(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Len(t, ended, 1)
	s := aicheck.Settled{Question: ended[0], Outcome: aicheck.Answered, Answered: f[:2], Apart: []aicheck.Member{{Finding: f[2], Input: "new"}},
		LeftOut: map[shared.ID]string{f[3]: aicheck.LeftOutNoAccess}}
	require.NoError(t, g.checks.Settle(g.ctx, g.tenant, check, s))
	require.NoError(t, g.checks.Settle(g.ctx, g.tenant, check, s), "sent twice")
	c := g.counts(check)
	require.Equal(t, 2, c.Verdicts[aicheck.LikelyFalsePositive])
	require.Equal(t, map[string]int{aicheck.LeftOutNoAccess: 1}, c.Reasons)
	require.Equal(t, 1, c.TrialWaiting)
	require.Equal(t, 1, g.asked(check))
	require.Equal(t, f[2].String(), g.one(`SELECT finding_id FROM ai_triage_results WHERE tenant_id = $1 AND status = 'pending'`, g.tenant.String()))
	require.Equal(t, "new", g.one(`SELECT input FROM ai_check_findings WHERE check_id = $1 AND finding_id = $2`, check.String(), f[2].String()))
}

// The answer of a trial finding comes with the judgement, and there is one
// judgement. The rest needs all of them, and only the chosen kinds go on.
func TestAICheck_TrialThenTheRest(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(53), nil)
	g.start(check)
	first, err := shared.IDFromString(g.one(`SELECT finding_id FROM ai_check_findings WHERE check_id = $1 AND in_trial LIMIT 1`, check.String()))
	require.NoError(t, err)
	_, err = g.checks.Judge(g.ctx, g.tenant, check, first, g.who, aicheck.Real)
	require.ErrorIs(t, err, shared.ErrNotFound, "not answered yet")
	for g.asked(check) > 0 {
		g.finish("")
		g.settle(check, aicheck.Answered)
	}
	require.Equal(t, 3, g.counts(check).Waiting, "the rest is not asked")
	g.change(check, func(c *aicheck.Check) error { return c.TrialAnswered(c.TrialLeft) })
	_, err = g.checks.Run(g.ctx, g.tenant, check, []string{"web"})
	require.ErrorIs(t, err, aicheck.ErrTrialOpen)

	a, err := g.checks.Judge(g.ctx, g.tenant, check, first, g.who, aicheck.Real)
	require.NoError(t, err)
	require.Equal(t, aicheck.LikelyFalsePositive, a.Verdict)
	_, err = g.checks.Judge(g.ctx, g.tenant, check, first, g.who, aicheck.LikelyFalsePositive)
	require.ErrorIs(t, err, shared.ErrConflict)
	rest, err := shared.IDFromString(g.one(`SELECT finding_id FROM ai_check_findings WHERE check_id = $1 AND NOT in_trial LIMIT 1`, check.String()))
	require.NoError(t, err)
	_, err = g.checks.Judge(g.ctx, g.tenant, check, rest, g.who, aicheck.Real)
	require.ErrorIs(t, err, shared.ErrNotFound)
	g.exec(`INSERT INTO ai_check_judgements (check_id, finding_id, tenant_id, judgement)
		SELECT check_id, finding_id, tenant_id, 'likely_false_positive' FROM ai_check_findings WHERE check_id = $1 AND in_trial ON CONFLICT DO NOTHING`, check.String())
	judged, err := g.checks.Judged(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Len(t, judged, 50)
	sum := aicheck.SumUp(judged)
	require.Equal(t, []aicheck.Agreement{{Kind: "web", Judged: 50, Compared: 50, Agree: 49, FalsePositives: 50, ButReal: 1, Says: aicheck.Bad}}, sum.Kinds)

	g.exec(`UPDATE ai_check_findings SET kind = 'network' WHERE check_id = $1 AND finding_id = $2`, check.String(), rest.String())
	s, err := g.checks.Run(g.ctx, g.tenant, check, []string{"web"})
	require.NoError(t, err)
	require.Equal(t, aicheck.StateRunning, s.State)
	require.Equal(t, 2, g.asked(check))
	require.Equal(t, map[string]int{aicheck.LeftOutKind: 1}, g.counts(check).Reasons)
}

// After 500 findings of the rest the check asks no more until a person goes on.
func TestAICheck_TheFirst500(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(4), nil)
	g.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, check.String())
	g.exec(`UPDATE ai_check_questions SET in_trial = false WHERE check_id = $1`, check.String())
	g.exec(`UPDATE ai_check_findings SET in_trial = false WHERE check_id = $1`, check.String())
	g.exec(`WITH q AS (INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, state, outcome, ended_at) VALUES (gen_random_uuid(), $1, $2, 'done', 0, 'answered', 'answered', now()) RETURNING id),
		f AS (INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			SELECT gen_random_uuid(), $2, $3, 'dast', 't', 'm', 'low', 'f500-' || n || $1::text, 'new' FROM generate_series(1, 498) n RETURNING id)
		INSERT INTO ai_check_findings (check_id, finding_id, tenant_id, question_id, kind, verdict) SELECT $1, f.id, $2, q.id, 'web', 'real' FROM f, q`,
		check.String(), g.tenant.String(), g.assetA.String())
	require.Equal(t, 2, g.asked(check))
	s, err := g.checks.Get(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.True(t, s.FirstPartDone())
	require.Zero(t, g.asked(check))
	g.change(check, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldFirst) })
	require.False(t, g.change(check, (*aicheck.Check).Continue).FirstPartDone())
	require.Equal(t, 2, g.asked(check))
}

// Another connection: what is answered stays, and a new trial is picked.
func TestAICheck_ANewTrial(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(60), nil)
	require.NoError(t, g.checks.SetConnection(g.ctx, g.tenant, check, "one"))
	g.start(check)
	require.Equal(t, 20, g.asked(check))
	g.finish("")
	g.settle(check, aicheck.Answered)
	g.change(check, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldChanged) })
	s := g.change(check, (*aicheck.Check).Continue)
	require.Equal(t, aicheck.StateTrial, s.State)
	require.Empty(t, s.Connection)
	require.Equal(t, "40 0", g.one(`SELECT count(*) || ' ' || count(verdict) FROM ai_check_findings WHERE check_id = $1 AND in_trial`, check.String()))
	require.Equal(t, 20, g.counts(check).Verdicts[aicheck.LikelyFalsePositive])
}

// Another organization finds nothing under the id, and no finding of it gets in.
func TestAICheck_TwoOrganizations(t *testing.T) {
	g := newCheckRig(t)
	id := shared.NewID()
	known, err := g.checks.Create(g.ctx, aicheck.New{ID: id, Tenant: g.tenant, Person: g.who, LimitTokens: 1}, []shared.ID{g.otherF, g.findings(1)[0]})
	require.NoError(t, err)
	require.Equal(t, 1, known)
	_, err = g.checks.Get(g.ctx, g.other, id)
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.checks.Counts(g.ctx, g.other, id)
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.checks.Change(g.ctx, g.other, id, (*aicheck.Check).Stop)
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.checks.Start(g.ctx, g.other, id)
	require.ErrorIs(t, err, shared.ErrNotFound)
	n, err := g.checks.Unprepared(g.ctx, g.other, id, 10)
	require.NoError(t, err)
	require.Empty(t, n)
	working, err := g.checks.Working(g.ctx)
	require.NoError(t, err)
	require.Contains(t, working, aicheck.Working{Tenant: g.tenant, Check: id, State: aicheck.StatePreparing})
}

// A merged finding hands its place in a check to the one that stays, with what
// was judged; when both are in the check, the one that stays keeps its own.
func TestAICheck_MergedFindings(t *testing.T) {
	require.Contains(t, postgres.FindingMergeReferenceHandling(), "ai_check_findings.finding_id")
	g := newCheckRig(t)
	f := g.findings(2)
	check := g.prepared(f[:1], nil)
	g.start(check)
	g.asked(check)
	g.finish("")
	g.settle(check, aicheck.Answered)
	_, err := g.checks.Judge(g.ctx, g.tenant, check, f[0], g.who, aicheck.Real)
	require.NoError(t, err)
	g.exec(`UPDATE ai_check_findings SET finding_id = $2 WHERE finding_id = $1`, f[0].String(), f[1].String())
	require.Equal(t, f[1].String(), g.one(`SELECT finding_id FROM ai_check_judgements WHERE check_id = $1`, check.String()))
}

// The answer is stored by the worker that has the run, and only by that one. A
// run that is done again has the last answer.
func TestAICheck_KeepsTheAnswer(t *testing.T) {
	g := newCheckRig(t)
	f := g.findings(1)
	check := g.prepared(f, nil)
	g.start(check)
	require.Equal(t, 1, g.asked(check))
	run, err := shared.IDFromString(g.one(`SELECT id FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	require.NoError(t, err)
	claimed := func(claim int) context.Context {
		return aitriagedom.WithClaim(g.ctx, aitriagedom.ClaimedRun{Run: run, Tenant: g.tenant, Finding: f[0], Claim: claim, Check: true})
	}
	answer := aicheck.Kept{Decided: aicheck.Decided{Verdict: aicheck.LikelyFalsePositive}, Second: aicheck.LikelyFalsePositive,
		Reasons: []aicheck.Reason{{Text: "not there", Quote: "HTTP/1.1 404 Not Found", Field: "response", From: 0, To: 22}}, Cut: []string{"response"},
		First: aicheck.LikelyFalsePositive, Question: "1", Model: "m-a", SecondModel: "m-b"}
	require.ErrorIs(t, g.checks.KeepVerdict(claimed(1), g.tenant, run, answer), shared.ErrConflict, "it still waits")
	g.exec(`UPDATE ai_triage_results SET status = 'processing', claims = 2 WHERE id = $1`, run.String())
	require.ErrorIs(t, g.checks.KeepVerdict(claimed(1), g.tenant, run, answer), shared.ErrConflict, "another worker has it")
	require.ErrorIs(t, g.checks.KeepVerdict(claimed(2), shared.NewID(), run, answer), shared.ErrConflict, "another organization")
	require.NoError(t, g.checks.KeepVerdict(claimed(2), g.tenant, run, answer))
	answer.Decided = aicheck.Decided{Verdict: aicheck.CannotTell, Why: aicheck.WhyTwoAnswers}
	require.NoError(t, g.checks.KeepVerdict(claimed(2), g.tenant, run, answer))
	require.Equal(t, "1 cannot_tell two_answers HTTP/1.1 404 Not Found [] likely_false_positive [\"response\"]",
		g.one(`SELECT concat_ws(' ', count(*) OVER (), verdict, why, reasons->0->>'quote', missing, second, cut) FROM ai_triage_verdicts WHERE tenant_id = $1`, g.tenant.String()))
	source := `SELECT concat_ws(' ', COALESCE(first_verdict, '-'), COALESCE(question_version, '-'), COALESCE(answered_by, '-'), COALESCE(second_answered_by, '-')) FROM ai_triage_verdicts WHERE tenant_id = $1`
	require.Equal(t, "likely_false_positive 1 m-a m-b", g.one(source, g.tenant.String()))
	answer.First, answer.Question, answer.Model, answer.SecondModel = "", "", "", ""
	require.NoError(t, g.checks.KeepVerdict(claimed(2), g.tenant, run, answer))
	require.Equal(t, "- - - -", g.one(source, g.tenant.String()), "not known is not an empty name")
}

// The finding's page shows what a person or the automatic triage asked for. A
// check's run has no severity and no risk to show there.
func TestAICheck_NotTheFindingsTriageResult(t *testing.T) {
	g := newCheckRig(t)
	f := g.findings(1)[0]
	check := g.prepared([]shared.ID{f}, nil)
	g.start(check)
	require.Equal(t, 1, g.asked(check))
	g.finish("")
	repo := postgres.NewAITriageRepository(&postgres.DB{DB: g.db})
	_, err := repo.GetByFindingID(g.ctx, g.tenant, f)
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = repo.LastAnswer(g.ctx, g.tenant, f)
	require.ErrorIs(t, err, shared.ErrNotFound, "nor the last answer a failed triage leaves on the page")
	list, total, err := repo.ListByFindingID(g.ctx, g.tenant, f, 10, 0)
	require.NoError(t, err)
	require.Empty(t, list)
	require.Zero(t, total)
}
