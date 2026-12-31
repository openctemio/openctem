package integration

// The results of an AI check in groups, and what people decide about them
// (docs/specs/ai-check-findings.md, R25 to R27 and R31). The store is real; the
// existing dismissal of several findings is not.

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeDecider struct {
	calls    []aicheckapp.Order
	approval int // the last n of a dismissal need a second person
	skip     map[shared.ID]bool
	bulk     shared.ID
	fail     error
	moves    func([]shared.ID)
	replay   *finding.BulkDismissResult // from the second call on
}

func (d *fakeDecider) Try(_ context.Context, _ aicheckapp.Caller, o aicheckapp.Order) (aicheckapp.Came, error) {
	n := max(len(o.Findings)-d.approval, 0)
	return aicheckapp.Came{Done: o.Findings[:n], Approval: len(o.Findings) - n}, nil
}

func (d *fakeDecider) Carry(_ context.Context, _ aicheckapp.Caller, o aicheckapp.Order) (aicheckapp.Came, error) {
	d.calls = append(d.calls, o)
	if d.fail != nil {
		return aicheckapp.Came{}, d.fail
	}
	if d.moves != nil {
		d.moves(o.Findings)
	}
	c := aicheckapp.Came{Bulk: d.bulk, Skipped: map[shared.ID]string{}}
	if len(d.calls) > 1 {
		c.Dismissal = d.replay
	}
	for _, f := range o.Findings {
		if d.skip[f] {
			c.Skipped[f] = "cannot_move"
		} else {
			c.Done = append(c.Done, f)
		}
	}
	return c, nil
}

type groupStore = aicheck.Groups

// noRecord is the real store that cannot write the record of a decision while
// fails is set.
type noRecord struct {
	groupStore
	fails bool
}

func (n *noRecord) FinishDecision(ctx context.Context, tenant shared.ID, d aicheck.Decision, notDone []shared.ID) error {
	if n.fails {
		return errors.New("the database went away")
	}
	return n.groupStore.FinishDecision(ctx, tenant, d, notDone)
}

type groupRig struct {
	*engineRig
	store   *noRecord
	decider *fakeDecider
	results *aicheckapp.Results
}

func newGroupRig(t *testing.T, on ...*sql.DB) *groupRig {
	g := newEngineRig(t, on...)
	d := &fakeDecider{skip: map[shared.ID]bool{}}
	store := &noRecord{groupStore: g.checks}
	return &groupRig{engineRig: g, store: store, decider: d, results: aicheckapp.NewResults(g.checks, store, g.world, d)}
}

// answered makes a finished check with one answer for these findings, each with
// the reason the function gives.
func (g *groupRig) answered(v aicheck.Verdict, reason func(i int) string, findings ...shared.ID) shared.ID {
	g.t.Helper()
	id := shared.NewID()
	_, err := g.checks.Create(g.ctx, aicheck.New{ID: id, Tenant: g.tenant, Person: g.who, Prepare: true, LimitTokens: 1_000_000}, findings)
	require.NoError(g.t, err)
	for i, f := range findings {
		g.exec(`UPDATE ai_check_findings SET kind = 'web', tool = 'rt-tool', check_name = 'c', input = 'one', verdict = $3, reason_key = $4, answered_at = now()
			WHERE check_id = $1 AND finding_id = $2`, id.String(), f.String(), string(v), reason(i))
	}
	g.exec(`UPDATE ai_checks SET state = 'done' WHERE id = $1`, id.String())
	return id
}

func same(int) string { return "same" }

func (g *groupRig) caller(person shared.ID) aicheckapp.Caller {
	return aicheckapp.Caller{Tenant: g.tenant, Person: person, Admin: person != g.who}
}

func (g *groupRig) groups(check, reader shared.ID) []aicheck.Group {
	g.t.Helper()
	out, err := g.results.Groups(g.ctx, g.caller(reader), check, "", "", 100, 0)
	require.NoError(g.t, err)
	return out
}

func (g *groupRig) open(check, person shared.ID, findings ...shared.ID) {
	g.t.Helper()
	for _, f := range findings {
		_, err := g.results.Open(g.ctx, g.caller(person), check, f)
		require.NoError(g.t, err)
	}
}

func (g *groupRig) lows(n int) (out []shared.ID) {
	for range n {
		out = append(out, g.findingIn(g.tenant, g.assetA, "new", "low", nil))
	}
	return out
}

// A group is one check of the tool, one answer, one weak parameter. Everybody
// reads what they may open, and numbers of that only.
func TestAICheckGroups_WhatAReaderGets(t *testing.T) {
	g := newGroupRig(t)
	f := append(g.lows(6), g.findingIn(g.tenant, g.assetB, "new", "high", nil))
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	g.exec(`UPDATE ai_check_findings SET parameter = 'query:b' WHERE finding_id = $1`, f[1].String())
	g.exec(`UPDATE ai_check_findings SET verdict = 'real' WHERE finding_id = $1`, f[2].String())
	g.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, f[3].String())
	// Of the trial, and nobody has said yet what they think of it.
	g.exec(`UPDATE ai_check_findings SET in_trial = true WHERE finding_id = $1`, f[4].String())

	all := g.groups(check, g.who)
	require.Len(t, all, 3, "two answers, and one with a parameter of its own")
	by := map[string]aicheck.Group{}
	for _, x := range all {
		by[string(x.Verdict)+x.Parameter] = x
	}
	require.Equal(t, 3, by["likely_false_positive"].Findings)
	require.Equal(t, map[string]int{"low": 2, "high": 1}, by["likely_false_positive"].Severities)
	require.Equal(t, 1, by["likely_false_positivequery:b"].Findings)
	require.Equal(t, 1, by["real"].Findings)
	require.Equal(t, 4, by["real"].Others[aicheck.LikelyFalsePositive])

	// The trial's answer comes only after the judgement.
	_, err := g.results.Open(g.ctx, g.caller(g.who), check, f[4])
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.results.Open(g.ctx, g.caller(g.who), check, f[3])
	require.ErrorIs(t, err, shared.ErrNotFound, "hidden")

	// A person whose data scope holds only the first asset.
	few := g.person()
	g.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, few.String(), g.tenant.String(), g.assetA.String())
	limited := g.caller(few)
	limited.Scope = &shared.DataScope{TenantID: g.tenant, UserID: few}
	some, err := g.results.Groups(g.ctx, limited, check, aicheck.LikelyFalsePositive, "", 100, 0)
	require.NoError(t, err)
	total := 0
	for _, x := range some {
		total += x.Findings
		require.Zero(t, x.Severities["high"])
	}
	require.Equal(t, 3, total)
	_, err = g.results.Open(g.ctx, limited, check, f[6])
	require.ErrorIs(t, err, shared.ErrNotFound)
	// Another organization has nothing here.
	other := g.caller(g.who)
	other.Tenant = shared.NewID()
	_, err = g.results.Groups(g.ctx, other, check, "", "", 100, 0)
	require.ErrorIs(t, err, shared.ErrNotFound)
	none, err := g.checks.Groups(g.ctx, other.Tenant, check, g.who, nil, "", "", 100, 0)
	require.NoError(t, err)
	require.Empty(t, none, "the query itself is bound to the organization too")
}

// The whole sample is opened first, by the person who decides. What they
// confirm is exactly what they were shown, once.
func TestAICheckGroups_Decide(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(5)
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	key := g.groups(check, g.who)[0].Key
	me, order := g.caller(g.who), aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive, Note: "the page is not there"}
	_, err := g.results.Preview(g.ctx, me, check, key, order)
	require.ErrorIs(t, err, aicheck.ErrNotOpened)
	view, err := g.results.Group(g.ctx, me, check, key, aicheckapp.Part{})
	require.NoError(t, err)
	require.Len(t, view.Sample, 3)
	// Somebody else's look does not count.
	colleague := g.person()
	g.open(check, colleague, idsOf(view.Sample)...)
	_, err = g.results.Preview(g.ctx, me, check, key, order)
	require.ErrorIs(t, err, aicheck.ErrNotOpened)
	seen := g.groups(check, g.who)[0].SeenBy
	require.NotNil(t, seen, "a colleague is at it")
	require.Equal(t, colleague, seen.Person)
	g.open(check, g.who, idsOf(view.Sample)...)

	g.decider.approval = 2
	p, err := g.results.Preview(g.ctx, me, check, key, order)
	require.NoError(t, err)
	require.Equal(t, 3, p.Done)
	require.Equal(t, 2, p.Approval)
	// A finding that has changed is left out, and the token is no good any more.
	g.world.changed[f[4]] = true
	_, err = g.results.Decide(g.ctx, me, check, key, order, p.Token)
	require.ErrorIs(t, err, aicheck.ErrSetChanged)
	require.Empty(t, g.decider.calls)
	p, err = g.results.Preview(g.ctx, me, check, key, order)
	require.NoError(t, err)
	require.Equal(t, 1, p.Changed)
	// The same token does not carry another choice or another person.
	other := order
	other.Note = "something else"
	_, err = g.results.Decide(g.ctx, me, check, key, other, p.Token)
	require.ErrorIs(t, err, aicheck.ErrSetChanged)
	_, err = g.results.Decide(g.ctx, g.caller(colleague), check, key, order, p.Token)
	require.ErrorIs(t, err, aicheck.ErrSetChanged)

	g.decider.skip[f[0]] = true
	d, err := g.results.Decide(g.ctx, me, check, key, order, p.Token)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"done": 3, "cannot_move": 1}, d.Counts)
	require.Len(t, g.decider.calls, 1)
	require.Len(t, g.decider.calls[0].Findings, 4)
	// Sent twice: the same reply, and nothing is done again.
	again, err := g.results.Decide(g.ctx, me, check, key, order, p.Token)
	require.NoError(t, err)
	require.Equal(t, d.Counts, again.Counts)
	require.Len(t, g.decider.calls, 1)
	left := g.groups(check, colleague)[0]
	require.Equal(t, 2, left.Waiting, "the changed one and the one that could not move")
	require.Equal(t, g.who, left.DecidedBy.Person)
}

// Who comes second is told, and no finding is decided twice.
func TestAICheckGroups_TwoPeople(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(3)
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	key := g.groups(check, g.who)[0].Key
	second, order := g.person(), aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive}
	var tokens []string
	for _, who := range []shared.ID{g.who, second} {
		g.open(check, who, f...)
		p, err := g.results.Preview(g.ctx, g.caller(who), check, key, order)
		require.NoError(t, err)
		tokens = append(tokens, p.Token)
	}
	_, err := g.results.Decide(g.ctx, g.caller(g.who), check, key, order, tokens[0])
	require.NoError(t, err)
	_, err = g.results.Decide(g.ctx, g.caller(second), check, key, order, tokens[1])
	require.ErrorIs(t, err, shared.ErrConflict)
	require.Len(t, g.decider.calls, 1)
}

// Critical, High and known exploited findings are dismissed one by one. As Real
// they can be confirmed together.
func TestAICheckGroups_TheDangerousOnes(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(3)
	high, exploited := g.findingIn(g.tenant, g.assetA, "new", "high", nil), g.lows(1)[0]
	g.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, exploited.String())
	all := append(f, high, exploited)
	check := g.answered(aicheck.LikelyFalsePositive, same, all...)
	key, me := g.groups(check, g.who)[0].Key, g.caller(g.who)
	g.open(check, g.who, all...)
	p, err := g.results.Preview(g.ctx, me, check, key, aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive})
	require.NoError(t, err)
	require.Equal(t, 3, p.Done)
	require.Equal(t, 2, p.OneByOne)
	single := aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive, Finding: high}
	p, err = g.results.Preview(g.ctx, me, check, key, single)
	require.NoError(t, err)
	_, err = g.results.Decide(g.ctx, me, check, key, single, p.Token)
	require.NoError(t, err)
	require.Equal(t, []shared.ID{high}, g.decider.calls[0].Findings)

	p, err = g.results.Preview(g.ctx, me, check, key, aicheckapp.Order{Choice: aicheck.ChoiceReal})
	require.NoError(t, err)
	require.Equal(t, 4, p.Done, "every severity, without the one that is decided")
}

// What cannot be decided from a check.
func TestAICheckGroups_NotFromThis(t *testing.T) {
	g := newGroupRig(t)
	try := func(v aicheck.Verdict, c aicheck.Choice, reason func(int) string, n int, change string) (aicheckapp.Preview, error) {
		f := g.lows(n)
		check := g.answered(v, reason, f...)
		if change != "" {
			g.exec(change, check.String())
		}
		g.open(check, g.who, f...)
		return g.results.Preview(g.ctx, g.caller(g.who), check, g.groups(check, g.who)[0].Key, aicheckapp.Order{Choice: c})
	}
	_, err := try(aicheck.CannotTell, aicheck.ChoiceFalsePositive, same, 3, "")
	require.ErrorIs(t, err, aicheck.ErrNotFromThis)
	_, err = try(aicheck.Real, aicheck.ChoiceFalsePositive, same, 3, "")
	require.ErrorIs(t, err, aicheck.ErrNotFromThis, "the AI says it is real")
	_, err = try(aicheck.LikelyFalsePositive, "closed", same, 3, "")
	require.ErrorIs(t, err, aicheck.ErrNotFromThis)
	_, err = try(aicheck.LikelyFalsePositive, aicheck.ChoiceFalsePositive, same, 3, `UPDATE ai_checks SET level = 'advise' WHERE id = $1`)
	require.ErrorIs(t, err, aicheck.ErrAdviseOnly)
	each := func(i int) string { return "reason " + string(rune('a'+i)) }
	_, err = try(aicheck.LikelyFalsePositive, aicheck.ChoiceFalsePositive, each, 11, "")
	require.ErrorIs(t, err, aicheck.ErrPerReason)
	// For one reason at a time it goes.
	f := g.lows(11)
	check := g.answered(aicheck.LikelyFalsePositive, each, f...)
	g.open(check, g.who, f[3])
	p, err := g.results.Preview(g.ctx, g.caller(g.who), check, g.groups(check, g.who)[0].Key, aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive, Reason: each(3)})
	require.NoError(t, err)
	require.Equal(t, 1, p.Done)
}

// At most 500 at once; the rest waits for the next decision.
func TestAICheckGroups_AtMost500(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(510)
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	key, me := g.groups(check, g.who)[0].Key, g.caller(g.who)
	view, err := g.results.Group(g.ctx, me, check, key, aicheckapp.Part{})
	require.NoError(t, err)
	g.open(check, g.who, idsOf(view.Sample)...)
	order := aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive}
	for i, n := range []int{500, 10} {
		p, err := g.results.Preview(g.ctx, me, check, key, order)
		require.NoError(t, err)
		require.Equal(t, n, p.Done)
		require.Equal(t, []int{10, 0}[i], p.Remaining)
		_, err = g.results.Decide(g.ctx, me, check, key, order, p.Token)
		require.NoError(t, err)
	}
	n, err := g.checks.GroupsWaiting(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Zero(t, n)
}

// A decision whose server died is carried out by sending it again. An undone
// one lets the findings wait again.
func TestAICheckGroups_CutOffAndUndone(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(3)
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	key, me, order := g.groups(check, g.who)[0].Key, g.caller(g.who), aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive}
	g.open(check, g.who, f...)
	p, err := g.results.Preview(g.ctx, me, check, key, order)
	require.NoError(t, err)
	g.decider.fail = context.Canceled
	_, err = g.results.Decide(g.ctx, me, check, key, order, p.Token)
	require.ErrorIs(t, err, context.Canceled)
	g.decider.fail, g.decider.bulk = nil, shared.NewID()
	_, err = g.results.Decide(g.ctx, me, check, key, order, p.Token)
	require.NoError(t, err)
	require.Len(t, g.decider.calls, 2)
	require.Equal(t, g.decider.calls[0].Key, g.decider.calls[1].Key, "the dismissal knows that it is the same")
	require.Zero(t, g.groups(check, g.who)[0].Waiting)
	g.exec(`INSERT INTO finding_bulk_dismissals (id, tenant_id, created_by, request_hash, requested_status, closure_reason, status, undone_at, undone_by)
		VALUES ($1, $2, $3, 'h', 'false_positive', 'detection_error', 'undone', now(), $3)`, g.decider.bulk.String(), g.tenant.String(), g.who.String())
	require.Equal(t, 3, g.groups(check, g.who)[0].Waiting)
}

// The findings are decided and only the record fails: nothing is given back, and
// the same token writes the record with the same numbers.
func TestAICheckGroups_RecordFails(t *testing.T) {
	for _, choice := range []aicheck.Choice{aicheck.ChoiceFalsePositive, aicheck.ChoiceReal} {
		t.Run(string(choice), func(t *testing.T) {
			g := newGroupRig(t)
			f := g.lows(3)
			verdict := aicheck.LikelyFalsePositive
			if choice == aicheck.ChoiceReal {
				verdict = aicheck.Real
			}
			check := g.answered(verdict, same, f...)
			key, me, order := g.groups(check, g.who)[0].Key, g.caller(g.who), aicheckapp.Order{Choice: choice}
			g.open(check, g.who, f...)
			g.decider.moves = func(ids []shared.ID) {
				for _, id := range ids {
					g.exec(`UPDATE findings SET status = $2 WHERE id = $1`, id.String(), map[aicheck.Choice]string{aicheck.ChoiceReal: "confirmed", aicheck.ChoiceFalsePositive: "false_positive"}[choice])
				}
			}
			p, err := g.results.Preview(g.ctx, me, check, key, order)
			require.NoError(t, err)
			g.store.fails = true
			d, err := g.results.Decide(g.ctx, me, check, key, order, p.Token)
			g.store.fails = false
			require.Error(t, err)
			require.NotNil(t, d, "the caller has to hear what was done")
			require.True(t, d.Now)
			require.Equal(t, map[string]int{"done": 3}, d.Counts)
			require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_check_decisions WHERE check_id = $1 AND finished_at IS NULL`, check.String()))

			g.decider.replay = &finding.BulkDismissResult{Replay: true}
			again, err := g.results.Decide(g.ctx, me, check, key, order, p.Token)
			require.NoError(t, err)
			require.Equal(t, d.Counts, again.Counts)
			require.False(t, again.Now, "the first call has said so")
			if choice == aicheck.ChoiceReal {
				require.Len(t, g.decider.calls, 1, "a status is not changed twice")
			}
			left := g.groups(check, g.who)[0]
			require.Zero(t, left.Waiting)
			require.Equal(t, g.who, left.DecidedBy.Person)
		})
	}
}

// More than 5,000 groups wait for people: few questions at a time, and it says so
// once. Under 4,000 it goes at full speed again. It is not a stop.
func TestAICheckGroups_SlowsDown(t *testing.T) {
	g := newGroupRig(t)
	check := g.made(g.lows(100)...)
	g.start(check)
	g.goOn(check, "", aicheck.StateReview)
	g.judgeAll(check)
	_, err := g.checks.Run(g.ctx, g.tenant, check, []string{"web"})
	require.NoError(t, err)
	inQueue := func() string {
		return g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1 AND status = 'pending'`, g.tenant.String())
	}
	// Groups of a real check have a check name each; here they get one.
	waiting := func(n int) {
		g.exec(`UPDATE ai_check_findings SET left_out = 'closed' WHERE check_id = $1 AND tool = 'many'`, check.String())
		g.exec(`WITH n AS (INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
				SELECT $2, $3, 'dast', 'many', 'm', 'low', gen_random_uuid()::text, 'new' FROM generate_series(1, $4::int) RETURNING id)
			INSERT INTO ai_check_findings (check_id, tenant_id, finding_id, tool, check_name, verdict, reason_key, answered_at)
			SELECT $1, $2, n.id, 'many', n.id::text, 'likely_false_positive', 'r', now() FROM n`, check.String(), g.tenant.String(), g.assetA.String(), n)
	}
	waiting(5001)
	g.step(check)
	require.Equal(t, "20", inQueue(), "nobody decides groups of a check that only advises")
	require.False(t, g.state(check).Slow)
	g.finish("")
	g.exec(`UPDATE ai_checks SET level = 'prepare' WHERE id = $1`, check.String())
	g.step(check)
	require.Equal(t, "5", inQueue())
	require.True(t, g.state(check).Slow)
	g.step(check)
	slow := 0
	for _, n := range g.news() {
		if n.What == aicheckapp.SlowNow {
			slow++
		}
	}
	require.Equal(t, 1, slow)
	waiting(4500)
	g.finish("")
	g.step(check)
	require.Equal(t, "5", inQueue(), "not before it is under 4,000")
	waiting(3500)
	g.step(check)
	require.False(t, g.state(check).Slow)
	require.NotEqual(t, "5", inQueue())
	require.Empty(t, g.state(check).Held)
}

func idsOf(rows []aicheck.GroupFinding) []shared.ID {
	out := make([]shared.ID, len(rows))
	for i, x := range rows {
		out[i] = x.Finding
	}
	return out
}

// Scenario 47: a finding was answered and then got another identity. Its answer
// is shown as no longer valid and cannot be decided, and a new check asks again.
func TestAICheckGroups_SplitAfterTheAnswer(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(2)
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	run := g.answeredRun(f[0])
	g.exec(`UPDATE ai_checks SET connection = 'one' WHERE id = $1`, check.String())
	g.exec(`UPDATE ai_check_findings SET run_id = $2 WHERE check_id = $1`, check.String(), run)
	me, order := g.caller(g.who), aicheckapp.Order{Choice: aicheck.ChoiceFalsePositive, Note: "the page is not there"}
	o, err := g.results.Open(g.ctx, me, check, f[0])
	require.NoError(t, err)
	require.False(t, o.Changed)

	g.world.changed[f[0]], g.world.changed[f[1]] = true, true // split
	o, err = g.results.Open(g.ctx, me, check, f[0])
	require.NoError(t, err)
	require.True(t, o.Changed, "the answer is shown as no longer valid")
	g.open(check, g.who, f...)
	key := g.groups(check, g.who)[0].Key
	p, err := g.results.Preview(g.ctx, me, check, key, order)
	require.NoError(t, err)
	require.Equal(t, 2, p.Changed)
	require.Zero(t, p.Done)
	_, _ = g.results.Decide(g.ctx, me, check, key, order, p.Token)
	for _, call := range g.decider.calls {
		require.Empty(t, call.Findings, "nothing is decided from an answer that no longer holds")
	}
	e, err := g.checks.Estimate(g.ctx, g.tenant, g.made(f...))
	require.NoError(t, err)
	require.Equal(t, 2, e.Questions, "a new check asks both")
}
