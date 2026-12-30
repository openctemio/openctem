package integration

// How an AI check of many findings goes on by itself, stands still and goes on
// again (docs/specs/ai-check-findings.md, the acceptance scenarios). The store
// and the queue are real, the model is not.

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type checkWorld struct {
	mu      sync.Mutex
	gone    map[shared.ID]bool // people without the permission
	closed  map[shared.ID]bool // findings the starter may not open
	changed map[shared.ID]bool
	kinds   map[shared.ID]string
	leftOut map[shared.ID]string
	same    map[shared.ID]string
	ground  map[shared.ID]aicheck.NoGround
	tokens  int
	place   aicheckapp.Place
	told    []aicheckapp.News
	now     time.Time
}

func (w *checkWorld) Holds(_ context.Context, _, person shared.ID) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.gone[person], nil
}

func (w *checkWorld) MayTriage(_ context.Context, _, person, f shared.ID) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.gone[person] && !w.closed[f], nil
}

func (w *checkWorld) Describe(_ context.Context, _ shared.ID, findings []shared.ID) ([]aicheck.Item, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []aicheck.Item
	for _, f := range findings {
		it := aicheck.Item{Finding: f, Kind: "web", Tool: "rt-tool", Check: "c", Input: "one", Key: f.String(), Tokens: w.tokens, LeftOut: w.leftOut[f], NoGround: w.ground[f]}
		if k := w.kinds[f]; k != "" {
			it.Kind = k
		}
		if k := w.same[f]; k != "" {
			it.Key = k
		}
		if w.changed[f] {
			it.Input = "two"
		}
		out = append(out, it)
	}
	return out, nil
}

func (w *checkWorld) Place(context.Context, shared.ID) (aicheckapp.Place, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.place, nil
}

func (w *checkWorld) Tell(_ context.Context, _, _ shared.ID, n aicheckapp.News) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.told = append(w.told, n)
}

type engineRig struct {
	*checkRig
	world  *checkWorld
	engine *aicheckapp.Engine
	asked  bool // a small question was asked in this step
}

func newEngineRig(t *testing.T, on ...*sql.DB) *engineRig {
	g := newCheckRig(t, on...)
	w := &checkWorld{gone: map[shared.ID]bool{}, closed: map[shared.ID]bool{}, changed: map[shared.ID]bool{}, kinds: map[shared.ID]string{},
		leftOut: map[shared.ID]string{}, same: map[shared.ID]string{}, ground: map[shared.ID]aicheck.NoGround{}, place: aicheckapp.Place{Connection: g.conn, Fingerprint: "one"}, now: time.Now().Truncate(time.Microsecond)} // as the database keeps it
	e := aicheckapp.NewEngine(g.checks, w, w, w, logger.NewNop())
	e.SetNews(w)
	e.SetGroups(g.checks)
	e.SetClock(func() time.Time { return w.now })
	r := &engineRig{checkRig: g, world: w, engine: e}
	e.SetSpawn(func(ask func()) { r.asked = true; ask() })
	return r
}

func (g *engineRig) made(findings ...shared.ID) shared.ID {
	g.t.Helper()
	id := shared.NewID()
	_, err := g.checks.Create(g.ctx, aicheck.New{ID: id, Tenant: g.tenant, Person: g.who, LimitTokens: 1_000_000}, findings)
	require.NoError(g.t, err)
	for range 200 {
		if g.state(id).State != aicheck.StatePreparing {
			return id
		}
		g.step(id)
	}
	g.t.Fatal("never ready")
	return id
}

func (g *engineRig) state(check shared.ID) *aicheck.Stored {
	g.t.Helper()
	s, err := g.checks.Get(g.ctx, g.tenant, check)
	require.NoError(g.t, err)
	return s
}

func (g *engineRig) step(check shared.ID) {
	g.t.Helper()
	g.asked = false
	require.NoError(g.t, g.engine.Step(g.ctx, aicheck.Working{Tenant: g.tenant, Check: check, State: g.state(check).State}))
	if g.asked && g.state(check).AsksFirst() { // what the small question said wakes the engine
		require.NoError(g.t, g.engine.Step(g.ctx, aicheck.Working{Tenant: g.tenant, Check: check, State: g.state(check).State}))
	}
}

// goOn lets the model answer (code "") or fail, until the check is in the state
// or stands still.
func (g *engineRig) goOn(check shared.ID, code string, until aicheck.State) *aicheck.Stored {
	g.t.Helper()
	for range 1500 {
		g.step(check)
		if s := g.state(check); s.State == until || s.Held != "" {
			return s
		}
		g.finish(code)
	}
	g.t.Fatalf("not %s: %+v", until, g.state(check).Check)
	return nil
}

func (g *engineRig) judgeAll(check shared.ID) {
	g.exec(`INSERT INTO ai_check_judgements (check_id, finding_id, tenant_id, judgement) SELECT check_id, finding_id, tenant_id, verdict
		FROM ai_check_findings WHERE check_id = $1 AND in_trial AND verdict IS NOT NULL ON CONFLICT DO NOTHING`, check.String())
}

func (g *engineRig) news() []aicheckapp.News {
	g.world.mu.Lock()
	defer g.world.mu.Unlock()
	return append([]aicheckapp.News(nil), g.world.told...)
}

// From the first step to the end: a trial, a person, the rest without the kinds
// nobody chose, every finding answered or counted, no question twice.
func TestAICheckEngine_FromTheStartToTheEnd(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(130)
	for _, x := range f[:40] {
		g.world.kinds[x] = "network"
	}
	g.world.leftOut[f[129]] = aicheck.LeftOutNothing
	check := g.made(f...)
	require.Equal(t, aicheck.StateReady, g.state(check).State)
	require.Zero(t, g.counts(check).InQueue, "nothing is asked before a person starts it")
	g.start(check)
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 50, g.counts(check).Answered)
	g.step(check)
	require.Zero(t, g.counts(check).InQueue)
	g.judgeAll(check)
	_, err := g.checks.Run(g.ctx, g.tenant, check, []string{"web"})
	require.NoError(t, err)
	require.Equal(t, aicheck.StateDone, g.goOn(check, "", aicheck.StateDone).State)
	c := g.counts(check)
	require.Equal(t, 130, c.Answered+c.LeftOut)
	require.Equal(t, 1, c.Reasons[aicheck.LeftOutNothing])
	require.Positive(t, c.Reasons[aicheck.LeftOutKind])
	require.Equal(t, "0", g.one(`SELECT count(*) - count(DISTINCT finding_id) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	require.Equal(t, []aicheckapp.News{{What: aicheckapp.TrialWaits}, {What: aicheckapp.Finished}}, g.news())
}

// R33: findings too large for the model are named so, the equal ones with them.
// They are not asked again and do not stop the check.
func TestAICheckEngine_TooLargeForTheModel(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(30)
	for _, x := range f {
		g.world.same[x] = "k"
	}
	check := g.made(f...)
	g.start(check)
	g.step(check)
	g.finish(aitriage.FailInputTooLarge)
	g.step(check)
	c := g.counts(check)
	require.Equal(t, 30, c.Reasons[aicheck.LeftOutTooLarge])
	require.Zero(t, c.InQueue)
	require.Empty(t, g.state(check).Held)
	require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
}

func (g *engineRig) lastOpened(check shared.ID, hours int) {
	g.exec(`UPDATE ai_checks SET seen_at = now() - make_interval(hours => $2) WHERE id = $1`, check.String(), hours)
}

// R46, scenario 50: nobody who may run the check has opened it for 72 hours. It
// asks nothing more and tells people once; what was under way is kept.
func TestAICheckEngine_NobodyOpensIt(t *testing.T) {
	for name, tc := range map[string]struct {
		hours int
		held  aicheck.Held
	}{"a weekend": {hours: 64}, "71 hours": {hours: 71}, "73 hours": {hours: 73, held: aicheck.HeldNotOpened}} {
		t.Run(name, func(t *testing.T) {
			g := newEngineRig(t)
			check := g.made(g.findings(60)...)
			g.start(check)
			g.step(check)
			g.finish("")
			g.lastOpened(check, tc.hours)
			g.step(check)
			require.Equal(t, tc.held, g.state(check).Held)
			require.Equal(t, tc.held == "", g.counts(check).InQueue > 0)
		})
	}

	g := newEngineRig(t)
	check := g.made(g.findings(60)...)
	g.start(check)
	g.step(check)
	runs := func() string {
		return g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String())
	}
	g.exec(`UPDATE ai_triage_results SET status = 'processing' WHERE id = (SELECT min(id::text)::uuid FROM ai_triage_results WHERE tenant_id = $1)`, g.tenant.String())
	g.lastOpened(check, 73)
	g.step(check)
	require.Equal(t, aicheck.HeldNotOpened, g.state(check).Held)
	before := runs()
	g.finish("")
	for range 3 {
		g.step(check)
	}
	require.Equal(t, before, runs(), "no new question")
	require.Equal(t, 1, g.counts(check).Answered, "the answer under way is kept")
	require.Equal(t, "0", g.one(`SELECT count(*) FROM findings WHERE tenant_id = $1 AND status <> 'new'`, g.tenant.String()), "nothing is applied")
	require.Equal(t, []aicheckapp.News{{What: aicheckapp.StandsStill, Why: aicheck.HeldNotOpened}}, g.news())

	// Opening it alone does not go on; the person who runs it continues.
	require.NoError(t, g.checks.Seen(g.ctx, g.tenant, check))
	g.step(check)
	require.Equal(t, aicheck.HeldNotOpened, g.state(check).Held)
	g.change(check, (*aicheck.Check).Continue)
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 50, g.counts(check).Answered)
}

// What would go on by itself does not when nobody is there, and people are told
// then. An administrator goes on in their own name.
func TestAICheckEngine_NobodyOpensItWhileItWaits(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(30)...)
	g.start(check)
	g.world.place.Held = aicheck.HeldBudget
	g.step(check)
	g.exec(`UPDATE ai_checks SET held_since = now() - interval '4 days' WHERE id = $1`, check.String())
	g.lastOpened(check, 73)
	require.NoError(t, g.checks.Seen(g.ctx, shared.NewID(), check))
	require.True(t, g.state(check).NotOpened, "another organization changes nothing")
	g.world.place.Held = ""
	g.step(check)
	require.Equal(t, aicheck.HeldNotOpened, g.state(check).Held)
	require.Equal(t, "true", g.one(`SELECT (held_since > now() - interval '1 minute')::text FROM ai_checks WHERE id = $1`, check.String()), "the e-mail counts from now")
	require.Len(t, g.news(), 2)
	admin := g.person()
	s, err := g.checks.TakeOver(g.ctx, g.tenant, check, admin)
	require.NoError(t, err)
	require.Equal(t, admin, s.Runner)
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
}

// Scenario 7: the person leaves in the middle. No further question, and it says
// so. An administrator takes it over, without what they may not open.
func TestAICheckEngine_ThePersonLeaves(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(30)
	check := g.made(f...)
	g.start(check)
	g.step(check)
	g.finish("")
	g.world.gone[g.who] = true
	g.step(check)
	require.Equal(t, aicheck.HeldNoAccess, g.state(check).Held)
	before := g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String())
	for range 3 {
		g.step(check)
	}
	require.Equal(t, before, g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	require.Equal(t, []aicheckapp.News{{What: aicheckapp.StandsStill, Why: aicheck.HeldNoAccess}}, g.news())

	admin := g.person()
	_, err := g.checks.TakeOver(g.ctx, g.tenant, check, admin)
	require.NoError(t, err)
	_, err = g.checks.TakeOver(g.ctx, g.tenant, check, admin)
	require.ErrorIs(t, err, shared.ErrConflict, "only while nobody's rights hold")
	g.world.closed[f[0]] = true
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	s := g.state(check)
	require.Equal(t, admin, s.Runner)
	require.Equal(t, g.who, s.StartedBy)
	require.Equal(t, 1, g.counts(check).Reasons[aicheck.LeftOutNoAccess])
}

// Scenario 8: they may not open some findings any more. Those are not asked and
// get no answer from an equal one; the others go on.
func TestAICheckEngine_NarrowerScope(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(12)
	for _, x := range f[:6] {
		g.world.same[x] = "k"
	}
	check := g.made(f...)
	g.start(check)
	g.step(check)
	g.world.closed[f[1]], g.world.closed[f[11]] = true, true
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	c := g.counts(check)
	require.Equal(t, 10, c.Answered)
	require.Equal(t, 2, c.Reasons[aicheck.LeftOutNoAccess])
}

// Scenario 13: one of an equal group changes before the answer comes.
func TestAICheckEngine_ChangedMeanwhile(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(6)
	for _, x := range f {
		g.world.same[x] = "k"
	}
	check := g.made(f...)
	g.start(check)
	g.step(check)
	g.world.changed[f[3]] = true
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 6, g.counts(check).Answered)
	require.Equal(t, "2", g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	require.Equal(t, f[3].String(), g.one(`SELECT finding_id FROM ai_triage_results WHERE tenant_id = $1 ORDER BY requested_at DESC LIMIT 1`, g.tenant.String()))
}

// Scenarios 9 and 40: without budget, or with the AI work paused, nothing is
// asked. A used-up month ends by itself.
func TestAICheckEngine_BudgetAndPermission(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(25)...)
	g.start(check)
	g.step(check)
	require.Equal(t, 20, g.counts(check).InQueue)
	g.finish("")
	g.world.place.Held = aicheck.HeldBudget
	g.step(check)
	g.step(check)
	require.Equal(t, aicheck.HeldBudget, g.state(check).Held)
	require.Zero(t, g.counts(check).InQueue)
	require.Equal(t, 20, g.counts(check).Answered, "what was answered counts")
	g.world.place.Held = ""
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)

	other := g.made(g.findings(3)...)
	g.change(check, (*aicheck.Check).Stop)
	g.start(other)
	g.world.place.Held = aicheck.HeldNotAllowed
	g.step(other)
	g.world.place.Held = ""
	g.step(other)
	require.Equal(t, aicheck.HeldNotAllowed, g.state(other).Held, "a person continues it")
}

// Scenario 10: the provider refuses the key. It stands still after 3 refusals,
// nothing counts as answered or failed, and with a new key all are answered.
func TestAICheckEngine_BrokenConnection(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(30)...)
	g.start(check)
	require.Equal(t, aicheck.HeldProvider, g.goOn(check, "provider_auth_failed", aicheck.StateReview).Held)
	c := g.counts(check)
	require.Zero(t, c.Answered+c.Failed)
	require.Equal(t, []aicheckapp.News{{What: aicheckapp.StandsStill, Why: aicheck.HeldProvider}}, g.news())
	g.change(check, (*aicheck.Check).Continue)
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 30, g.counts(check).Answered)
}

// Scenario 23: the model is away for days. The runs end after a day in the
// queue; each finding is answered once when it is back. Nobody has to do
// anything.
func TestAICheckEngine_AwayForDays(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(5)...)
	g.start(check)
	for range 2 {
		g.step(check)
		require.Equal(t, 5, g.counts(check).InQueue)
		g.finish("waited_too_long")
		g.world.now = g.world.now.Add(24 * time.Hour)
		g.step(check)
		require.Equal(t, aicheck.HeldAway, g.state(check).Held)
		g.world.now = g.world.now.Add(11 * time.Minute)
	}
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 5, g.counts(check).Answered)
}

// Scenario 38: the call breaks twice for one finding. The others go on.
func TestAICheckEngine_AHardOne(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(5)...)
	g.start(check)
	bad := ""
	for range 3 {
		g.step(check)
		if bad == "" {
			bad = g.one(`SELECT min(finding_id::text) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String())
		}
		g.exec(`UPDATE ai_triage_results SET status = 'failed', error_message = 'invalid_response', completed_at = now() WHERE tenant_id = $1 AND finding_id = $2 AND status = 'pending'`, g.tenant.String(), bad)
		g.finish("")
	}
	g.step(check)
	require.Equal(t, aicheck.StateReview, g.state(check).State)
	require.Equal(t, 1, g.counts(check).Failed)
	require.Equal(t, 4, g.counts(check).Answered)
	require.Equal(t, "2", g.one(`SELECT count(*) FROM ai_triage_results WHERE finding_id = $1`, bad))
}

// Scenario 27: outside its hours a check asks nothing. What was asked ends.
func TestAICheckEngine_Hours(t *testing.T) {
	g := newEngineRig(t)
	id := shared.NewID()
	day := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	_, err := g.checks.Create(g.ctx, aicheck.New{ID: id, Tenant: g.tenant, Person: g.who, LimitTokens: 1000, Hours: aicheck.Hours{From: 19 * 60, To: 7 * 60, Zone: time.UTC}}, g.findings(2))
	require.NoError(t, err)
	g.world.now = day
	g.step(id)
	g.step(id)
	g.start(id)
	g.step(id)
	require.Zero(t, g.counts(id).InQueue)
	require.Empty(t, g.state(id).Held)
	g.world.now = day.Add(7 * time.Hour)
	g.step(id)
	require.Equal(t, 2, g.counts(id).InQueue)
}

// Scenario 28: its own limit of tokens. A person raises it and continues.
func TestAICheckEngine_ItsOwnLimit(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(30)...)
	g.exec(`UPDATE ai_checks SET limit_tokens = 1500 WHERE id = $1`, check.String())
	g.start(check)
	require.Equal(t, aicheck.HeldLimit, g.goOn(check, "", aicheck.StateReview).Held)
	require.Equal(t, 20, g.counts(check).Answered)
	require.NoError(t, g.checks.SetLimit(g.ctx, g.tenant, check, 100_000))
	g.change(check, (*aicheck.Check).Continue)
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
}

// Scenario 29: another connection, or another model in the answers, than in the
// trial. The answer of the other model is not taken.
func TestAICheckEngine_AnotherModel(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(25)...)
	g.start(check)
	g.step(check)
	require.Equal(t, "one", g.state(check).Connection)
	g.exec(`UPDATE ai_triage_results SET llm_model = 'small' WHERE tenant_id = $1`, g.tenant.String())
	g.finish("")
	g.step(check)
	g.exec(`UPDATE ai_triage_results SET llm_model = 'other' WHERE tenant_id = $1 AND status = 'pending'`, g.tenant.String())
	g.finish("")
	g.step(check)
	require.Equal(t, aicheck.HeldChanged, g.state(check).Held)
	require.Equal(t, 20, g.counts(check).Answered)
	g.change(check, (*aicheck.Check).Continue)
	g.step(check)
	g.world.place.Fingerprint = "two"
	g.step(check)
	require.Equal(t, aicheck.HeldChanged, g.state(check).Held)
}

// Scenario 22: the next one in line begins by itself when the first has ended.
func TestAICheckEngine_TheNextInLine(t *testing.T) {
	g := newEngineRig(t)
	a, b := g.made(g.findings(1)...), g.made(g.findings(1)...)
	g.start(a)
	require.Equal(t, aicheck.StateLine, g.start(b).State)
	g.step(b)
	require.Equal(t, aicheck.StateLine, g.state(b).State)
	require.Equal(t, aicheck.StateReview, g.goOn(a, "", aicheck.StateReview).State)
	g.judgeAll(a)
	_, err := g.checks.Run(g.ctx, g.tenant, a, []string{"web"})
	require.NoError(t, err)
	require.Equal(t, aicheck.StateDone, g.goOn(a, "", aicheck.StateDone).State)
	g.step(b)
	require.Equal(t, aicheck.StateTrial, g.state(b).State)
}

// Scenario 40: an administrator stops the AI work of the organization. The
// check asks nothing more; what waits in the queue stays there, and it goes on
// without a person when the work may go on.
func TestAICheckEngine_StopEverything(t *testing.T) {
	g := newEngineRig(t)
	check := g.made(g.findings(25)...)
	g.start(check)
	g.step(check)
	was := g.counts(check)
	require.Equal(t, aicheck.Portion, was.InQueue)
	g.world.place.Paused = true
	g.finish("")
	for range 3 {
		g.step(check)
	}
	require.Zero(t, g.counts(check).InQueue, "no new question")
	require.Equal(t, aicheck.Portion, g.counts(check).Answered, "answers that came in are kept")
	require.Empty(t, g.state(check).Held)
	g.world.place.Paused = false
	require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
	require.Equal(t, 25, g.counts(check).Answered)
}

// Scenarios 51 and 52: the estimate names what cannot end as a likely false
// positive, by kind and reason, for the findings its reader may open; and a
// setting that changed before the start makes the check anew.
func TestAICheck_WhatCannotBeAFalsePositive(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(8)
	for i, k := range []string{"code", "code", "code", "web", "web", "web", "secrets", "code"} {
		g.world.kinds[f[i]] = k
	}
	for i, why := range []aicheck.NoGround{aicheck.GroundDataLevel, aicheck.GroundDataLevel, aicheck.GroundNotRecorded, aicheck.GroundSwitchOff, aicheck.GroundSwitchOff, "", aicheck.GroundNever, aicheck.GroundDataLevel} {
		g.world.ground[f[i]] = why
	}
	g.world.leftOut[f[7]] = aicheck.LeftOutPolicy
	check := shared.NewID()
	_, err := g.checks.Create(g.ctx, aicheck.New{ID: check, Tenant: g.tenant, Person: g.who, LimitTokens: 1_000_000, WithoutProof: true}, f)
	require.NoError(t, err)
	for g.state(check).State == aicheck.StatePreparing {
		g.step(check)
	}
	got, err := g.checks.WithoutGround(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Equal(t, []aicheck.KindWithoutGround{
		{Kind: "code", Why: aicheck.GroundDataLevel, Findings: 2, Of: 3},
		{Kind: "code", Why: aicheck.GroundNotRecorded, Findings: 1, Of: 3},
		{Kind: "secrets", Why: aicheck.GroundNever, Findings: 1, Of: 1},
		{Kind: "web", Why: aicheck.GroundSwitchOff, Findings: 2, Of: 3},
	}, got, "one that is not asked is not counted")
	none, err := g.checks.WithoutGround(g.ctx, g.tenant, check, &shared.DataScope{TenantID: g.tenant, UserID: shared.NewID()})
	require.NoError(t, err)
	require.Empty(t, none, "only findings the reader may open")

	// The switch is turned on: opening the page prepares it anew.
	people := aicheckapp.NewChecks(g.checks, g.checks, allOpen{}, func() {})
	people.SetPlaces(g.world)
	me := aicheckapp.Caller{Tenant: g.tenant, Person: g.who, MayAsk: true}
	require.NoError(t, people.Opened(g.ctx, me, check))
	require.Equal(t, aicheck.StateReady, g.state(check).State, "nothing has changed")
	g.world.place.Fingerprint = "two"
	g.world.ground = map[shared.ID]aicheck.NoGround{}
	g.world.same = map[shared.ID]string{f[3]: "equal", f[4]: "equal"}
	require.NoError(t, people.Opened(g.ctx, me, check))
	require.Equal(t, aicheck.StatePreparing, g.state(check).State)
	for g.state(check).State == aicheck.StatePreparing {
		g.step(check)
	}
	got, err = g.checks.WithoutGround(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Empty(t, got)
	n, err := g.checks.Counts(g.ctx, g.tenant, check)
	require.NoError(t, err)
	require.Equal(t, 8, n.Total)
	require.Equal(t, 1, n.LeftOut)
	require.Equal(t, 6, n.Questions, "two equal ones are one question now")

	// Start does not go on an old estimate.
	g.world.place.Fingerprint = "three"
	require.ErrorIs(t, people.Start(g.ctx, me, check), aicheck.ErrPreparedAnew)
	require.Equal(t, aicheck.StatePreparing, g.state(check).State)
	for g.state(check).State == aicheck.StatePreparing {
		g.step(check)
	}
	require.NoError(t, people.Start(g.ctx, me, check))
	require.Equal(t, aicheck.StateTrial, g.state(check).State)
	// Not once it has begun.
	require.ErrorIs(t, g.checks.PrepareWith(g.ctx, g.tenant, check, "four"), aicheck.ErrNotNow)
}

// What the AI could only guess about is left out and named, and a person can
// have it asked all the same, until the check has begun.
func TestAICheck_NothingRecorded(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(12)
	for i, kind := range []string{"code", "code", "infrastructure", "web"} {
		g.world.kinds[f[i]], g.world.ground[f[i]] = kind, aicheck.GroundNotRecorded
	}
	g.world.kinds[f[4]], g.world.ground[f[4]] = "code", aicheck.GroundTooFewLines
	check := g.made(f...)
	n := g.counts(check)
	require.Equal(t, map[string]int{aicheck.LeftOutNoCode: 2, aicheck.LeftOutNothingRecorded: 2}, n.Reasons)
	require.Equal(t, 8, n.Questions, "none is paid for one that is left out")
	got, err := g.checks.WithoutGround(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Equal(t, []aicheck.KindWithoutGround{{Kind: "code", Why: aicheck.GroundTooFewLines, Findings: 1, Of: 1}}, got)

	people := aicheckapp.NewChecks(g.checks, g.checks, allOpen{}, func() {})
	people.SetPlaces(g.world)
	me := aicheckapp.Caller{Tenant: g.tenant, Person: g.who, MayAsk: true}
	list, total, err := people.Unanswered(g.ctx, me, check, aicheck.LeftOutNoCode, 1, 0)
	require.NoError(t, err)
	require.Equal(t, 2, total)
	require.Len(t, list, 1)
	require.Equal(t, "code", list[0].Kind)
	require.False(t, list[0].Failed)

	yes, no := true, false
	require.NoError(t, people.Update(g.ctx, me, check, aicheck.Settings{WithoutProof: &yes}))
	for g.state(check).State == aicheck.StatePreparing {
		g.step(check)
	}
	require.True(t, g.state(check).WithoutProof)
	n = g.counts(check)
	require.Empty(t, n.Reasons)
	require.Equal(t, 12, n.Questions)
	require.NoError(t, people.Start(g.ctx, me, check))
	require.ErrorIs(t, people.Update(g.ctx, me, check, aicheck.Settings{WithoutProof: &no}), aicheck.ErrNotNow)
	require.True(t, g.state(check).WithoutProof)

	g.world.place.Held = aicheck.HeldNotAllowed
	_, _, err = people.Create(g.ctx, me, aicheck.New{LimitTokens: 1}, f)
	require.ErrorIs(t, err, aicheck.ErrNotAvailable)
	g.world.place.Held = aicheck.HeldAway
	_, _, err = people.Create(g.ctx, me, aicheck.New{LimitTokens: 1}, f)
	require.NoError(t, err, "one that has to wait can be made")
}

// Nothing waits for a model where the value is hidden: such findings are with a
// person at once, and not in the trial.
func TestAICheck_HiddenValuesAreNotInTheTrial(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(60)
	for i := range 5 {
		g.world.kinds[f[i]], g.world.ground[f[i]] = "code", aicheck.GroundValueHidden
	}
	check := g.made(f...)
	n := g.counts(check)
	require.Equal(t, 5, n.Answered)
	require.Equal(t, 5, n.Verdicts[aicheck.CannotTell])
	require.Equal(t, "0", g.one(`SELECT count(*) FROM ai_check_findings WHERE check_id = $1 AND in_trial AND no_ground = 'value_hidden'`, check.String()))
	require.Equal(t, "0", g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))

	only := g.made(f[:5]...)
	require.Equal(t, aicheck.StateDone, g.state(only).State, "nothing is left to ask")
}

// A setting that changes while a check is prepared: all of it goes by the new one.
func TestAICheckEngine_ChangedWhilePreparing(t *testing.T) {
	g := newEngineRig(t)
	f := g.findings(3)
	id := shared.NewID()
	_, err := g.checks.Create(g.ctx, aicheck.New{ID: id, Tenant: g.tenant, Person: g.who, LimitTokens: 1_000_000}, f)
	require.NoError(t, err)
	g.world.ground[f[0]] = aicheck.GroundSwitchOff
	g.step(id) // described with the old setting
	g.world.place.Fingerprint, g.world.ground = "two", map[shared.ID]aicheck.NoGround{}
	for g.state(id).State == aicheck.StatePreparing {
		g.step(id)
	}
	got, err := g.checks.WithoutGround(g.ctx, g.tenant, id, nil)
	require.NoError(t, err)
	require.Empty(t, got)
}
