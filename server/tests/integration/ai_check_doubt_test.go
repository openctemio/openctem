package integration

// One question the server of the model cannot handle, and a model that is slow
// for all of them (docs/specs/ai-check-findings.md, R49 and R50).

import (
	"context"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// smallQuestion is the answer to the small question of the engine.
type smallQuestion struct {
	yes, known, key, away bool
	n                     int
}

func (p *smallQuestion) Answers(context.Context, shared.ID) (aicheck.Tried, error) {
	p.n++
	return aicheck.Tried{Answered: p.yes, Known: p.known, KeyRefused: p.key, Away: p.away}, nil
}

// fail ends the runs of these findings with the code.
func (g *engineRig) fail(code string, findings ...shared.ID) {
	ids := make([]string, len(findings))
	for i, f := range findings {
		ids[i] = f.String()
	}
	g.exec(`UPDATE ai_triage_results SET status = 'failed', completed_at = now(), error_message = $2
		WHERE tenant_id = $1 AND finding_id = ANY($3::uuid[]) AND status = 'pending'`, g.tenant.String(), code, pq.Array(ids))
}

// later moves the clocks on: of the engine, and of what waits in the database.
func (g *engineRig) later(d time.Duration) {
	g.world.now = g.world.now.Add(d)
	g.exec(`UPDATE ai_check_questions SET ask_from = ask_from - make_interval(secs => $1), excused_since = excused_since - make_interval(secs => $1), ended_at = ended_at - make_interval(secs => $1)`, d.Seconds())
	g.exec(`UPDATE ai_checks SET continued_at = continued_at - make_interval(secs => $1), careful_since = careful_since - make_interval(secs => $1)`, d.Seconds())
}

func (g *engineRig) runsOf(f shared.ID) string {
	return g.one(`SELECT count(*) FROM ai_triage_results WHERE finding_id = $1`, f.String())
}

// Scenario 55: one question always fails, 19 others do not. It goes to a person
// after three times, with the reason of its run. Nobody hears that the model is
// away, for it is not.
func TestAICheckEngine_OneBadQuestion(t *testing.T) {
	for _, code := range []string{"provider_unavailable", "request_not_supported", "access_denied", "provider_timeout"} {
		t.Run(code, func(t *testing.T) {
			g := newEngineRig(t)
			small := &smallQuestion{yes: true, known: true}
			g.engine.SetProber(small)
			f := g.findings(20)
			check := g.made(f...)
			g.start(check)
			for range 12 {
				g.step(check)
				g.fail(code, f[7])
				g.finish("")
				require.Empty(t, g.state(check).Held)
				g.later(5 * time.Minute)
			}
			c := g.counts(check)
			require.Equal(t, aicheck.StateReview, g.state(check).State)
			require.Equal(t, 19, c.Answered)
			require.Equal(t, 1, c.Failed)
			require.Equal(t, "3", g.runsOf(f[7]))
			require.Equal(t, code, g.one(`SELECT r.error_message FROM ai_check_questions q JOIN ai_triage_results r ON r.id = q.run_id WHERE q.check_id = $1 AND q.state = 'failed'`, check.String()))
			require.Equal(t, []aicheckapp.News{{What: aicheckapp.TrialWaits}}, g.news())
			require.LessOrEqual(t, small.n, 2, "asked only when no other question can tell")
		})
	}
}

// The time between two tries: the others come first.
func TestAICheckEngine_ABadQuestionWaits(t *testing.T) {
	g := newEngineRig(t)
	g.engine.SetProber(&smallQuestion{yes: true, known: true})
	f := g.findings(20)
	check := g.made(f...)
	g.start(check)
	g.step(check)
	g.fail("provider_unavailable", f[0])
	g.finish("")
	g.step(check)
	require.Zero(t, g.counts(check).InQueue)
	require.Equal(t, 1, g.counts(check).TrialWaiting)
	g.later(61 * time.Second)
	g.step(check)
	require.Equal(t, 1, g.counts(check).InQueue)
	g.finish("provider_unavailable")
	g.step(check)
	g.later(9 * time.Minute)
	g.step(check)
	require.Zero(t, g.counts(check).InQueue)
	g.later(2 * time.Minute)
	g.step(check)
	require.Equal(t, 1, g.counts(check).InQueue)
}

// Three of 20 go to people and the rest goes on, also when they are the last
// ones left.
func TestAICheckEngine_ThreeBadQuestions(t *testing.T) {
	g := newEngineRig(t)
	g.engine.SetProber(&smallQuestion{yes: true, known: true})
	f := g.findings(20)
	check := g.made(f...)
	g.start(check)
	for range 12 {
		g.step(check)
		g.fail("provider_timeout", f[:3]...)
		g.finish("")
		require.Empty(t, g.state(check).Held)
		g.later(5 * time.Minute)
	}
	require.Equal(t, 17, g.counts(check).Answered)
	require.Equal(t, 3, g.counts(check).Failed)
	require.Equal(t, aicheck.StateReview, g.state(check).State)
}

// Scenario 56: 12 of 20 get no answer. That is the model, whoever was answered in
// between: nobody gets them, the check waits, goes on with few at once, tells
// people once, and all are answered in the end.
func TestAICheckEngine_ASlowModel(t *testing.T) {
	for _, code := range []string{"provider_unavailable", "provider_timeout"} {
		t.Run(code, func(t *testing.T) {
			g := newEngineRig(t)
			g.engine.SetProber(&smallQuestion{yes: true, known: true})
			f := g.findings(45)
			check := g.made(f...)
			g.start(check)
			g.step(check)
			for round := range 20 { // over three hours
				open := g.asking()
				if len(open) > 0 {
					g.fail(code, open[:(len(open)*3+4)/5]...)
				}
				g.finish("")
				g.step(check)
				if round == 0 {
					require.Equal(t, aicheck.HeldAway, g.state(check).Held)
					require.Equal(t, "0", g.one(`SELECT sum(strikes) FROM ai_check_questions WHERE check_id = $1`, check.String()))
				}
				require.Zero(t, g.counts(check).Failed)
				if round < 10 { // after two hours it tries at full speed again
					require.LessOrEqual(t, g.counts(check).InQueue, aicheck.FewPortion)
				}
				g.later(11 * time.Minute)
				g.step(check)
			}
			require.Len(t, g.news(), 1, "told once")
			// The model is well again.
			for range 40 {
				g.finish("")
				g.later(11 * time.Minute)
				g.step(check)
			}
			require.Equal(t, 45, g.counts(check).Answered)
			require.Zero(t, g.counts(check).Failed)
			require.Equal(t, aicheck.StateReview, g.state(check).State)
		})
	}
}

// asking lists the findings the check asks about now.
func (g *engineRig) asking() (out []shared.ID) {
	rows, err := g.db.QueryContext(g.ctx, `SELECT finding_id::text FROM ai_triage_results WHERE tenant_id = $1 AND status = 'pending' ORDER BY finding_id`, g.tenant.String())
	require.NoError(g.t, err)
	defer rows.Close()
	for rows.Next() {
		var s string
		require.NoError(g.t, rows.Scan(&s))
		id, err := shared.IDFromString(s)
		require.NoError(g.t, err)
		out = append(out, id)
	}
	require.NoError(g.t, rows.Err())
	return out
}

// Half of a check can never be answered. It ends by itself all the same: after 12
// hours the questions answer for themselves.
func TestAICheckEngine_ManyBadQuestionsEnd(t *testing.T) {
	g := newEngineRig(t)
	g.engine.SetProber(&smallQuestion{yes: true, known: true})
	f := g.findings(20)
	check := g.made(f...)
	g.start(check)
	for range 90 {
		g.step(check)
		g.fail("provider_unavailable", f[:12]...)
		g.finish("")
		g.later(11 * time.Minute)
	}
	g.step(check)
	require.Equal(t, 8, g.counts(check).Answered)
	require.Equal(t, 12, g.counts(check).Failed)
	require.Equal(t, aicheck.StateReview, g.state(check).State)
}

// The model is really away: nothing is held against a question, whatever their
// number, and with the model back each is answered.
func TestAICheckEngine_TheWholeModelIsAway(t *testing.T) {
	for _, n := range []int{1, 5, 30} {
		g := newEngineRig(t)
		g.engine.SetProber(&smallQuestion{known: true})
		check := g.made(g.findings(n)...)
		g.start(check)
		for range 8 {
			g.step(check)
			g.finish("provider_unavailable")
			g.step(check)
			require.Equal(t, aicheck.HeldAway, g.state(check).Held)
			g.later(11 * time.Minute)
		}
		require.Equal(t, "0", g.one(`SELECT sum(strikes) + sum(failures) FROM ai_check_questions WHERE check_id = $1`, check.String()))
		require.Len(t, g.news(), 1, "told once")
		require.Equal(t, aicheck.StateReview, g.goOn(check, "", aicheck.StateReview).State)
		require.Equal(t, n, g.counts(check).Answered)
	}
}

// A refusal of the sign-in, the address or the quota is never one question's
// fault. A refused request is the connection's when nothing else was answered.
func TestAICheckEngine_TheConnectionRefuses(t *testing.T) {
	for _, code := range []string{"provider_auth_failed", "wrong_address", "provider_quota_exceeded"} {
		g := newEngineRig(t)
		g.engine.SetProber(&smallQuestion{yes: true, known: true})
		f := g.findings(20)
		check := g.made(f...)
		g.start(check)
		for range 6 {
			g.step(check)
			g.fail(code, f[0])
			g.finish("")
		}
		require.Zero(t, g.counts(check).Failed, code)
		require.Equal(t, aicheck.HeldProvider, g.state(check).Held, code)
	}
	// Every text is refused. The second is a filter that takes the small question
	// and none of the findings.
	for _, code := range []string{"request_not_supported", "access_denied"} {
		for _, small := range []bool{false, true} {
			g := newEngineRig(t)
			g.engine.SetProber(&smallQuestion{yes: small, known: true})
			check := g.made(g.findings(30)...)
			g.start(check)
			require.Equal(t, aicheck.HeldProvider, g.goOn(check, code, aicheck.StateReview).Held, code)
			require.Zero(t, g.counts(check).Failed)
		}
	}
}

// Nothing could be asked just now, for example without a free place: the end says
// nothing, and the check does not stand still for it.
func TestAICheckEngine_TheSmallQuestionCannotBeAsked(t *testing.T) {
	g := newEngineRig(t)
	small := &smallQuestion{}
	g.engine.SetProber(small)
	check := g.made(g.findings(1)...)
	g.start(check)
	for range 5 {
		g.step(check)
		g.finish("provider_unavailable")
		g.step(check)
		g.step(check)
		require.Empty(t, g.state(check).Held)
		g.later(61 * time.Second)
	}
	require.Equal(t, 5, small.n, "once a minute at most")
	require.Equal(t, "0", g.one(`SELECT sum(strikes) FROM ai_check_questions WHERE check_id = $1`, check.String()))
}
