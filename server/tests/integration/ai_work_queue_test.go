package integration

// The queue of AI triage runs on a real database (docs/specs/ai-work-queue.md):
// what is queued, joined, refused, taken up, given back and taken back.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type queueRig struct {
	*rtRig
	t    *testing.T
	ctx  context.Context
	q    *postgres.AIWorkQueue
	conn string
}

func newQueueRig(t *testing.T, on ...*sql.DB) *queueRig {
	r := newRTRig(t, on...)
	g := &queueRig{rtRig: r, t: t, ctx: context.Background(), q: postgres.NewAIWorkQueue(&postgres.DB{DB: r.db}), conn: "test:" + shared.NewID().String()}
	t.Cleanup(func() {
		_, _ = r.db.ExecContext(g.ctx, `DELETE FROM ai_queue_connections WHERE connection = $1`, g.conn)
	})
	return g
}

func (g *queueRig) person() shared.ID {
	id := createTestUser(g.t, g.db, "q-"+shared.NewID().String()+"@example.com", "Q")
	g.t.Cleanup(func() { _, _ = g.db.ExecContext(g.ctx, `DELETE FROM users WHERE id = $1`, id.String()) })
	return id
}

func (g *queueRig) findings(n int) []shared.ID {
	out := make([]shared.ID, n)
	for i := range out {
		out[i] = g.finding(g.assetA, "new", nil)
	}
	return out
}

func (g *queueRig) ask(person shared.ID, lane aitriagedom.Lane, findings ...shared.ID) ([]aitriagedom.QueuedRun, error) {
	in := make([]aitriagedom.QueueRequest, len(findings))
	for i, f := range findings {
		in[i] = aitriagedom.QueueRequest{Finding: f, Lane: lane, Connection: g.conn}
	}
	return g.q.Ask(g.ctx, g.tenant, person, in)
}

func (g *queueRig) claim(n int) []aitriagedom.ClaimedRun {
	g.t.Helper()
	out, err := g.q.Claim(g.ctx, g.conn, n)
	require.NoError(g.t, err)
	return out
}

func (g *queueRig) one(query string, args ...any) (s string) {
	g.t.Helper()
	require.NoError(g.t, g.db.QueryRowContext(g.ctx, query, args...).Scan(&s))
	return s
}

func (g *queueRig) row(run shared.ID) string {
	return g.one(`SELECT status || ' ' || lane || ' ' || COALESCE(error_message, '-') FROM ai_triage_results WHERE id = $1`, run.String())
}

// A person who asks for a finding that waits joins it: one run, in the earlier
// lane, for both. While it runs they join it too.
func TestAIQueue_OneRunForOneFinding(t *testing.T) {
	g := newQueueRig(t)
	a, b, c, f := g.person(), g.person(), g.person(), g.findings(1)[0]
	first, err := g.ask(a, aitriagedom.LaneChosen, f)
	require.NoError(t, err)
	second, err := g.ask(b, aitriagedom.LanePress, f)
	require.NoError(t, err)
	require.False(t, first[0].Joined)
	require.True(t, second[0].Joined)
	require.Equal(t, first[0].Run, second[0].Run)
	require.Equal(t, "pending 1 -", g.row(first[0].Run))
	again, err := g.ask(b, aitriagedom.LanePress, f)
	require.NoError(t, err)
	require.True(t, again[0].Joined)

	require.Len(t, g.claim(5), 1)
	third, err := g.ask(c, aitriagedom.LanePress, f)
	require.NoError(t, err)
	require.Equal(t, first[0].Run, third[0].Run)
	require.Equal(t, "3", g.one(`SELECT count(*) FROM ai_triage_waiters WHERE run_id = $1`, first[0].Run.String()))
	require.Empty(t, g.claim(5))
}

// Many people press at once for the same finding: still one run.
func TestAIQueue_PressedAtTheSameMoment(t *testing.T) {
	g := newQueueRig(t)
	f := g.findings(1)[0]
	people := make([]shared.ID, 8)
	for i := range people {
		people[i] = g.person()
	}
	var wg sync.WaitGroup
	for _, p := range people {
		wg.Go(func() {
			if _, err := g.ask(p, aitriagedom.LanePress, f); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_triage_results WHERE finding_id = $1`, f.String()))
	require.Equal(t, "8", g.one(`SELECT count(*) FROM ai_triage_waiters w JOIN ai_triage_results r ON r.id = w.run_id WHERE r.finding_id = $1`, f.String()))
}

// All or nothing, with the numbers; another person still gets in, automatic
// runs do not use up a person's room, and what finds no room is marked.
func TestAIQueue_Limits(t *testing.T) {
	g := newQueueRig(t)
	a, b := g.person(), g.person()
	f := g.findings(aitriagedom.MaxWaitingPerson + 3)
	for _, x := range f[:2] {
		run, err := g.q.AskAutomatic(g.ctx, g.tenant, x, g.conn, 0, shared.ID{}, "")
		require.NoError(t, err)
		require.False(t, run.IsZero())
	}
	_, err := g.ask(a, aitriagedom.LaneChosen, f[2:62]...)
	require.NoError(t, err)
	_, err = g.ask(a, aitriagedom.LaneChosen, f[62:103]...)
	var full *aitriagedom.QueueFullError
	require.ErrorAs(t, err, &full)
	require.Equal(t, aitriagedom.QueueFullError{Person: true, Waiting: 60, Limit: 100}, *full)
	require.ErrorIs(t, err, shared.ErrConflict)
	require.Equal(t, "62", g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1`, g.tenant.String()))
	_, err = g.ask(a, aitriagedom.LaneChosen, f[62:102]...)
	require.NoError(t, err)
	// Joining what somebody else waits for counts as well.
	_, err = g.ask(b, aitriagedom.LanePress, f[102])
	require.NoError(t, err)
	_, err = g.ask(a, aitriagedom.LanePress, f[102])
	require.ErrorAs(t, err, &full)
	// Asking again for what they wait for already does not.
	_, err = g.ask(a, aitriagedom.LanePress, f[5])
	require.NoError(t, err)

	// The organization's limit: filled up without 1,000 findings.
	x := g.findings(2)
	g.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at)
		SELECT $1, $2, 'auto', 'pending', 3, $3, now() FROM generate_series(1, $4::int)`, g.tenant.String(), f[0].String(), g.conn, aitriagedom.MaxWaitingOrg-103)
	_, err = g.ask(b, aitriagedom.LanePress, x[0])
	require.ErrorAs(t, err, &full)
	require.False(t, full.Person)
	require.Equal(t, 1000, full.Waiting)
	run, err := g.q.AskAutomatic(g.ctx, g.tenant, x[1], g.conn, 0, shared.ID{}, "")
	require.NoError(t, err)
	require.True(t, run.IsZero())
	require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_triage_marks WHERE tenant_id = $1 AND finding_id = $2`, g.tenant.String(), x[1].String()))
}

// Two replicas take from one queue: each run once, in the order of the queue.
func TestAIQueue_TwoReplicasTakeEachRunOnce(t *testing.T) {
	g := newQueueRig(t)
	for range 5 {
		_, err := g.ask(g.person(), aitriagedom.LaneChosen, g.findings(8)...)
		require.NoError(t, err)
	}
	var mu sync.Mutex
	seen := map[shared.ID]int{}
	var wg sync.WaitGroup
	for range 4 {
		other := postgres.NewAIWorkQueue(&postgres.DB{DB: g.db})
		wg.Go(func() {
			for {
				got, err := other.Claim(g.ctx, g.conn, 3)
				if err != nil {
					t.Error(err)
					return
				}
				if len(got) == 0 {
					return
				}
				mu.Lock()
				for _, c := range got {
					seen[c.Run]++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	require.Len(t, seen, 40)
	for run, n := range seen {
		require.Equal(t, 1, n, run.String())
	}
}

// Turns are remembered between claims, and the shown place is the real one.
func TestAIQueue_TurnsAndPlaceInLine(t *testing.T) {
	g := newQueueRig(t)
	big, small := g.person(), g.person()
	fb := g.findings(6)
	_, err := g.ask(big, aitriagedom.LanePress, fb...)
	require.NoError(t, err)
	require.Len(t, g.claim(1), 1)
	fs := g.findings(1)[0]
	_, err = g.ask(small, aitriagedom.LanePress, fs)
	require.NoError(t, err)
	place := func(g *queueRig, f shared.ID) aitriagedom.Place {
		t.Helper()
		p, err := g.q.Place(g.ctx, g.tenant, f, 100)
		require.NoError(t, err)
		return p
	}
	require.Equal(t, aitriagedom.Place{}, place(g, fs))
	require.Equal(t, aitriagedom.Place{Ahead: 5}, place(g, fb[5]))

	// Another organization on the connection changes the rough part only.
	other := newQueueRig(t)
	other.conn = g.conn
	theirs := other.findings(4)
	_, err = other.ask(other.person(), aitriagedom.LanePress, theirs[:3]...)
	require.NoError(t, err)
	require.Equal(t, aitriagedom.Place{Others: 1}, place(g, fs))
	require.Equal(t, 5, place(g, fb[5]).Ahead)
	require.Equal(t, 2, place(other, theirs[2]).Ahead)
	_, err = other.q.AskAutomatic(other.ctx, other.tenant, theirs[3], g.conn, 0, shared.ID{}, "")
	require.NoError(t, err)
	require.Equal(t, aitriagedom.Place{Ahead: 3, Others: 6}, place(other, theirs[3]), "what waits in an earlier lane")
	putOff := func(until string) {
		g.exec(`UPDATE ai_triage_results SET due_at = now() + $3::interval WHERE tenant_id = $1 AND finding_id = $2`,
			g.tenant.String(), fb[4].String(), until)
	}
	putOff("1 hour")
	require.Equal(t, 6, place(other, theirs[3]).Others, "a run that is put off still goes first")
	putOff("0")
	// Counting stopped: the time takes the most that can wait, never less than what does.
	p, err := other.q.Place(other.ctx, other.tenant, theirs[3], 2)
	require.NoError(t, err)
	require.Equal(t, 2, p.Ahead)
	require.Equal(t, aitriagedom.MaxWaitingOrg+1, p.Others)
	other.setPaused(aitriagedom.PauseOrg(other.tenant), true)
	require.Equal(t, aitriagedom.Place{}, place(g, fs), "a paused organization takes no turn")
	other.setPaused(aitriagedom.PauseOrg(other.tenant), false)

	require.Equal(t, theirs[0], g.claim(1)[0].Finding, "the organization that was not served yet")
	require.Equal(t, fs, g.claim(1)[0].Finding)
	_, err = g.q.Place(g.ctx, g.tenant, fs, 100) // it runs
	require.ErrorIs(t, err, shared.ErrNotFound)
	// Another organization learns nothing about it.
	_, err = g.q.Place(g.ctx, other.tenant, fb[5], 100)
	require.ErrorIs(t, err, shared.ErrNotFound)
	// Not even with a run under the same finding id: only the own one counts.
	lone := g.findings(1)[0]
	g.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at)
		VALUES ($1, $2, 'manual', 'pending', 1, $3, now())`, other.tenant.String(), lone.String(), g.conn)
	_, err = g.q.Place(g.ctx, g.tenant, lone, 100)
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.q.Place(g.ctx, other.tenant, lone, 100)
	require.NoError(t, err)
}

// Not due yet: nothing is taken up, and nothing is lost.
func TestAIQueue_NotDue(t *testing.T) {
	g := newQueueRig(t)
	_, err := g.ask(g.person(), aitriagedom.LanePress, g.findings(1)...)
	require.NoError(t, err)
	require.Empty(t, g.claim(0))
	c := g.claim(5)
	require.Len(t, c, 1)
	require.NoError(t, g.q.PutBack(g.ctx, c[0], time.Hour, "provider_away", false))
	require.Empty(t, g.claim(5))
	g.exec(`UPDATE ai_triage_results SET due_at = now() WHERE id = $1`, c[0].Run.String())
	require.Len(t, g.claim(5), 1)
}

// A run whose worker died goes back, three times at most; what the dead worker
// still does no longer counts.
func TestAIQueue_DeadWorker(t *testing.T) {
	g := newQueueRig(t)
	_, err := g.ask(g.person(), aitriagedom.LanePress, g.findings(1)...)
	require.NoError(t, err)
	var old aitriagedom.ClaimedRun
	for i := range aitriagedom.MaxClaims {
		got := g.claim(5)
		require.Len(t, got, 1, "claim %d", i)
		if i > 0 {
			alive, err := g.q.Renew(g.ctx, old)
			require.NoError(t, err)
			require.False(t, alive)
			require.NoError(t, g.q.PutBack(g.ctx, old, 0, "", false))
			require.Equal(t, "processing 1 -", g.row(old.Run))
		}
		old = got[0]
		alive, err := g.q.Renew(g.ctx, old)
		require.NoError(t, err)
		require.True(t, alive)
		ended, back, err := g.q.ReturnDead(g.ctx) // it lives
		require.NoError(t, err)
		require.False(t, slices.ContainsFunc(append(ended, back...), func(c aitriagedom.ClaimedRun) bool { return c.Run == old.Run }))
		require.Equal(t, "processing 1 -", g.row(old.Run))
		g.exec(`UPDATE ai_triage_results SET claimed_until = now() - interval '1 second' WHERE id = $1`, old.Run.String())
		ended, back, err = g.q.ReturnDead(g.ctx)
		require.NoError(t, err)
		mine := func(c aitriagedom.ClaimedRun) bool { return c.Run == old.Run && c.Finding == old.Finding }
		require.Equal(t, i == aitriagedom.MaxClaims-1, slices.ContainsFunc(ended, mine))
		require.Equal(t, i < aitriagedom.MaxClaims-1, slices.ContainsFunc(back, mine))
	}
	require.Equal(t, "failed 1 stuck_timeout", g.row(old.Run))
	require.Empty(t, g.claim(5))
}

// A person takes their own request back while it waits; the run goes on for the
// others, and ends without anybody.
func TestAIQueue_Withdraw(t *testing.T) {
	g := newQueueRig(t)
	a, b, f := g.person(), g.person(), g.findings(3)
	run, err := g.ask(a, aitriagedom.LanePress, f[0])
	require.NoError(t, err)
	_, err = g.ask(b, aitriagedom.LaneChosen, f[0])
	require.NoError(t, err)
	require.ErrorIs(t, g.q.Withdraw(g.ctx, g.tenant, g.person(), f[0]), shared.ErrNotFound)
	require.ErrorIs(t, g.q.Withdraw(g.ctx, shared.NewID(), a, f[0]), shared.ErrNotFound)
	require.NoError(t, g.q.Withdraw(g.ctx, g.tenant, a, f[0]))
	require.Equal(t, "pending 2 -", g.row(run[0].Run))
	require.ErrorIs(t, g.q.Withdraw(g.ctx, g.tenant, a, f[0]), shared.ErrNotFound)
	require.NoError(t, g.q.Withdraw(g.ctx, g.tenant, b, f[0]))
	require.Equal(t, "failed 2 canceled", g.row(run[0].Run))

	// One automatic triage began goes on without the person who joined it.
	_, err = g.q.AskAutomatic(g.ctx, g.tenant, f[1], g.conn, time.Hour, shared.ID{}, "")
	require.NoError(t, err)
	auto, err := g.ask(a, aitriagedom.LanePress, f[1])
	require.NoError(t, err)
	require.Equal(t, "pending 1 -", g.row(auto[0].Run))
	require.NoError(t, g.q.Withdraw(g.ctx, g.tenant, a, f[1]))
	require.Equal(t, "pending 3 -", g.row(auto[0].Run))
	require.Len(t, g.claim(5), 1) // its delay ended when the person joined

	_, err = g.ask(a, aitriagedom.LanePress, f[2])
	require.NoError(t, err)
	require.Len(t, g.claim(5), 1)
	require.ErrorIs(t, g.q.Withdraw(g.ctx, g.tenant, a, f[2]), aitriagedom.ErrRunStarted)
}

// Two waiting rows of one finding from before the queue: the older one runs,
// and the person of the other gets its result.
func TestAIQueue_TwoRowsFromBefore(t *testing.T) {
	g := newQueueRig(t)
	a, b, f := g.person(), g.person(), g.findings(1)[0]
	ids := []shared.ID{shared.NewID(), shared.NewID()}
	for i, p := range []shared.ID{a, b} {
		g.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, requested_by, requested_at, status, lane, connection, due_at)
			VALUES ($1, $2, $3, 'manual', $4, now() - interval '1 minute' + make_interval(secs => $5), 'pending', 1, $6, now())`,
			ids[i].String(), g.tenant.String(), f.String(), p.String(), i, g.conn)
	}
	got := g.claim(5)
	require.Len(t, got, 1)
	require.Equal(t, ids[0], got[0].Run)
	require.Equal(t, "failed 1 joined_other_run", g.row(ids[1]))
	require.Equal(t, "1", g.one(`SELECT count(*) FROM ai_triage_waiters WHERE run_id = $1 AND user_id = $2`, ids[0].String(), b.String()))
}

// Work of another organization on the same connection is never handed out under
// a wrong name, and both take turns.
func TestAIQueue_TwoOrganizations(t *testing.T) {
	g, other := newQueueRig(t), newQueueRig(t)
	other.conn = g.conn
	_, err := g.ask(g.person(), aitriagedom.LanePress, g.findings(4)...)
	require.NoError(t, err)
	_, err = other.ask(other.person(), aitriagedom.LanePress, other.findings(2)...)
	require.NoError(t, err)
	var order []shared.ID
	for _, c := range g.claim(10) {
		order = append(order, c.Tenant)
		require.Equal(t, c.Tenant.String(), g.one(`SELECT tenant_id FROM findings WHERE id = $1`, c.Finding.String()))
	}
	require.Equal(t, []shared.ID{g.tenant, other.tenant, g.tenant, other.tenant, g.tenant, g.tenant}, order)
	require.False(t, errors.Is(err, shared.ErrNotFound))
}

// Automatic findings past the organization's limit are marked, and come back in
// the order of their severity, only as many as there is room for.
func TestAIQueue_Marks(t *testing.T) {
	g := newQueueRig(t)
	f := g.findings(4)
	for i, sev := range []string{"low", "critical", "medium", "critical"} {
		_, err := g.db.ExecContext(g.ctx, `UPDATE findings SET severity = $2 WHERE id = $1`, f[i].String(), sev)
		require.NoError(t, err)
	}
	_, err := g.db.ExecContext(g.ctx, `INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, lane, connection, due_at)
		SELECT gen_random_uuid(), $1, $2, 'auto', 'pending', 3, $3, now() + interval '1 hour' FROM generate_series(1, $4)`,
		g.tenant.String(), g.findings(1)[0].String(), g.conn, aitriagedom.MaxWaitingOrg)
	require.NoError(t, err)
	for _, x := range f {
		run, err := g.q.AskAutomatic(g.ctx, g.tenant, x, g.conn, 0, shared.ID{}, "")
		require.NoError(t, err)
		require.True(t, run.IsZero())
	}
	mine := func() (out []shared.ID) {
		all, err := g.q.Marked(g.ctx, 100000)
		require.NoError(t, err)
		for _, m := range all {
			if m.Tenant == g.tenant {
				out = append(out, m.Finding)
			}
		}
		return out
	}
	require.Empty(t, mine())
	_, err = g.db.ExecContext(g.ctx, `UPDATE ai_triage_results SET status = 'failed' WHERE id IN (SELECT id FROM ai_triage_results WHERE tenant_id = $1 LIMIT 3)`, g.tenant.String())
	require.NoError(t, err)
	require.Equal(t, []shared.ID{f[1], f[3], f[2]}, mine())
	run, err := g.q.AskAutomatic(g.ctx, g.tenant, f[1], g.conn, 0, shared.ID{}, "")
	require.NoError(t, err)
	require.False(t, run.IsZero())
	require.NoError(t, g.q.Unmark(g.ctx, g.tenant, f[3]))
	require.Equal(t, []shared.ID{f[2], f[0]}, mine())
	fig, err := g.q.Figures(g.ctx, g.conn, g.tenant)
	require.NoError(t, err)
	require.Equal(t, 2, fig.Marked)
}

// A model may take long, and a second question follows. The recovery of stuck
// runs leaves a run alone while its worker holds it.
func TestAIQueue_ALongRunIsNotStuck(t *testing.T) {
	g := newQueueRig(t)
	_, err := g.ask(g.person(), aitriagedom.LanePress, g.findings(2)...)
	require.NoError(t, err)
	runs := g.claim(2)
	require.Len(t, runs, 2)
	g.exec(`UPDATE ai_triage_results SET started_at = now() - interval '40 minutes' WHERE tenant_id = $1`, g.tenant.String())
	g.exec(`UPDATE ai_triage_results SET claimed_until = now() - interval '20 minutes' WHERE id = $1`, runs[1].Run.String())
	stuck, err := postgres.NewAITriageRepository(&postgres.DB{DB: g.db}).FindStuckJobs(g.ctx, 15*time.Minute, 100000)
	require.NoError(t, err)
	var mine []shared.ID
	for _, r := range stuck {
		if r.TenantID() == g.tenant {
			mine = append(mine, r.ID())
		}
	}
	require.Equal(t, []shared.ID{runs[1].Run}, mine, "only the one nobody holds")
}

// Nobody sees the findings of an asset that is out of scope, so automatic
// triage does not ask about them. Their marks stay, leave the room to the
// others, and count again when the asset is back.
func TestAIQueue_MarksOfHiddenFindingsWait(t *testing.T) {
	g := newQueueRig(t)
	scopes := postgres.NewScopeEffectsRepository(&postgres.DB{DB: g.db})
	setStatus := func(status string) {
		g.exec(`UPDATE assets SET status = $3 WHERE tenant_id = $1 AND id = $2`, g.tenant.String(), g.assetB.String(), status)
		_, err := scopes.SyncAssetFlags(g.ctx, g.tenant, 1000, true)
		require.NoError(t, err)
		_, more, err := scopes.SyncFlagCopies(g.ctx, g.tenant, 1000, 10)
		require.NoError(t, err)
		require.False(t, more)
	}
	// The hidden ones are worse, and there is room for two.
	hidden := []shared.ID{g.findingIn(g.tenant, g.assetB, "new", "critical", nil), g.findingIn(g.tenant, g.assetB, "new", "critical", nil)}
	shown := g.finding(g.assetA, "new", nil)
	for _, f := range append([]shared.ID{shown}, hidden...) {
		g.exec(`INSERT INTO ai_triage_marks (tenant_id, finding_id) VALUES ($1, $2)`, g.tenant.String(), f.String())
	}
	g.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, lane, connection, due_at)
		SELECT gen_random_uuid(), $1, $2, 'auto', 'pending', 3, $3, now() + interval '1 hour' FROM generate_series(1, $4)`,
		g.tenant.String(), g.findings(1)[0].String(), g.conn, aitriagedom.MaxWaitingOrg-2)
	mine := func() (out []shared.ID) {
		all, err := g.q.Marked(g.ctx, 100000)
		require.NoError(t, err)
		for _, m := range all {
			if m.Tenant == g.tenant {
				out = append(out, m.Finding)
			}
		}
		return out
	}
	require.ElementsMatch(t, hidden, mine(), "in scope: the worst first")

	setStatus("archived")
	require.Equal(t, []shared.ID{shown}, mine())
	require.Equal(t, "3", g.one(`SELECT count(*)::text FROM ai_triage_marks WHERE tenant_id = $1`, g.tenant.String()), "no mark is lost")

	setStatus("active")
	require.ElementsMatch(t, hidden, mine())
}

// A new finding on an asset that is out of scope gets a mark and no question,
// also when there is room. It is asked when the asset is back.
func TestAIQueue_ANewHiddenFindingIsMarked(t *testing.T) {
	g := newQueueRig(t)
	hidden, shown := g.finding(g.assetB, "new", nil), g.finding(g.assetA, "new", nil)
	flag := func(on bool) {
		g.exec(`UPDATE findings SET asset_out_of_scope = $3 WHERE tenant_id = $1 AND id = $2`, g.tenant.String(), hidden.String(), on)
	}
	auto := func(f shared.ID) bool {
		run, err := g.q.AskAutomatic(g.ctx, g.tenant, f, g.conn, 0, shared.ID{}, "")
		require.NoError(t, err)
		return !run.IsZero()
	}
	marks := func() string {
		return g.one(`SELECT count(*)::text FROM ai_triage_marks WHERE tenant_id = $1`, g.tenant.String())
	}
	flag(true)
	require.True(t, auto(shown))
	require.False(t, auto(hidden))
	require.False(t, auto(hidden), "asked twice: still one mark")
	require.Equal(t, "1", marks())
	require.Equal(t, "0", g.one(`SELECT count(*)::text FROM ai_triage_results WHERE finding_id = $1`, hidden.String()))
	flag(false)
	require.True(t, auto(hidden))
	require.Equal(t, "0", marks())
}

// Everything of one person at once: what others wait for goes on for them, and
// what has started is left.
func TestAIQueue_WithdrawAllAndCancel(t *testing.T) {
	g := newQueueRig(t)
	a, b, f := g.person(), g.person(), g.findings(4)
	runs, err := g.ask(a, aitriagedom.LaneChosen, f[:3]...)
	require.NoError(t, err)
	started := g.claim(1)[0]
	require.Equal(t, f[0], started.Finding)
	_, err = g.ask(b, aitriagedom.LanePress, f[1])
	require.NoError(t, err)
	n, err := g.q.WithdrawAll(g.ctx, g.tenant, a)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, "processing 2 -", g.row(runs[0].Run))
	require.Equal(t, "pending 1 -", g.row(runs[1].Run))
	require.Equal(t, "failed 2 canceled", g.row(runs[2].Run))
	n, err = g.q.WithdrawAll(g.ctx, g.tenant, a)
	require.NoError(t, err)
	require.Zero(t, n)

	require.ErrorIs(t, g.q.Cancel(g.ctx, g.tenant, f[0]), aitriagedom.ErrRunStarted)
	require.ErrorIs(t, g.q.Cancel(g.ctx, g.tenant, f[3]), shared.ErrNotFound)
	require.ErrorIs(t, g.q.Cancel(g.ctx, shared.NewID(), f[1]), shared.ErrNotFound, "another organization's")
	require.NoError(t, g.q.Cancel(g.ctx, g.tenant, f[1]))
	require.Equal(t, "failed 1 canceled", g.row(runs[1].Run))
}

// While the connection or the organization is paused nothing is claimed; what
// waits says why.
func TestAIQueue_Pause(t *testing.T) {
	g := newQueueRig(t)
	a, f := g.person(), g.findings(1)[0]
	_, err := g.ask(a, aitriagedom.LanePress, f)
	require.NoError(t, err)
	for _, scope := range []string{g.conn, aitriagedom.PauseOrg(g.tenant)} {
		changed, err := g.q.SetPaused(g.ctx, scope, g.tenant, a, true)
		require.NoError(t, err)
		require.True(t, changed)
		changed, err = g.q.SetPaused(g.ctx, scope, g.tenant, a, true)
		require.NoError(t, err)
		require.False(t, changed)
		require.Empty(t, g.claim(5))
		all, err := g.q.Connections(g.ctx)
		require.NoError(t, err)
		require.False(t, slices.ContainsFunc(all, func(c aitriagedom.QueuedConnection) bool { return c.Connection == g.conn }))
		s, err := g.q.State(g.ctx, g.tenant, a, f)
		require.NoError(t, err)
		require.Equal(t, aitriagedom.WaitPaused, s.Reason)
		at, err := g.q.PausedSince(g.ctx, "something", scope)
		require.NoError(t, err)
		require.NotNil(t, at)
		_, err = g.q.SetPaused(g.ctx, scope, g.tenant, a, false)
		require.NoError(t, err)
	}
	other := newQueueRig(t)
	changed, err := g.q.SetPaused(g.ctx, aitriagedom.PauseOrg(other.tenant), other.tenant, other.person(), true)
	require.NoError(t, err)
	require.True(t, changed)
	p, err := g.q.Place(g.ctx, g.tenant, f, 100)
	require.NoError(t, err)
	require.Zero(t, p)
	require.Len(t, g.claim(5), 1, "another organization's pause")
}

// What a person sees: whether they wait for it, and how long answers take once
// five are known. Nobody of another organization sees anything.
func TestAIQueue_State(t *testing.T) {
	g := newQueueRig(t)
	a, b, f := g.person(), g.person(), g.findings(7)
	for i, x := range f[:5] {
		_, err := g.ask(a, aitriagedom.LanePress, x)
		require.NoError(t, err)
		c := g.claim(1)[0]
		s, err := g.q.State(g.ctx, g.tenant, a, x)
		require.NoError(t, err)
		require.True(t, s.Running && s.Mine)
		require.Zero(t, s.Typical, "after %d answers", i)
		_, err = g.db.ExecContext(g.ctx, `UPDATE ai_triage_results SET status = 'completed', completed_at = started_at + interval '20 seconds' WHERE id = $1`, c.Run.String())
		require.NoError(t, err)
	}
	_, err := g.ask(a, aitriagedom.LanePress, f[5])
	require.NoError(t, err)
	s, err := g.q.State(g.ctx, g.tenant, b, f[5])
	require.NoError(t, err)
	require.False(t, s.Mine || s.Running)
	require.Equal(t, 20*time.Second, s.Typical.Round(time.Second))
	require.Equal(t, g.conn, s.Connection)
	_, err = g.q.State(g.ctx, shared.NewID(), a, f[5])
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, err = g.q.State(g.ctx, g.tenant, a, f[6])
	require.ErrorIs(t, err, shared.ErrNotFound)

	fig, err := g.q.Figures(g.ctx, g.conn, g.tenant)
	require.NoError(t, err)
	require.Len(t, fig.Lanes, 1)
	require.Equal(t, 1, fig.Lanes[0].Waiting)
	require.NotNil(t, fig.Lanes[0].Oldest)
	fig, err = g.q.Figures(g.ctx, g.conn, shared.NewID())
	require.NoError(t, err)
	require.Empty(t, fig.Lanes)
}

// A question of a check is asked for its starter: it is not an automatic run,
// which would go on without anybody. What the checks have waiting takes no room
// from automatic triage.
func TestAIQueue_ACheckIsAskedForAPerson(t *testing.T) {
	g := newQueueRig(t)
	starter, f := g.person(), g.findings(2)
	_, err := g.ask(starter, aitriagedom.LaneCheck, f[0])
	require.NoError(t, err)
	got := g.claim(1)
	require.Len(t, got, 1)
	require.True(t, got[0].Check)
	require.False(t, got[0].Automatic)

	g.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, lane, connection, due_at)
		SELECT gen_random_uuid(), $1, $2, 'bulk', 'pending', 4, $3, now() + interval '1 hour' FROM generate_series(1, $4)`,
		g.tenant.String(), f[0].String(), g.conn, aitriagedom.MaxWaitingOrg)
	g.exec(`INSERT INTO ai_triage_marks (tenant_id, finding_id) VALUES ($1, $2)`, g.tenant.String(), f[1].String())
	all, err := g.q.Marked(g.ctx, 100000)
	require.NoError(t, err)
	require.Contains(t, all, aitriagedom.MarkedFinding{Tenant: g.tenant, Finding: f[1]})
}

// "Take back everything I asked for" does not take away the questions of a
// check: a check has its own stop.
func TestAIQueue_WithdrawAllLeavesTheCheck(t *testing.T) {
	g := newQueueRig(t)
	p, f := g.person(), g.findings(2)
	pressed, err := g.ask(p, aitriagedom.LanePress, f[0])
	require.NoError(t, err)
	checked, err := g.ask(p, aitriagedom.LaneCheck, f[1])
	require.NoError(t, err)
	n, err := g.q.WithdrawAll(g.ctx, g.tenant, p)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, "failed 1 canceled", g.row(pressed[0].Run))
	require.Equal(t, "pending 4 -", g.row(checked[0].Run))
}

// docs/specs/automation-ai-step.md R1 to R3: a run an automation asked for names
// its person and cause, also after it waited as a mark; automatic triage has none.
func TestAIQueue_AutomaticRunsNameTheirPerson(t *testing.T) {
	g := newQueueRig(t)
	owner, f := g.person(), g.findings(3)
	const cause = `{"automation_cause": {"chain_depth": 1}}`
	automation, err := g.q.AskAutomatic(g.ctx, g.tenant, f[0], g.conn, 0, owner, cause)
	require.NoError(t, err)
	automatic, err := g.q.AskAutomatic(g.ctx, g.tenant, f[1], g.conn, 0, shared.ID{}, "")
	require.NoError(t, err)
	type asked struct {
		by    shared.ID
		cause string
	}
	got := map[shared.ID]asked{}
	for _, c := range g.claim(5) {
		require.True(t, c.Automatic)
		got[c.Run] = asked{c.Responsible, c.Cause}
	}
	require.Equal(t, map[shared.ID]asked{automation: {owner, cause}, automatic: {}}, got)

	_, err = g.db.ExecContext(g.ctx, `UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, f[2].String())
	require.NoError(t, err)
	marked, err := g.q.AskAutomatic(g.ctx, g.tenant, f[2], g.conn, 0, owner, cause)
	require.NoError(t, err)
	require.True(t, marked.IsZero())
	_, err = g.db.ExecContext(g.ctx, `UPDATE findings SET asset_out_of_scope = false WHERE id = $1`, f[2].String())
	require.NoError(t, err)
	all, err := g.q.Marked(g.ctx, 100000)
	require.NoError(t, err)
	require.Contains(t, all, aitriagedom.MarkedFinding{Tenant: g.tenant, Finding: f[2], Responsible: owner, Cause: cause})
}

// R3: automations ask about one finding three times a day, however the runs
// ended. Automatic triage, a person, another finding and another day are free.
func TestAIQueue_AutomationsAskThreeTimesADay(t *testing.T) {
	g := newQueueRig(t)
	one, two, f := g.person(), g.person(), g.findings(2)
	end := func(status string) {
		t.Helper()
		_, err := g.db.ExecContext(g.ctx, `UPDATE ai_triage_results SET status = $2, completed_at = now() WHERE finding_id = $1 AND status = 'pending'`, f[0].String(), status)
		require.NoError(t, err)
	}
	ask := func(finding, by shared.ID) error {
		_, err := g.q.AskAutomatic(g.ctx, g.tenant, finding, g.conn, 0, by, "")
		return err
	}
	for i, status := range []string{"completed", "failed", "failed"} {
		require.NoError(t, ask(f[0], []shared.ID{one, two, one}[i]))
		require.NoError(t, ask(f[0], one), "one that waits is joined and not counted")
		end(status)
	}
	require.ErrorIs(t, ask(f[0], two), aitriagedom.ErrAutomationLimit)
	require.NoError(t, ask(f[1], two))
	require.NoError(t, ask(f[0], shared.ID{}))
	end("completed")
	_, err := g.ask(one, aitriagedom.LanePress, f[0])
	require.NoError(t, err)
	end("completed")
	_, err = g.db.ExecContext(g.ctx, `UPDATE ai_triage_results SET requested_at = requested_at - interval '1 day' WHERE finding_id = $1`, f[0].String())
	require.NoError(t, err)
	require.NoError(t, ask(f[0], two))
}

// What is held because nobody of its people can use AI: giving AI wakes all of
// the organization's, and nobody else's. A person who joins one wakes it too, in
// the same lane as well.
func TestAIQueue_HeldForAIAccess(t *testing.T) {
	g, other := newQueueRig(t), newQueueRig(t)
	a, b, f := g.person(), g.person(), g.findings(2)
	mine, err := g.ask(a, aitriagedom.LanePress, f...)
	require.NoError(t, err)
	theirs, err := other.ask(other.person(), aitriagedom.LanePress, other.findings(1)[0])
	require.NoError(t, err)
	hold := func(r *queueRig, n int) {
		got := r.claim(5)
		require.Len(t, got, n)
		for _, c := range got {
			require.NoError(t, r.q.PutBack(r.ctx, c, time.Hour, aitriagedom.WaitNoAIAccess, false))
		}
		require.Empty(t, r.claim(5))
	}
	hold(g, 2)
	hold(other, 1)

	joined, err := g.ask(b, aitriagedom.LanePress, f[0])
	require.NoError(t, err)
	require.True(t, joined[0].Joined)
	require.Equal(t, "-", g.one(`SELECT COALESCE(wait_reason, '-') FROM ai_triage_results WHERE id = $1`, joined[0].Run.String()))
	hold(g, 1)

	require.NoError(t, g.q.WakeHeld(g.ctx, g.tenant, aitriagedom.WaitNoAIAccess))
	require.Len(t, g.claim(5), len(mine))
	require.Empty(t, other.claim(5))
	require.Equal(t, "no_ai_access", other.one(`SELECT wait_reason FROM ai_triage_results WHERE id = $1`, theirs[0].Run.String()))
}
