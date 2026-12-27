package integration

// Two organizations on one model connection: what one of them stops, takes
// back, fills or is given leaves what the other waits for and runs as it is
// (docs/specs/ai-work-queue.md, "Permissions and isolation").

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// sharedRigs are two organizations on one connection. The second has a run that
// runs and three that wait, in every lane, and one finding marked.
func sharedRigs(t *testing.T) (g, other *queueRig, person shared.ID) {
	g, other = newQueueRig(t), newQueueRig(t)
	other.conn = g.conn
	person = other.person()
	f := other.findings(5)
	_, err := other.ask(person, aitriagedom.LanePress, f[0])
	require.NoError(t, err)
	require.Len(t, other.claim(1), 1)
	_, err = other.ask(person, aitriagedom.LanePress, f[1])
	require.NoError(t, err)
	_, err = other.ask(person, aitriagedom.LaneChosen, f[2])
	require.NoError(t, err)
	_, err = other.q.AskAutomatic(other.ctx, other.tenant, f[3], other.conn, 0, shared.ID{}, "")
	require.NoError(t, err)
	other.exec(`INSERT INTO ai_triage_marks (tenant_id, finding_id) VALUES ($1, $2)`, other.tenant.String(), f[4].String())
	return g, other, person
}

// work is every stored fact of the organization's runs, who waits for them, its
// marks and its pause.
func (g *queueRig) work() string {
	g.t.Helper()
	return g.one(`SELECT concat_ws(E'\n',
		(SELECT string_agg(to_jsonb(r)::text, E'\n' ORDER BY r.id) FROM ai_triage_results r WHERE r.tenant_id = $1),
		(SELECT string_agg(to_jsonb(w)::text, E'\n' ORDER BY w.run_id, w.user_id) FROM ai_triage_waiters w WHERE w.tenant_id = $1),
		(SELECT string_agg(to_jsonb(m)::text, E'\n' ORDER BY m.finding_id) FROM ai_triage_marks m WHERE m.tenant_id = $1),
		(SELECT string_agg(to_jsonb(p)::text, E'\n' ORDER BY p.scope) FROM ai_queue_pauses p WHERE p.tenant_id = $1))`, g.tenant.String())
}

func (g *queueRig) setPaused(scope string, on bool) {
	g.t.Helper()
	changed, err := g.q.SetPaused(g.ctx, scope, g.tenant, g.admin, on)
	require.NoError(g.t, err)
	require.True(g.t, changed)
}

func tenantsOf(runs []aitriagedom.ClaimedRun) (out []shared.ID) {
	for _, r := range runs {
		out = append(out, r.Tenant)
	}
	return out
}

// Each control of one organization, while a person belongs to both.
func TestAIQueue_AControlStaysInItsOrganization(t *testing.T) {
	for name, use := range map[string]func(t *testing.T, g, other *queueRig, person shared.ID){
		"pause and continue": func(_ *testing.T, g, _ *queueRig, _ shared.ID) {
			g.setPaused(aitriagedom.PauseOrg(g.tenant), true)
			g.setPaused(aitriagedom.PauseOrg(g.tenant), false)
		},
		"pause": func(t *testing.T, g, other *queueRig, person shared.ID) {
			f := g.findings(1)[0]
			_, err := g.ask(person, aitriagedom.LanePress, f)
			require.NoError(t, err)
			g.setPaused(aitriagedom.PauseOrg(g.tenant), true)
			s, err := g.q.State(g.ctx, g.tenant, person, f)
			require.NoError(t, err)
			require.Equal(t, aitriagedom.WaitPaused, s.Reason)
			theirs := shared.MustIDFromString(other.one(`SELECT finding_id FROM ai_triage_results WHERE tenant_id = $1 AND status = 'pending' AND lane = 1`, other.tenant.String()))
			s, err = other.q.State(other.ctx, other.tenant, person, theirs)
			require.NoError(t, err)
			require.Empty(t, s.Reason)
		},
		"cancel one, for everybody": func(t *testing.T, g, _ *queueRig, person shared.ID) {
			f := g.findings(1)[0]
			_, err := g.ask(person, aitriagedom.LanePress, f)
			require.NoError(t, err)
			require.NoError(t, g.q.Cancel(g.ctx, g.tenant, f))
		},
		"take one back": func(t *testing.T, g, _ *queueRig, person shared.ID) {
			f := g.findings(1)[0]
			_, err := g.ask(person, aitriagedom.LanePress, f)
			require.NoError(t, err)
			require.NoError(t, g.q.Withdraw(g.ctx, g.tenant, person, f))
		},
		"take everything back": func(t *testing.T, g, _ *queueRig, person shared.ID) {
			_, err := g.ask(person, aitriagedom.LaneChosen, g.findings(2)...)
			require.NoError(t, err)
			n, err := g.q.WithdrawAll(g.ctx, g.tenant, person)
			require.NoError(t, err)
			require.Equal(t, 2, n)
		},
		"another organization's finding": func(t *testing.T, g, other *queueRig, person shared.ID) {
			f := shared.MustIDFromString(other.one(`SELECT finding_id FROM ai_triage_results WHERE tenant_id = $1 AND status = 'pending' AND lane = 1`, other.tenant.String()))
			require.ErrorIs(t, g.q.Cancel(g.ctx, g.tenant, f), shared.ErrNotFound)
			require.ErrorIs(t, g.q.Withdraw(g.ctx, g.tenant, person, f), shared.ErrNotFound)
			require.NoError(t, g.q.Unmark(g.ctx, g.tenant, f))
		},
	} {
		t.Run(name, func(t *testing.T) {
			g, other, person := sharedRigs(t)
			before := other.work()
			use(t, g, other, person)
			require.Equal(t, before, other.work())
			// And the other's work goes on, all of it, and only its own.
			require.Equal(t, []shared.ID{other.tenant, other.tenant, other.tenant}, tenantsOf(other.claim(5)))
		})
	}
}

// A full organization, and a person with all their room used there, take nothing
// from another organization, also not from the same person in it.
func TestAIQueue_LimitsCountOneOrganization(t *testing.T) {
	g, other, person := sharedRigs(t)
	f := g.findings(2)
	before := other.work()
	for lane, n := range map[aitriagedom.Lane]int{aitriagedom.LaneChosen: aitriagedom.MaxWaitingPerson, aitriagedom.LaneAutomatic: aitriagedom.MaxWaitingOrg - aitriagedom.MaxWaitingPerson} {
		g.exec(`WITH r AS (INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at, requested_by)
				SELECT $1::uuid, $2::uuid, 'auto', 'pending', $3::smallint, $4::text, now(), CASE WHEN $3::smallint = 2 THEN $5::uuid END FROM generate_series(1, $6::int) RETURNING id, tenant_id, requested_by, lane)
			INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane) SELECT id, tenant_id, requested_by, lane FROM r WHERE requested_by IS NOT NULL`,
			g.tenant.String(), f[0].String(), int(lane), g.conn, person.String(), n)
	}
	var full *aitriagedom.QueueFullError
	_, err := g.ask(person, aitriagedom.LanePress, f[1])
	require.ErrorAs(t, err, &full)
	require.True(t, full.Person)
	_, err = g.ask(g.person(), aitriagedom.LanePress, f[1])
	require.ErrorAs(t, err, &full)
	require.False(t, full.Person)
	require.Equal(t, before, other.work())

	_, err = other.ask(person, aitriagedom.LanePress, other.findings(1)...)
	require.NoError(t, err)
	run, err := other.q.AskAutomatic(other.ctx, other.tenant, other.findings(1)[0], other.conn, 0, shared.ID{}, "")
	require.NoError(t, err)
	require.False(t, run.IsZero())
	// Room for marked findings is counted for each organization too.
	marked, err := g.q.Marked(g.ctx, 100000)
	require.NoError(t, err)
	n := 0
	for _, m := range marked {
		require.NotEqual(t, g.tenant, m.Tenant)
		if m.Tenant == other.tenant {
			n++
		}
	}
	require.Equal(t, 1, n)
}

// However much one organization has waiting, the other gets every second place.
func TestAIQueue_AnOrganizationWithMuchWaitingDoesNotGoFirst(t *testing.T) {
	g, other := newQueueRig(t), newQueueRig(t)
	other.conn = g.conn
	for range 4 { // four people, one after the other, long before
		_, err := g.ask(g.person(), aitriagedom.LanePress, g.findings(10)...)
		require.NoError(t, err)
	}
	require.Len(t, g.claim(3), 3)
	_, err := other.ask(other.person(), aitriagedom.LanePress, other.findings(3)...)
	require.NoError(t, err)
	var got []shared.ID
	for range 6 {
		got = append(got, tenantsOf(g.claim(1))...)
	}
	require.Equal(t, []shared.ID{other.tenant, g.tenant, other.tenant, g.tenant, other.tenant, g.tenant}, got)
}

// A claim reads its candidates and then waits for its turn at the connection.
// What was stopped or taken back while it waited is not claimed.
func TestAIQueue_ChangedWhileAClaimWaits(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(g *queueRig, f shared.ID)
		// others: the other organization's run is claimed all the same.
		others bool
	}{
		"nothing changed":         {change: func(*queueRig, shared.ID) {}, others: false},
		"canceled":                {change: func(g *queueRig, f shared.ID) { require.NoError(g.t, g.q.Cancel(g.ctx, g.tenant, f)) }, others: true},
		"the organization paused": {change: func(g *queueRig, _ shared.ID) { g.setPaused(aitriagedom.PauseOrg(g.tenant), true) }, others: true},
		"put off": {change: func(g *queueRig, f shared.ID) {
			g.exec(`UPDATE ai_triage_results SET due_at = now() + interval '1 hour' WHERE finding_id = $1`, f.String())
		}, others: true},
		"the connection was paused": {change: func(g *queueRig, _ shared.ID) { g.setPaused(g.conn, true) }},
	} {
		t.Run(name, func(t *testing.T) {
			g, other := newQueueRig(t), newQueueRig(t)
			other.conn = g.conn
			f := g.findings(1)[0]
			_, err := g.ask(g.person(), aitriagedom.LanePress, f) // the older one: first in line
			require.NoError(t, err)
			_, err = other.ask(other.person(), aitriagedom.LanePress, other.findings(1)...)
			require.NoError(t, err)

			g.exec(`INSERT INTO ai_queue_connections (connection) VALUES ($1) ON CONFLICT DO NOTHING`, g.conn)
			hold, err := g.db.BeginTx(g.ctx, nil)
			require.NoError(t, err)
			defer func() { _ = hold.Rollback() }()
			_, err = hold.ExecContext(g.ctx, `SELECT 1 FROM ai_queue_connections WHERE connection = $1 FOR UPDATE`, g.conn)
			require.NoError(t, err)
			type answer struct {
				runs []aitriagedom.ClaimedRun
				err  error
			}
			got := make(chan answer, 1)
			go func() {
				runs, err := g.q.Claim(g.ctx, g.conn, 1)
				got <- answer{runs, err}
			}()
			require.Eventually(t, func() bool {
				var n int
				err := g.db.QueryRowContext(g.ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE '%ai_queue_connections%FOR UPDATE%'`).Scan(&n)
				return err == nil && n > 0
			}, 10*time.Second, 10*time.Millisecond, "the claim waits for the connection")
			tc.change(g, f)
			require.NoError(t, hold.Commit())
			a := <-got
			require.NoError(t, a.err)
			switch {
			case name == "nothing changed":
				require.Equal(t, []shared.ID{g.tenant}, tenantsOf(a.runs))
			case tc.others:
				require.Equal(t, []shared.ID{other.tenant}, tenantsOf(a.runs))
			default:
				require.Empty(t, a.runs)
			}
			if name == "nothing changed" {
				return
			}
			require.Equal(t, "0", g.one(`SELECT count(*) FROM ai_triage_results WHERE tenant_id = $1 AND claims > 0`, g.tenant.String()))
		})
	}
}
