package postgres

// Ending work beside an agent that shows a sign of life in the same moment
// (docs/specs/agent-work.md): whoever ends work for its silence looks at the row
// again once it holds it.

import (
	"context"
	"database/sql"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const racePieces = 400

type aiAgentWorkRaceRig struct {
	t                      *testing.T
	db                     *sql.DB
	repo                   *AIAgentWorkRepository
	tenant, person, client string
}

func newAIAgentWorkRaceRig(t *testing.T) *aiAgentWorkRaceRig {
	t.Helper()
	db := testdb.PrivateDatabase(t, "agentrace", "../../../migrations")
	r := &aiAgentWorkRaceRig{t: t, db: db, repo: NewAIAgentWorkRepository(&DB{DB: db}),
		tenant: shared.NewID().String(), person: shared.NewID().String(), client: shared.NewID().String()}
	asset := shared.NewID().String()
	r.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'race', $1::text)`, r.tenant)
	r.exec(`INSERT INTO users (id, email, name) VALUES ($1::uuid, $1::text || '@example.com', 'p')`, r.person)
	r.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, r.person, r.tenant)
	r.exec(`INSERT INTO mcp_oauth_clients (id, client_id, kind, tenant_id, name, redirect_uris) VALUES ($1::uuid, $1::text, 'organization', $2, 'x', '{http://127.0.0.1/cb}')`, r.client, r.tenant)
	r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality) VALUES ($1, $2, 'race.example.com', 'domain', 'public', 'high')`, asset, r.tenant)
	r.exec(`INSERT INTO findings (tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
		SELECT $1, $2, 'dast', 'race', 'm', 'high', 'race-' || i, 'new' FROM generate_series(1, $3::int) i`, r.tenant, asset, racePieces)
	r.exec(`WITH runs AS (
			INSERT INTO ai_runs (tenant_id, use_case, kind, subject_type, subject_id, executor, status)
			SELECT tenant_id, 'triage', 'handoff_check.v1', 'finding', id, 'external', 'queued' FROM findings WHERE tenant_id = $1 RETURNING id, tenant_id, subject_id)
		INSERT INTO ai_run_handoffs (run_id, tenant_id, person_id, client_ref, ai_agent_name, finding_id, kind, batch_id)
		SELECT id, tenant_id, $2, $3, 'x', subject_id, 'check', gen_random_uuid() FROM runs`, r.tenant, r.person, r.client)
	return r
}

func (r *aiAgentWorkRaceRig) exec(q string, args ...any) {
	r.t.Helper()
	if _, err := r.db.ExecContext(context.Background(), q, args...); err != nil {
		r.t.Fatalf("%v\n%s", err, q)
	}
}

func (r *aiAgentWorkRaceRig) count(q string) (n int) {
	r.t.Helper()
	if err := r.db.QueryRowContext(context.Background(), q).Scan(&n); err != nil {
		r.t.Fatalf("%v\n%s", err, q)
	}
	return n
}

// old makes every piece open again, given days ago and without a sign since.
func (r *aiAgentWorkRaceRig) old(days int) {
	r.t.Helper()
	r.exec(`UPDATE ai_runs SET status = 'queued', error_code = NULL, completed_at = NULL, created_at = now() - make_interval(days => $1)`, days)
	r.exec(`UPDATE ai_run_handoffs SET open = true, stop_reason = NULL, replaced_by = NULL, tell_giver = false, last_seen_at = NULL`)
}

// seen is each agent showing a sign of life on work that is still open.
func (r *aiAgentWorkRaceRig) seen() {
	if _, err := r.db.ExecContext(context.Background(), `UPDATE ai_run_handoffs SET last_seen_at = now() WHERE open`); err != nil {
		r.t.Error(err)
	}
}

func TestAIAgentWorkRace_TheSweepAgainstASignOfLife(t *testing.T) {
	r := newAIAgentWorkRaceRig(t)
	for range 40 {
		r.old(8)
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := r.repo.EndOverdue(context.Background()); err != nil {
				t.Error(err)
			}
		})
		wg.Go(r.seen)
		wg.Wait()
		if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE NOT open AND last_seen_at IS NOT NULL`); n != 0 {
			t.Fatalf("%d pieces ended for no answer after their agent showed up", n)
		}
	}
}

func TestAIAgentWorkRace_MakingRoomAgainstASignOfLife(t *testing.T) {
	r := newAIAgentWorkRaceRig(t)
	r.old(1)
	var ids, by []string
	rows, err := r.db.QueryContext(t.Context(), `SELECT run_id::text FROM ai_run_handoffs ORDER BY run_id LIMIT 2`)
	if err != nil {
		t.Fatal(err)
	}
	if ids, err = scanStrings(rows); err != nil {
		t.Fatal(err)
	}
	for range ids {
		by = append(by, shared.NewID().String())
	}
	// Both were silent when somebody looked; one has shown up since.
	r.exec(`UPDATE ai_run_handoffs SET last_seen_at = now() WHERE run_id = $1`, ids[0])
	tx, err := r.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	freed, err := replaceSilentWork(t.Context(), tx, shared.MustIDFromString(r.tenant), ids, by)
	if err != nil || freed[ids[0]] || !freed[ids[1]] {
		t.Errorf("made room: %v, %v; want only %s", freed, err, ids[1])
	}
}

// Writing an entry and sending a notice take a second connection. While the sweep
// waits for one, nobody who has one may wait for a row of the sweep. The sweep
// of another server sends nothing meanwhile.
func TestAIAgentWorkRace_TheSweepHoldsNoWorkWhileItWrites(t *testing.T) {
	r := newAIAgentWorkRaceRig(t)
	r.exec(`UPDATE ai_run_handoffs SET open = false, stop_reason = 'given_to_other', audit_due = true, tell_giver = true`)
	r.exec(`UPDATE ai_runs SET status = 'canceled', completed_at = now()`)
	free := func(what string) {
		t.Helper()
		if _, err := r.db.ExecContext(t.Context(), `SELECT 1 FROM ai_run_handoffs FOR UPDATE NOWAIT`); err != nil {
			t.Errorf("%s: the work is held: %v", what, err)
		}
	}
	entries, notices := 0, 0
	if err := r.repo.WriteEnded(t.Context(), func(aiagentwork.Ended) error {
		if entries++; entries == 1 {
			free("an entry")
			if err := r.repo.WriteEnded(t.Context(), func(aiagentwork.Ended) error { entries++; return nil }); err != nil {
				t.Error(err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if entries != racePieces {
		t.Errorf("%d entries about %d ends", entries, racePieces)
	}
	if err := r.repo.TellGivers(t.Context(), func(aiagentwork.Told) error {
		if notices++; notices == 1 {
			free("a notice")
			if err := r.repo.TellGivers(t.Context(), func(aiagentwork.Told) error { notices++; return nil }); err != nil {
				t.Error(err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if notices != 1 {
		t.Errorf("%d notices, want 1", notices)
	}
	if n := r.count(`SELECT count(*) FROM ai_run_handoffs WHERE audit_due OR tell_giver`); n != 0 {
		t.Errorf("%d pieces are still marked", n)
	}
}

// When the time of a sweep is over, what it wrote is marked and the rest waits
// for the next one: nothing is written twice.
func TestAIAgentWorkRace_TheTimeOfTheSweepIsOver(t *testing.T) {
	r := newAIAgentWorkRaceRig(t)
	r.exec(`WITH ten AS (SELECT run_id, row_number() OVER (ORDER BY run_id) AS n FROM ai_run_handoffs ORDER BY run_id LIMIT 10)
		UPDATE ai_run_handoffs h SET open = false, stop_reason = 'given_to_other', audit_due = true, tell_giver = true, ai_agent_name = 'agent ' || n
		FROM ten WHERE ten.run_id = h.run_id`)
	for _, part := range []struct {
		name, mark string
		sweep      func(ctx context.Context, wrote func()) error
	}{
		{"entries", "audit_due", func(ctx context.Context, wrote func()) error {
			return r.repo.WriteEnded(ctx, func(aiagentwork.Ended) error { wrote(); return nil })
		}},
		{"notices", "tell_giver", func(ctx context.Context, wrote func()) error {
			return r.repo.TellGivers(ctx, func(aiagentwork.Told) error { wrote(); return nil })
		}},
	} {
		t.Run(part.name, func(t *testing.T) {
			left := func() int { return r.count(`SELECT count(*) FROM ai_run_handoffs WHERE ` + part.mark) }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := 0
			if err := part.sweep(ctx, func() {
				if n++; n == 3 {
					cancel()
				}
			}); err == nil {
				t.Error("a sweep that did not finish says nothing")
			}
			if n != 3 || left() != 7 {
				t.Errorf("%d written and %d left, want 3 and 7", n, left())
			}
			if err := part.sweep(t.Context(), func() { n++ }); err != nil {
				t.Error(err)
			}
			if n != 10 || left() != 0 {
				t.Errorf("%d written in all and %d left, want 10 and 0", n, left())
			}
		})
	}
}

// A server that vanished in the middle does not keep the others out for hours.
func TestAIAgentWorkRace_TheLockOfTheSweepIsShort(t *testing.T) {
	r := newAIAgentWorkRaceRig(t)
	runs := 0
	err := r.repo.handOver(t.Context(), "x", func(ctx context.Context, tx *sql.Tx) error {
		runs++
		var limit string
		if err := tx.QueryRowContext(ctx, `SHOW idle_in_transaction_session_timeout`).Scan(&limit); err != nil {
			return err
		}
		if limit != "2min" {
			t.Errorf("an idle transaction ends after %q", limit)
		}
		return r.repo.handOver(t.Context(), "x", func(context.Context, *sql.Tx) error { runs++; return nil })
	})
	if err != nil || runs != 1 {
		t.Errorf("%d servers wrote at once, %v", runs, err)
	}
}
