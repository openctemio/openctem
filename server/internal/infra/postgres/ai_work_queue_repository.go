package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIWorkQueue is the queue of AI triage runs (docs/specs/ai-work-queue.md): the
// waiting rows of ai_triage_results. Requests of one organization come one after
// the other (an advisory lock), so its limits and "one run per finding" hold;
// claims of one connection do too (the row of the connection), so its turns do.
type AIWorkQueue struct{ db *DB }

// NewAIWorkQueue returns the queue.
func NewAIWorkQueue(db *DB) *AIWorkQueue { return &AIWorkQueue{db: db} }

var _ aitriage.Queue = (*AIWorkQueue)(nil)

const (
	// aiQueueWaits are the waiting runs, written as the predicate of
	// idx_ai_triage_queue is. "IS TRUE" changes nothing in what is found. It keeps
	// the older indexes on status out of the choice: after an import the
	// statistics are old, and with one of those every step of a walk reads all
	// that waits.
	aiQueueWaits = `(r.status = 'pending') IS TRUE AND r.connection IS NOT NULL`
	// aiQueueTypeOfLane names the kind of run of each lane in the history.
	aiQueueTypeOfLane = `CASE $4::smallint WHEN 1 THEN 'manual' WHEN 3 THEN 'auto' ELSE 'bulk' END`
	aiQueueOfChecks   = `4`
	aiQueueEnd        = `UPDATE ai_triage_results SET status = 'failed', completed_at = now(), updated_at = now(),
		claimed_until = NULL, wait_reason = NULL, error_message = $3 WHERE tenant_id = $1 AND id = $2`
)

func (q *AIWorkQueue) inTx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := q.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("AI queue: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := f(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("AI queue: %w", err)
	}
	return nil
}

func lockAIQueueOf(ctx context.Context, tx *sql.Tx, tenant shared.ID) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ai-work-queue:' || $1, 0))`, tenant.String())
	return err
}

// liveAIRuns finds the run that waits or runs for each finding, the oldest when
// there are several from before the queue.
func liveAIRuns(ctx context.Context, tx *sql.Tx, tenant shared.ID, findings []string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT DISTINCT ON (finding_id) finding_id::text, id::text FROM ai_triage_results
		WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[]) AND status IN ('pending', 'processing')
		ORDER BY finding_id, (status = 'processing') DESC, requested_at, id`, tenant.String(), pq.Array(findings))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var f, id string
		if err := rows.Scan(&f, &id); err != nil {
			return nil, err
		}
		out[f] = id
	}
	return out, rows.Err()
}

// heldByAIWork names the findings that a large work has (aiWorkHas). Read under
// the lock of the queue: a work starts and ends its questions under it too.
func heldByAIWork(ctx context.Context, tx *sql.Tx, tenant shared.ID, findings []string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT hc.finding_id::text`+aiWorkHas+` AND hc.tenant_id = $1 AND hc.finding_id = ANY($2::uuid[])`,
		tenant.String(), pq.Array(findings))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			return nil, err
		}
		out[f] = true
	}
	return out, rows.Err()
}

// Ask implements aitriage.Queue.
func (q *AIWorkQueue) Ask(ctx context.Context, tenant, person shared.ID, requests []aitriage.QueueRequest) ([]aitriage.QueuedRun, error) {
	out := make([]aitriage.QueuedRun, 0, len(requests))
	err := q.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIQueueOf(ctx, tx, tenant); err != nil {
			return err
		}
		findings := make([]string, len(requests))
		for i, r := range requests {
			findings[i] = r.Finding.String()
		}
		live, err := liveAIRuns(ctx, tx, tenant, findings)
		if err != nil {
			return err
		}
		mine, all, err := q.waiting(ctx, tx, tenant, person)
		if err != nil {
			return err
		}
		held, err := heldByAIWork(ctx, tx, tenant, findings)
		if err != nil {
			return err
		}
		for f := range held {
			delete(live, f) // nobody joins a question of a work
		}
		// One agent at a time: what a connected agent checks gets no run.
		aiAgents, err := openAIAgentChecks(ctx, tx, tenant, findings)
		if err != nil {
			return err
		}
		added := map[string]bool{}
		for _, f := range findings {
			if live[f] == "" && !held[f] && !aiAgents[f] {
				added[f] = true
			}
		}
		if n, err := q.newForPerson(ctx, tx, tenant, person, findings, live); err != nil {
			return err
		} else if mine+n+len(added) > aitriage.MaxWaitingPerson {
			return &aitriage.QueueFullError{Person: true, Waiting: mine, Limit: aitriage.MaxWaitingPerson}
		}
		if all+len(added) > aitriage.MaxWaitingOrg {
			return &aitriage.QueueFullError{Waiting: all, Limit: aitriage.MaxWaitingOrg}
		}
		for _, r := range requests {
			f := r.Finding.String()
			if held[f] {
				out = append(out, aitriage.QueuedRun{Finding: r.Finding, InWork: true})
				continue
			}
			id := live[f]
			joined := id != ""
			if !joined && aiAgents[f] {
				out = append(out, aitriage.QueuedRun{Finding: r.Finding, AIAgentOnIt: true})
				continue
			}
			if !joined {
				id = shared.NewID().String()
				live[f] = id
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, requested_by, requested_at, status, lane, connection, due_at)
					VALUES ($1, $2, $3, `+aiQueueTypeOfLane+`, $5, now(), 'pending', $4, $6, now())`,
					id, tenant.String(), f, r.Lane, person.String(), r.Connection); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM ai_triage_marks WHERE tenant_id = $1 AND finding_id = $2`, tenant.String(), f); err != nil {
					return err
				}
			} else if err := joinAIRun(ctx, tx, tenant, id, person, r.Lane); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane) VALUES ($1, $2, $3, $4)
				ON CONFLICT (run_id, user_id) DO UPDATE SET lane = LEAST(ai_triage_waiters.lane, EXCLUDED.lane)`,
				id, tenant.String(), person.String(), r.Lane); err != nil {
				return err
			}
			run, err := shared.IDFromString(id)
			if err != nil {
				return err
			}
			out = append(out, aitriage.QueuedRun{Finding: r.Finding, Run: run, Joined: joined})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// joinAIRun moves a waiting run to the lane of the person who joins it, and to
// their turn when it was in a later lane. A delay of automatic triage ends, and
// so does the wait of a run whose people cannot use AI.
func joinAIRun(ctx context.Context, tx *sql.Tx, tenant shared.ID, run string, person shared.ID, lane aitriage.Lane) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE ai_triage_results SET lane = LEAST(lane, $3), requested_by = $4, due_at = LEAST(due_at, now()), wait_reason = NULLIF(wait_reason, $5), updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND (lane > $3 OR wait_reason = $5)`,
		tenant.String(), run, lane, person.String(), aitriage.WaitNoAIAccess)
	return err
}

// waiting counts what waits for the limits. The questions of a check have a
// limit of their own.
func (q *AIWorkQueue) waiting(ctx context.Context, tx *sql.Tx, tenant, person shared.ID) (mine, all int, err error) {
	err = tx.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM ai_triage_waiters w JOIN ai_triage_results r ON r.id = w.run_id
		        WHERE w.tenant_id = $1 AND w.user_id = $2 AND r.tenant_id = $1 AND r.status = 'pending' AND r.lane IS DISTINCT FROM `+aiQueueOfChecks+`),
		       (SELECT count(*) FROM ai_triage_results r WHERE r.tenant_id = $1 AND r.status = 'pending' AND r.lane IS DISTINCT FROM `+aiQueueOfChecks+`)`,
		tenant.String(), person.String()).Scan(&mine, &all)
	return mine, all, err
}

// newForPerson counts the live runs among the findings the person has not
// joined yet: they count for the person's limit too.
func (q *AIWorkQueue) newForPerson(ctx context.Context, tx *sql.Tx, tenant, person shared.ID, findings []string, live map[string]string) (n int, err error) {
	runs := make([]string, 0, len(findings))
	for _, f := range findings {
		if id := live[f]; id != "" {
			runs = append(runs, id)
		}
	}
	if len(runs) == 0 {
		return 0, nil
	}
	err = tx.QueryRowContext(ctx, `
		SELECT count(*) FROM ai_triage_results r WHERE r.tenant_id = $1 AND r.id = ANY($2::uuid[]) AND r.status = 'pending'
		  AND NOT EXISTS (SELECT 1 FROM ai_triage_waiters w WHERE w.tenant_id = r.tenant_id AND w.run_id = r.id AND w.user_id = $3)`,
		tenant.String(), pq.Array(runs), person.String()).Scan(&n)
	return n, err
}

// AskAutomatic implements aitriage.Queue.
func (q *AIWorkQueue) AskAutomatic(ctx context.Context, tenant, finding shared.ID, connection string, delay time.Duration, responsible shared.ID, cause string) (run shared.ID, err error) {
	err = q.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIQueueOf(ctx, tx, tenant); err != nil {
			return err
		}
		live, err := liveAIRuns(ctx, tx, tenant, []string{finding.String()})
		if err != nil {
			return err
		}
		id := live[finding.String()]
		held, err := heldByAIWork(ctx, tx, tenant, []string{finding.String()})
		if err != nil {
			return err
		}
		// A work has it: nothing is asked, and it waits as a mark in case the
		// work is stopped.
		if held[finding.String()] {
			return markAI(ctx, tx, tenant, finding, responsible, cause)
		}
		if id == "" {
			if err := mayAutomationAsk(ctx, tx, tenant, finding, responsible); err != nil {
				return err
			}
			_, all, err := q.waiting(ctx, tx, tenant, shared.ID{})
			if err != nil {
				return err
			}
			var hidden bool
			if err := tx.QueryRowContext(ctx, `SELECT asset_out_of_scope FROM findings WHERE tenant_id = $1 AND id = $2`,
				tenant.String(), finding.String()).Scan(&hidden); err != nil {
				return err
			}
			aiAgents, err := openAIAgentChecks(ctx, tx, tenant, []string{finding.String()})
			if err != nil {
				return err
			}
			// Nobody sees a finding whose asset is out of scope, and a connected
			// agent may be checking this one: it waits as a mark.
			if hidden || aiAgents[finding.String()] || all >= aitriage.MaxWaitingOrg {
				return markAI(ctx, tx, tenant, finding, responsible, cause)
			}
			id = shared.NewID().String()
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, requested_at, status, lane, connection, due_at, responsible, automation_cause)
				VALUES ($1, $2, $3, `+aiQueueTypeOfLane+`, now(), 'pending', $4, $5, now() + make_interval(secs => $6), NULLIF($7, '`+aiQueueNobody+`')::uuid, $8)`,
				id, tenant.String(), finding.String(), aitriage.LaneAutomatic, connection, delay.Seconds(), aiQueuePerson(responsible), aiQueueCause(cause)); err != nil {
				return err
			}
		}
		if run, err = shared.IDFromString(id); err != nil {
			return err
		}
		return unmarkAI(ctx, tx, tenant, finding)
	})
	if err != nil {
		return shared.ID{}, err
	}
	return run, nil
}

func markAI(ctx context.Context, tx execer, tenant, finding, responsible shared.ID, cause string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ai_triage_marks (tenant_id, finding_id, responsible, automation_cause) VALUES ($1, $2, NULLIF($3, '`+aiQueueNobody+`')::uuid, $4) ON CONFLICT DO NOTHING`,
		tenant.String(), finding.String(), aiQueuePerson(responsible), aiQueueCause(cause))
	return err
}

// mayAutomationAsk refuses the fourth question of a day (UTC) that automations
// ask about one finding, whichever they are and however the others ended.
func mayAutomationAsk(ctx context.Context, tx *sql.Tx, tenant, finding, responsible shared.ID) error {
	if responsible.IsZero() {
		return nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM ai_triage_results r
		WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.responsible IS NOT NULL AND r.requested_at >= $3`,
		tenant.String(), finding.String(), time.Now().UTC().Truncate(24*time.Hour)).Scan(&n); err != nil {
		return err
	}
	if n >= aitriage.MaxAutomationAsks {
		return aitriage.ErrAutomationLimit
	}
	return nil
}

// aiQueueCause is a cause as it is stored; NULL for none.
func aiQueueCause(c string) sql.NullString {
	return sql.NullString{String: c, Valid: c != ""}
}

func unmarkAI(ctx context.Context, tx execer, tenant, finding shared.ID) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM ai_triage_marks WHERE tenant_id = $1 AND finding_id = $2`, tenant.String(), finding.String())
	return err
}

// Unmark implements aitriage.Queue.
func (q *AIWorkQueue) Unmark(ctx context.Context, tenant, finding shared.ID) error {
	return unmarkAI(ctx, q.db, tenant, finding)
}

// Marked implements aitriage.Queue. It reads the marks of every organization on
// purpose: the worker puts each into the queue of its own organization. A finding
// nobody sees, because its asset is out of scope, or a connected agent checks,
// keeps its mark and takes no room.
func (q *AIWorkQueue) Marked(ctx context.Context, limit int) (out []aitriage.MarkedFinding, err error) {
	rows, err := q.db.QueryContext(ctx, `
		WITH room AS (
			SELECT t.tenant_id, $2 - (SELECT count(*) FROM ai_triage_results r WHERE r.tenant_id = t.tenant_id AND r.status = 'pending' AND r.lane IS DISTINCT FROM `+aiQueueOfChecks+`) AS free
			FROM (SELECT DISTINCT k.tenant_id FROM ai_triage_marks k) t),
		ranked AS (
			SELECT m.tenant_id, m.finding_id, m.responsible, m.automation_cause, room.free,
			       row_number() OVER (PARTITION BY m.tenant_id ORDER BY
			           CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
			           m.marked_at, m.finding_id) AS n
			FROM room JOIN ai_triage_marks m ON m.tenant_id = room.tenant_id
			JOIN findings f ON f.tenant_id = m.tenant_id AND f.id = m.finding_id AND NOT f.asset_out_of_scope
			WHERE room.free > 0 AND NOT EXISTS (SELECT 1`+aiWorkHas+` AND hc.tenant_id = m.tenant_id AND hc.finding_id = m.finding_id)
			AND NOT EXISTS (
				SELECT 1 FROM ai_runs r`+aiAgentWorkOf+` WHERE r.tenant_id = m.tenant_id AND r.subject_id = m.finding_id AND `+aiAgentChecks+`))
		SELECT ranked.tenant_id::text, ranked.finding_id::text, COALESCE(ranked.responsible, '`+aiQueueNobody+`')::text, COALESCE(ranked.automation_cause::text, '') FROM ranked WHERE ranked.n <= ranked.free ORDER BY ranked.n, ranked.tenant_id LIMIT $1`, limit, aitriage.MaxWaitingOrg)
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			tenant, finding, responsible string
			m                            aitriage.MarkedFinding
		)
		if err := rows.Scan(&tenant, &finding, &responsible, &m.Cause); err != nil {
			return nil, err
		}
		if m.Responsible, err = shared.IDFromString(responsible); err != nil {
			return nil, err
		}
		if m.Tenant, err = shared.IDFromString(tenant); err != nil {
			return nil, err
		}
		if m.Finding, err = shared.IDFromString(finding); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// aiQueueLanes reads which organizations have a due run in each lane of a
// connection, and the oldest of each. It goes from one organization to the next
// in idx_ai_triage_queue, so its cost is that of the organizations, not of what
// they have waiting. Only where the first run of one is put off it looks behind it.
func (q *AIWorkQueue) aiQueueLanes(ctx context.Context, connection string) ([]aitriage.Waiting, error) {
	rows, err := q.db.QueryContext(ctx, `
		WITH RECURSIVE g AS (
			(SELECT r.lane, r.tenant_id, r.requested_at, r.due_at FROM ai_triage_results r
			 WHERE `+aiQueueWaits+` AND r.connection = $1 AND r.lane IS NOT NULL
			 ORDER BY r.lane, r.tenant_id, r.requested_at, r.id LIMIT 1)
			UNION ALL
			SELECT n.* FROM g CROSS JOIN LATERAL (
				SELECT r.lane, r.tenant_id, r.requested_at, r.due_at FROM ai_triage_results r
				WHERE `+aiQueueWaits+` AND r.connection = $1 AND (r.lane, r.tenant_id) > (g.lane, g.tenant_id)
				ORDER BY r.lane, r.tenant_id, r.requested_at, r.id LIMIT 1) n)
		SELECT w.lane, w.tenant_id::text, w.oldest FROM (
			SELECT g.lane, g.tenant_id, CASE WHEN g.due_at <= now() THEN g.requested_at ELSE (
				SELECT r.requested_at FROM ai_triage_results r
				WHERE `+aiQueueWaits+` AND r.connection = $1 AND r.lane = g.lane AND r.tenant_id = g.tenant_id AND r.due_at <= now()
				ORDER BY r.requested_at, r.id LIMIT 1) END AS oldest
			FROM g WHERE NOT EXISTS (SELECT 1 FROM ai_queue_pauses p WHERE p.scope = 'org:' || g.tenant_id::text)) w
		WHERE w.oldest IS NOT NULL`, connection)
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	var out []aitriage.Waiting
	for rows.Next() {
		var tenant string
		w := aitriage.Waiting{Count: aitriage.MaxWaitingOrg} // how many is not read: the claim looks again
		if err := rows.Scan(&w.Lane, &tenant, &w.Oldest); err != nil {
			return nil, err
		}
		if w.Tenant, err = shared.IDFromString(tenant); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// aiQueueTurns reads when each organization was last served on a connection, and
// whether the connection is paused.
func aiQueueTurns(ctx context.Context, tx *sql.Tx, connection string, started int64, w []aitriage.Waiting) (turns *aitriage.Turns, paused bool, err error) {
	tenants := make([]string, len(w))
	for i := range w {
		tenants[i] = w[i].Tenant.String()
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT o.id::text, COALESCE((SELECT t.served FROM ai_queue_turns t WHERE t.connection = $1 AND t.tenant_id = o.id AND t.person = o.id), 0),
		       EXISTS (SELECT 1 FROM ai_queue_pauses p WHERE p.scope = $1)
		FROM (SELECT DISTINCT u.id FROM unnest($2::uuid[]) AS u(id)) o`, connection, pq.Array(tenants))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	turns = aitriage.NewTurns(started)
	for rows.Next() {
		var s string
		var served int64
		if err := rows.Scan(&s, &served, &paused); err != nil {
			return nil, false, err
		}
		tenant, err := shared.IDFromString(s)
		if err != nil {
			return nil, false, err
		}
		turns.ServedOrg(tenant, served)
	}
	return turns, paused, rows.Err()
}

// aiQueueReader is the database, or a transaction.
type aiQueueReader interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// aiQueuePeople reads who of one organization has due runs in the lanes, and
// their turns: at most the runs one organization may have waiting.
func aiQueuePeople(ctx context.Context, db aiQueueReader, connection string, tenant shared.ID, started int64, lanes ...aitriage.Lane) ([]aitriage.Waiting, *aitriage.Turns, error) {
	numbers := make([]int64, len(lanes))
	for i, l := range lanes {
		numbers[i] = int64(l)
	}
	rows, err := db.QueryContext(ctx, `
		SELECT w.lane, w.person::text, w.n, w.oldest, COALESCE(t.served, 0) FROM (
			SELECT r.lane, COALESCE(r.requested_by, '`+aiQueueNobody+`') AS person, count(*) AS n, min(r.requested_at) AS oldest
			FROM ai_triage_results r
			WHERE `+aiQueueWaits+` AND r.connection = $1 AND r.lane = ANY($3::smallint[]) AND r.tenant_id = $2::uuid AND r.due_at <= now()
			  AND NOT EXISTS (SELECT 1 FROM ai_queue_pauses p WHERE p.scope = 'org:' || $2::uuid::text)
			GROUP BY 1, 2) w
		LEFT JOIN ai_queue_turns t ON t.connection = $1 AND t.tenant_id = $2::uuid AND t.person = w.person`,
		connection, tenant.String(), pq.Array(numbers))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	turns := aitriage.NewTurns(started)
	var out []aitriage.Waiting
	for rows.Next() {
		w := aitriage.Waiting{Tenant: tenant}
		var person string
		var served int64
		if err := rows.Scan(&w.Lane, &person, &w.Count, &w.Oldest, &served); err != nil {
			return nil, nil, err
		}
		if person != aiQueueNobody {
			if w.Person, err = shared.IDFromString(person); err != nil {
				return nil, nil, err
			}
		}
		turns.ServedPerson(tenant, w.Person, served)
		out = append(out, w)
	}
	return out, turns, rows.Err()
}

// aiQueueNobody is the person of automatic triage in the tables.
const aiQueueNobody = "00000000-0000-0000-0000-000000000000"

func aiQueuePerson(id shared.ID) string {
	if id.IsZero() {
		return aiQueueNobody
	}
	return id.String()
}

// Claim implements aitriage.Queue. What waits is read before the connection's
// row is locked, so replicas do that at the same time. Under the lock only the
// turns, the pauses and the runs of the chosen organization are read, as they
// are then: a run that was canceled, put off or paused meanwhile is not taken.
func (q *AIWorkQueue) Claim(ctx context.Context, connection string, n int) (out []aitriage.ClaimedRun, err error) {
	if n <= 0 {
		return nil, nil
	}
	waiting, err := q.aiQueueLanes(ctx, connection)
	if err != nil || len(waiting) == 0 {
		return nil, err
	}
	err = q.inTx(ctx, func(tx *sql.Tx) error {
		started, err := lockAIConnection(ctx, tx, connection)
		if err != nil {
			return err
		}
		// Not in the statement above: one that waits for a lock sees the other
		// tables as they were before it waited.
		turns, paused, err := aiQueueTurns(ctx, tx, connection, started, waiting)
		if err != nil || paused {
			return err
		}
		for len(out) < n {
			c, person, err := claimNextAIRun(ctx, tx, connection, waiting, turns)
			if err != nil {
				return err
			}
			if c.Run.IsZero() {
				break
			}
			out = append(out, c)
			if _, err := tx.ExecContext(ctx, `
				WITH t AS (
					INSERT INTO ai_queue_turns (connection, tenant_id, person, served) VALUES ($1::text, $2::uuid, $2::uuid, $4::bigint), ($1::text, $2::uuid, $3::uuid, $4::bigint)
					ON CONFLICT (connection, tenant_id, person) DO UPDATE SET served = EXCLUDED.served)
				UPDATE ai_queue_connections SET started = $4::bigint WHERE connection = $1::text`,
				connection, c.Tenant.String(), aiQueuePerson(person), turns.Started); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// lockAIConnection locks the row of a connection and reads how many runs it
// started. A connection used for the first time gets its row.
func lockAIConnection(ctx context.Context, tx *sql.Tx, connection string) (started int64, err error) {
	const lock = `SELECT c.started FROM ai_queue_connections c WHERE c.connection = $1 FOR UPDATE`
	if err = tx.QueryRowContext(ctx, lock, connection).Scan(&started); !errors.Is(err, sql.ErrNoRows) {
		return started, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO ai_queue_connections (connection) VALUES ($1) ON CONFLICT DO NOTHING`, connection); err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, lock, connection).Scan(&started)
	return started, err
}

// claimNextAIRun takes the run whose turn it is, and says whose turn it was. No
// run: nothing is left that may start.
func claimNextAIRun(ctx context.Context, tx *sql.Tx, connection string, waiting []aitriage.Waiting, turns *aitriage.Turns) (c aitriage.ClaimedRun, person shared.ID, err error) {
	for {
		before := turns.Started
		i := turns.Next(waiting)
		if i < 0 {
			return c, person, nil
		}
		people, own, err := aiQueuePeople(ctx, tx, connection, waiting[i].Tenant, before, waiting[i].Lane)
		if err != nil {
			return c, person, err
		}
		for {
			p := own.Next(people)
			if p < 0 {
				break
			}
			c, err := claimAIRun(ctx, tx, connection, people[p])
			switch {
			case errors.Is(err, sql.ErrNoRows): // withdrawn or taken over just now
				people[p].Count = 0
			case err != nil:
				return c, person, err
			case !c.Run.IsZero(): // else it joined a run of the same finding
				return c, people[p].Person, nil
			}
		}
		turns.Started, waiting[i].Count = before, 0
	}
}

// claimAIRun takes the oldest run of a group. Two waiting rows of one finding
// can exist from before the queue: the people of the later one join the one
// that runs, and it ends.
func claimAIRun(ctx context.Context, tx *sql.Tx, connection string, w aitriage.Waiting) (c aitriage.ClaimedRun, err error) {
	var (
		id, finding   string
		running       sql.NullString
		claim, failed sql.NullInt64
		automatic     sql.NullBool
		responsible   string
	)
	if err := tx.QueryRowContext(ctx, `
		WITH c AS (
			SELECT r.id, r.finding_id FROM ai_triage_results r
			WHERE `+aiQueueWaits+` AND r.connection = $1 AND r.due_at <= now() AND r.lane = $2 AND r.tenant_id = $3::uuid
			  AND r.requested_by IS NOT DISTINCT FROM NULLIF($4, '`+aiQueueNobody+`')::uuid
			ORDER BY r.requested_at, r.id LIMIT 1 FOR UPDATE SKIP LOCKED),
		o AS (
			SELECT x.id FROM c JOIN ai_triage_results x ON x.tenant_id = $3::uuid AND x.finding_id = c.finding_id AND x.status = 'processing' LIMIT 1),
		u AS (
			UPDATE ai_triage_results r SET status = 'processing', started_at = now(), updated_at = now(),
			       claims = r.claims + 1, claimed_until = now() + make_interval(secs => $5), wait_reason = NULL
			FROM c WHERE r.tenant_id = $3::uuid AND r.id = c.id AND NOT EXISTS (SELECT 1 FROM o)
			RETURNING r.claims, r.failed_claims, r.triage_type = 'auto' AS automatic, r.responsible, r.automation_cause)
		SELECT c.id::text, c.finding_id::text, (SELECT o.id::text FROM o), u.claims, u.failed_claims, u.automatic, COALESCE(u.responsible, '`+aiQueueNobody+`')::text, COALESCE(u.automation_cause::text, '') FROM c LEFT JOIN u ON true`,
		connection, w.Lane, w.Tenant.String(), aiQueuePerson(w.Person), aitriage.ClaimLease.Seconds()).
		Scan(&id, &finding, &running, &claim, &failed, &automatic, &responsible, &c.Cause); err != nil {
		return c, err
	}
	if running.Valid {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane, asked_at)
			SELECT $2::uuid, w.tenant_id, w.user_id, w.lane, w.asked_at FROM ai_triage_waiters w WHERE w.tenant_id = $3 AND w.run_id = $1::uuid
			UNION SELECT $2::uuid, r.tenant_id, r.requested_by, r.lane, r.requested_at FROM ai_triage_results r
			      WHERE r.tenant_id = $3 AND r.id = $1::uuid AND r.requested_by IS NOT NULL
			ON CONFLICT DO NOTHING`, id, running.String, w.Tenant.String()); err != nil {
			return c, err
		}
		_, err = tx.ExecContext(ctx, aiQueueEnd, w.Tenant.String(), id, "joined_other_run")
		return c, err
	}
	c.Claim, c.Failed, c.Automatic = int(claim.Int64), int(failed.Int64), automatic.Bool
	c.Check = w.Lane == aitriage.LaneCheck
	c.Tenant = w.Tenant
	if c.Responsible, err = shared.IDFromString(responsible); err != nil {
		return c, err
	}
	if c.Run, err = shared.IDFromString(id); err != nil {
		return c, err
	}
	c.Finding, err = shared.IDFromString(finding)
	return c, err
}

// Renew implements aitriage.Queue.
func (q *AIWorkQueue) Renew(ctx context.Context, c aitriage.ClaimedRun) (bool, error) {
	res, err := q.db.ExecContext(ctx, `
		UPDATE ai_triage_results SET claimed_until = now() + make_interval(secs => $4)
		WHERE tenant_id = $1 AND id = $2 AND claims = $3 AND status = 'processing'`,
		c.Tenant.String(), c.Run.String(), c.Claim, aitriage.ClaimLease.Seconds())
	if err != nil {
		return false, fmt.Errorf("AI queue: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// PutBack implements aitriage.Queue.
func (q *AIWorkQueue) PutBack(ctx context.Context, c aitriage.ClaimedRun, after time.Duration, reason string, failed bool) error {
	_, err := q.db.ExecContext(ctx, `
		UPDATE ai_triage_results SET status = 'pending', started_at = NULL, claimed_until = NULL, updated_at = now(),
		       due_at = now() + make_interval(secs => $4), wait_reason = NULLIF($5, ''),
		       failed_claims = failed_claims + CASE WHEN $6 THEN 1 ELSE 0 END
		WHERE tenant_id = $1 AND id = $2 AND claims = $3 AND status = 'processing'`,
		c.Tenant.String(), c.Run.String(), c.Claim, after.Seconds(), reason, failed)
	if err != nil {
		return fmt.Errorf("AI queue: %w", err)
	}
	return nil
}

// WakeHeld implements aitriage.Queue.
func (q *AIWorkQueue) WakeHeld(ctx context.Context, tenant shared.ID, reason string) error {
	_, err := q.db.ExecContext(ctx, `
		UPDATE ai_triage_results r SET due_at = now(), wait_reason = NULL, updated_at = now()
		WHERE r.tenant_id = $1 AND `+aiQueueWaits+` AND r.wait_reason = $2`, tenant.String(), reason)
	if err != nil {
		return fmt.Errorf("AI queue: %w", err)
	}
	return nil
}

// ReturnDead implements aitriage.Queue.
func (q *AIWorkQueue) ReturnDead(ctx context.Context) (ended, back []aitriage.ClaimedRun, err error) {
	rows, err := q.db.QueryContext(ctx, `
		WITH dead AS (
			SELECT d.id FROM ai_triage_results d WHERE d.status = 'processing' AND d.claimed_until < now()
			ORDER BY d.claimed_until LIMIT 500 FOR UPDATE SKIP LOCKED)
		UPDATE ai_triage_results r SET
			failed_claims = r.failed_claims + 1, claimed_until = NULL, updated_at = now(),
			status = CASE WHEN r.failed_claims + 1 >= $1 THEN 'failed' ELSE 'pending' END,
			started_at = CASE WHEN r.failed_claims + 1 >= $1 THEN r.started_at END,
			completed_at = CASE WHEN r.failed_claims + 1 >= $1 THEN now() END,
			error_message = CASE WHEN r.failed_claims + 1 >= $1 THEN 'stuck_timeout' END,
			due_at = now()
		FROM dead WHERE r.id = dead.id
		RETURNING r.id::text, r.tenant_id::text, r.finding_id::text, r.claims, r.status = 'failed'`, aitriage.MaxClaims)
	if err != nil {
		return nil, nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			c                    aitriage.ClaimedRun
			run, tenant, finding string
			over                 bool
		)
		if err := rows.Scan(&run, &tenant, &finding, &c.Claim, &over); err != nil {
			return nil, nil, err
		}
		for s, to := range map[string]*shared.ID{run: &c.Run, tenant: &c.Tenant, finding: &c.Finding} {
			if *to, err = shared.IDFromString(s); err != nil {
				return nil, nil, err
			}
		}
		if over {
			ended = append(ended, c)
		} else {
			back = append(back, c)
		}
	}
	return ended, back, rows.Err()
}

// Withdraw implements aitriage.Queue.
func (q *AIWorkQueue) Withdraw(ctx context.Context, tenant, person, finding shared.ID) error {
	return q.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIQueueOf(ctx, tx, tenant); err != nil {
			return err
		}
		var run, status string
		err := tx.QueryRowContext(ctx, `
			SELECT r.id::text, r.status FROM ai_triage_results r
			JOIN ai_triage_waiters w ON w.tenant_id = r.tenant_id AND w.run_id = r.id AND w.user_id = $3
			WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.status IN ('pending', 'processing')
			ORDER BY r.requested_at LIMIT 1 FOR UPDATE OF r`, tenant.String(), finding.String(), person.String()).Scan(&run, &status)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return shared.ErrNotFound
		case err != nil:
			return err
		case status != string(aitriage.TriageStatusPending):
			return aitriage.ErrRunStarted
		}
		return withdrawAIRun(ctx, tx, tenant, person, run)
	})
}

// withdrawAIRun takes a person off a waiting run the transaction holds. The run
// goes on for whoever is left, in the lane of the first of them; without
// anybody, one that automatic triage began is automatic again.
func withdrawAIRun(ctx context.Context, tx *sql.Tx, tenant, person shared.ID, run string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM ai_triage_waiters WHERE tenant_id = $1 AND run_id = $2 AND user_id = $3`, tenant.String(), run, person.String()); err != nil {
		return err
	}
	var next sql.NullString
	lane := aitriage.LaneAutomatic
	err := tx.QueryRowContext(ctx, `SELECT user_id::text, lane FROM ai_triage_waiters WHERE tenant_id = $1 AND run_id = $2 ORDER BY lane, asked_at, user_id LIMIT 1`, tenant.String(), run).Scan(&next, &lane)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !next.Valid {
		res, err := tx.ExecContext(ctx, aiQueueEnd+` AND triage_type <> 'auto'`, tenant.String(), run, "canceled")
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n > 0 {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE ai_triage_results SET requested_by = $3, lane = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
		tenant.String(), run, next, lane)
	return err
}

// WithdrawAll implements aitriage.Queue.
func (q *AIWorkQueue) WithdrawAll(ctx context.Context, tenant, person shared.ID) (n int, err error) {
	err = q.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIQueueOf(ctx, tx, tenant); err != nil {
			return err
		}
		var runs []string
		if err := tx.QueryRowContext(ctx, `
			WITH mine AS (
				SELECT r.id FROM ai_triage_results r JOIN ai_triage_waiters w ON w.tenant_id = r.tenant_id AND w.run_id = r.id AND w.user_id = $2
				WHERE r.tenant_id = $1 AND r.status = 'pending' AND w.lane <> `+aiQueueOfChecks+` ORDER BY r.id FOR UPDATE OF r)
			SELECT array_agg(mine.id::text) FROM mine`, tenant.String(), person.String()).Scan(pq.Array(&runs)); err != nil {
			return err
		}
		for _, run := range runs {
			if err := withdrawAIRun(ctx, tx, tenant, person, run); err != nil {
				return err
			}
		}
		n = len(runs)
		return nil
	})
	return n, err
}

// Cancel implements aitriage.Queue.
func (q *AIWorkQueue) Cancel(ctx context.Context, tenant, finding shared.ID) error {
	return q.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIQueueOf(ctx, tx, tenant); err != nil {
			return err
		}
		live, err := liveAIRuns(ctx, tx, tenant, []string{finding.String()})
		if err != nil {
			return err
		}
		run := live[finding.String()]
		if run == "" {
			return shared.ErrNotFound
		}
		res, err := tx.ExecContext(ctx, aiQueueEnd+` AND status = 'pending'`, tenant.String(), run, "canceled")
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return aitriage.ErrRunStarted
		}
		return unmarkAI(ctx, tx, tenant, finding)
	})
}

// Place implements aitriage.Queue. The number a person sees (Ahead) comes from
// their organization's rows only. Others is an estimate for the rough time, too
// high rather than too low: every organization in the lane takes a turn for each
// of theirs, and what waits in an earlier lane goes first, also what is put off
// for a while. Where counting stopped, the most that can wait is taken.
func (q *AIWorkQueue) Place(ctx context.Context, tenant, finding shared.ID, most int) (place aitriage.Place, err error) {
	var (
		connection string
		person     sql.NullString
		lane       aitriage.Lane
		started    int64
		earlier    int
	)
	// The runs of the finding first, by its index, whatever their status: with
	// old statistics a condition on the status makes the planner read all that waits.
	err = q.db.QueryRowContext(ctx, `
		WITH mine AS MATERIALIZED (
			SELECT r.id, r.tenant_id, r.status, r.connection, r.lane, r.requested_by, r.requested_at
			FROM ai_triage_results r WHERE r.finding_id = $2)
		SELECT f.connection, f.requested_by::text, f.lane, COALESCE((SELECT c.started FROM ai_queue_connections c WHERE c.connection = f.connection), 0),
		       (SELECT count(*) FROM ai_triage_results r WHERE `+aiQueueWaits+` AND r.connection = f.connection AND r.due_at <= now()
		         AND r.lane = f.lane AND r.tenant_id = $1 AND r.requested_by IS NOT DISTINCT FROM f.requested_by
		         AND (r.requested_at, r.id) < (f.requested_at, f.id))
		FROM (SELECT r.* FROM mine r
		      WHERE r.tenant_id = $1 AND r.status = 'pending' AND r.connection IS NOT NULL AND r.lane IS NOT NULL
		      ORDER BY r.requested_at, r.id LIMIT 1) f`, tenant.String(), finding.String()).Scan(&connection, &person, &lane, &started, &earlier)
	if errors.Is(err, sql.ErrNoRows) {
		return place, shared.ErrNotFound
	}
	if err != nil {
		return place, fmt.Errorf("AI queue: %w", err)
	}
	waiting, turns, err := aiQueuePeople(ctx, q.db, connection, tenant, started, aitriage.LanePress, aitriage.LaneChosen, aitriage.LaneAutomatic, aitriage.LaneCheck)
	if err != nil {
		return place, fmt.Errorf("AI queue: %w", err)
	}
	group, own := -1, -1 // not the run itself
	for i, w := range waiting {
		own += w.Count
		if w.Lane == lane && (w.Person.IsZero() && !person.Valid || person.Valid && w.Person.String() == person.String) {
			group = i
		}
	}
	place.Ahead = turns.Ahead(waiting, group, earlier, most)
	if place.Ahead < most {
		own = place.Ahead
	}

	all, err := q.aiQueueLanes(ctx, connection)
	if err != nil {
		return place, err
	}
	orgs, before := 0, make([]aitriage.Waiting, 0, len(all))
	for _, w := range all {
		switch {
		case w.Tenant == tenant || w.Lane > lane:
		case w.Lane == lane:
			orgs++
		default:
			before = append(before, w)
		}
	}
	first, err := q.aiRunsOf(ctx, connection, before, most)
	if err != nil {
		return place, fmt.Errorf("AI queue: %w", err)
	}
	if first >= most {
		first = len(before) * aitriage.MaxWaitingOrg
	}
	place.Others = min(most*aitriage.MaxWaitingOrg, first+orgs*(own+1)+own-place.Ahead)
	return place, nil
}

// aiRunsOf counts what the organizations have waiting in the lanes, at most
// `most`. Each has at least one run, so it reads no more entries than that:
// neither the rest of the queue nor the runs that have ended.
func (q *AIWorkQueue) aiRunsOf(ctx context.Context, connection string, of []aitriage.Waiting, most int) (n int, err error) {
	if len(of) == 0 {
		return 0, nil
	}
	of = of[:min(len(of), most)]
	lanes, tenants := make([]int64, len(of)), make([]string, len(of))
	for i, w := range of {
		lanes[i], tenants[i] = int64(w.Lane), w.Tenant.String()
	}
	err = q.db.QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT 1 FROM unnest($2::smallint[], $3::uuid[]) AS o(lane, tenant_id) CROSS JOIN LATERAL (
				SELECT r.id FROM ai_triage_results r
				WHERE `+aiQueueWaits+` AND r.connection = $1 AND r.lane = o.lane AND r.tenant_id = o.tenant_id
				ORDER BY r.requested_at, r.id LIMIT $4) x
			LIMIT $4) y`, connection, pq.Array(lanes), pq.Array(tenants), most).Scan(&n)
	return n, err
}

// Connections implements aitriage.Queue. Like a claim it goes from one
// organization to the next in the index.
func (q *AIWorkQueue) Connections(ctx context.Context) (out []aitriage.QueuedConnection, err error) {
	rows, err := q.db.QueryContext(ctx, `
		WITH RECURSIVE g AS (
			(SELECT r.connection, r.lane, r.tenant_id, r.due_at FROM ai_triage_results r
			 WHERE `+aiQueueWaits+` AND r.lane IS NOT NULL
			 ORDER BY r.connection, r.lane, r.tenant_id, r.requested_at, r.id LIMIT 1)
			UNION ALL
			SELECT n.* FROM g CROSS JOIN LATERAL (
				SELECT r.connection, r.lane, r.tenant_id, r.due_at FROM ai_triage_results r
				WHERE `+aiQueueWaits+` AND r.lane IS NOT NULL AND (r.connection, r.lane, r.tenant_id) > (g.connection, g.lane, g.tenant_id)
				ORDER BY r.connection, r.lane, r.tenant_id, r.requested_at, r.id LIMIT 1) n)
		SELECT g.connection, array_agg(DISTINCT g.tenant_id::text) FROM g
		WHERE CASE WHEN g.due_at <= now() THEN true ELSE EXISTS (
				SELECT 1 FROM ai_triage_results r WHERE `+aiQueueWaits+` AND r.connection = g.connection AND r.lane = g.lane
				  AND r.tenant_id = g.tenant_id AND r.due_at <= now()) END
		  AND NOT EXISTS (SELECT 1 FROM ai_queue_pauses p WHERE p.scope = g.connection OR p.scope = 'org:' || g.tenant_id::text)
		GROUP BY g.connection ORDER BY g.connection`)
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c aitriage.QueuedConnection
		var tenants []string
		if err := rows.Scan(&c.Connection, pq.Array(&tenants)); err != nil {
			return nil, err
		}
		for _, s := range tenants {
			tenant, err := shared.IDFromString(s)
			if err != nil {
				return nil, err
			}
			c.Tenants = append(c.Tenants, tenant)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Unassigned implements aitriage.Queue.
func (q *AIWorkQueue) Unassigned(ctx context.Context, limit int) (out []aitriage.ClaimedRun, err error) {
	rows, err := q.db.QueryContext(ctx, `
		SELECT id::text, tenant_id::text, finding_id::text FROM ai_triage_results
		WHERE status = 'pending' AND connection IS NULL ORDER BY requested_at LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c aitriage.ClaimedRun
		var ids [3]string
		if err := rows.Scan(&ids[0], &ids[1], &ids[2]); err != nil {
			return nil, err
		}
		for i, to := range []*shared.ID{&c.Run, &c.Tenant, &c.Finding} {
			if *to, err = shared.IDFromString(ids[i]); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Assign implements aitriage.Queue.
func (q *AIWorkQueue) Assign(ctx context.Context, tenant, run shared.ID, connection string) error {
	return q.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE ai_triage_results SET connection = $3, due_at = now(), updated_at = now(),
			       lane = CASE triage_type WHEN 'auto' THEN 3 WHEN 'bulk' THEN 2 ELSE 1 END
			WHERE tenant_id = $1 AND id = $2 AND status = 'pending' AND connection IS NULL`, tenant.String(), run.String(), connection)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane, asked_at)
			SELECT id, tenant_id, requested_by, lane, requested_at FROM ai_triage_results
			WHERE tenant_id = $1 AND id = $2 AND requested_by IS NOT NULL ON CONFLICT DO NOTHING`, tenant.String(), run.String())
		return err
	})
}

// People implements aitriage.Queue.
func (q *AIWorkQueue) People(ctx context.Context, c aitriage.ClaimedRun) (out []shared.ID, err error) {
	rows, err := q.db.QueryContext(ctx, `SELECT user_id::text FROM ai_triage_waiters WHERE tenant_id = $1 AND run_id = $2 ORDER BY lane, asked_at, user_id`,
		c.Tenant.String(), c.Run.String())
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Keep implements aitriage.Queue.
func (q *AIWorkQueue) Keep(ctx context.Context, c aitriage.ClaimedRun, people []shared.ID) error {
	ids := make([]string, len(people))
	for i, p := range people {
		ids[i] = p.String()
	}
	_, err := q.db.ExecContext(ctx, `DELETE FROM ai_triage_waiters WHERE tenant_id = $1 AND run_id = $2 AND NOT (user_id = ANY($3::uuid[]))`,
		c.Tenant.String(), c.Run.String(), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("AI queue: %w", err)
	}
	return nil
}

// State implements aitriage.Queue.
func (q *AIWorkQueue) State(ctx context.Context, tenant, person, finding shared.ID) (*aitriage.RunState, error) {
	var (
		s          aitriage.RunState
		run        string
		connection sql.NullString
		seconds    float64
	)
	err := q.db.QueryRowContext(ctx, `
		SELECT r.id::text, r.connection, r.status = 'processing',
		       EXISTS (SELECT 1 FROM ai_triage_waiters w WHERE w.tenant_id = r.tenant_id AND w.run_id = r.id AND w.user_id = $3),
		       CASE WHEN r.status = 'processing' THEN ''
		            WHEN EXISTS (SELECT 1 FROM ai_queue_pauses p WHERE p.scope IN (r.connection, 'org:' || r.tenant_id::text)) THEN $4
		            ELSE COALESCE(r.wait_reason, '') END,
		       COALESCE((SELECT CASE WHEN count(*) >= $5 THEN avg(last.secs) END FROM (
		           SELECT extract(epoch FROM a.completed_at - a.started_at) AS secs FROM ai_triage_results a
		           WHERE a.status = 'completed' AND a.connection = r.connection AND a.completed_at > now() - interval '7 days'
		           ORDER BY a.completed_at DESC LIMIT 20) last), 0)
		FROM ai_triage_results r
		WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.status IN ('pending', 'processing')
		ORDER BY (r.status = 'processing') DESC, r.requested_at, r.id LIMIT 1`,
		tenant.String(), finding.String(), aiQueuePerson(person), aitriage.WaitPaused, aitriage.KnownAnswers).
		Scan(&run, &connection, &s.Running, &s.Mine, &s.Reason, &seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	s.Connection, s.Typical = connection.String, time.Duration(seconds*float64(time.Second))
	if s.Run, err = shared.IDFromString(run); err != nil {
		return nil, err
	}
	return &s, nil
}

// SetPaused implements aitriage.Queue.
func (q *AIWorkQueue) SetPaused(ctx context.Context, scope string, tenant, person shared.ID, on bool) (bool, error) {
	query, args := `DELETE FROM ai_queue_pauses WHERE scope = $1`, []any{scope}
	if on {
		query = `INSERT INTO ai_queue_pauses (scope, tenant_id, paused_by) VALUES ($1, $2, $3) ON CONFLICT (scope) DO NOTHING`
		args = append(args, nullIDValue(tenant), nullIDValue(person))
	}
	res, err := q.db.ExecContext(ctx, query, args...)
	if err != nil {
		return false, fmt.Errorf("AI queue: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// PausedSince implements aitriage.Queue.
func (q *AIWorkQueue) PausedSince(ctx context.Context, scopes ...string) (*time.Time, error) {
	var at sql.NullTime
	if err := q.db.QueryRowContext(ctx, `SELECT min(paused_at) FROM ai_queue_pauses WHERE scope = ANY($1)`, pq.Array(scopes)).Scan(&at); err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	if !at.Valid {
		return nil, nil
	}
	return &at.Time, nil
}

// Figures implements aitriage.Queue.
func (q *AIWorkQueue) Figures(ctx context.Context, connection string, tenant shared.ID) (*aitriage.QueueFigures, error) {
	rows, err := q.db.QueryContext(ctx, `
		SELECT lane, count(*) FILTER (WHERE status = 'pending'), count(*) FILTER (WHERE status = 'processing'),
		       min(requested_at) FILTER (WHERE status = 'pending')
		FROM ai_triage_results
		WHERE status IN ('pending', 'processing') AND connection = $1 AND ($2::uuid IS NULL OR tenant_id = $2) AND lane IS NOT NULL
		GROUP BY lane ORDER BY lane`, connection, nullIDValue(tenant))
	if err != nil {
		return nil, fmt.Errorf("AI queue: %w", err)
	}
	defer rows.Close()
	out := &aitriage.QueueFigures{}
	for rows.Next() {
		var l aitriage.LaneFigures
		var oldest sql.NullTime
		if err := rows.Scan(&l.Lane, &l.Waiting, &l.Running, &oldest); err != nil {
			return nil, err
		}
		if oldest.Valid {
			l.Oldest = &oldest.Time
		}
		out.Lanes = append(out.Lanes, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if tenant.IsZero() {
		return out, nil
	}
	err = q.db.QueryRowContext(ctx, `SELECT count(*) FROM ai_triage_marks WHERE tenant_id = $1`, tenant.String()).Scan(&out.Marked)
	return out, err
}
