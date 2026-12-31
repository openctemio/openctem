package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// AIChecks stores the AI checks of many findings
// (docs/specs/ai-check-findings.md). Every step that changes a check holds the
// lock of the organization's AI queue, and then the row of the check: a question
// goes into the queue in the transaction that links it to its run.
type AIChecks struct{ q *AIWorkQueue }

// NewAIChecks returns the store.
func NewAIChecks(db *DB) *AIChecks { return &AIChecks{q: NewAIWorkQueue(db)} }

var _ aicheck.Store = (*AIChecks)(nil)

// aiCheckAlone is how long a check goes on while nobody who may run it opens it.
const aiCheckAlone = `interval '72 hours'`

// aiCheckCareful is how long few questions are asked at once after the model
// answered too few, unless it is steady before.
const aiCheckCareful = `interval '2 hours'`

// aiQuestionTries: a question that failed so often goes to a person.
const aiQuestionTries = 2

// aiQuestionExcused is how long ends of a question count for the connection once
// it was the connection. After that the question answers for itself, or a check
// with many bad ones would never end.
const aiQuestionExcused = `interval '12 hours'`

func closedForAICheck() any {
	closed := vulnerability.ClosedFindingStatuses()
	out := make([]string, 0, len(closed))
	for _, s := range closed {
		out = append(out, string(s))
	}
	return pq.Array(out)
}

func checkIDs(ids []shared.ID) any {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return pq.Array(out)
}

func (r *AIChecks) locked(ctx context.Context, tenant shared.ID, f func(*sql.Tx) error) error {
	return r.q.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockAIQueueOf(ctx, tx, tenant); err != nil {
			return err
		}
		return f(tx)
	})
}

// Create implements aicheck.Store.
func (r *AIChecks) Create(ctx context.Context, c aicheck.New, findings []shared.ID) (known int, err error) {
	if len(findings) == 0 || len(findings) > aicheck.MaxFindings {
		return 0, fmt.Errorf("%w: a check takes 1 to %d findings", shared.ErrValidation, aicheck.MaxFindings)
	}
	if err := c.Hours.Valid(); err != nil {
		return 0, fmt.Errorf("%w: the hours need two different times of the day and a time zone", shared.ErrValidation)
	}
	var from, to, zone any
	if c.Hours != (aicheck.Hours{}) {
		from, to, zone = c.Hours.From, c.Hours.To, c.Hours.Zone.String()
	}
	level := "advise"
	if c.Prepare {
		level = "prepare"
	}
	// Without the organization's queue lock: a check that is being made holds no
	// finding yet, each is judged again when it would be asked, and a press must
	// not wait while 20,000 findings are written.
	err = r.q.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ai_checks (id, tenant_id, started_by, level, again, limit_tokens, hours_from, hours_to, hours_zone, without_proof)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			c.ID.String(), c.Tenant.String(), c.Person.String(), level, c.Again, c.LimitTokens, from, to, zone, c.WithoutProof); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO ai_check_findings (check_id, finding_id, tenant_id, left_out)
			SELECT $1, f.id, f.tenant_id, CASE WHEN f.asset_out_of_scope THEN $4 WHEN f.status = ANY($5) THEN $6 WHEN `+aiCheckElsewhere+` THEN $7 END
			FROM findings f WHERE f.tenant_id = $2 AND f.id = ANY($3::uuid[])`,
			c.ID.String(), c.Tenant.String(), checkIDs(findings), aicheck.LeftOutHidden, closedForAICheck(), aicheck.LeftOutClosed, aicheck.LeftOutWithAI)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if known = int(n); err == nil && known == 0 {
			return shared.ErrNotFound // nothing to check: no check is left behind
		}
		return err
	})
	return known, err
}

// aiCheckElsewhere: another work has the finding f. The work being made or
// prepared is not one that has it yet.
const aiCheckElsewhere = `EXISTS (SELECT 1` + aiWorkHas + ` AND hc.tenant_id = f.tenant_id AND hc.finding_id = f.id)`

// Unprepared implements aicheck.Store.
func (r *AIChecks) Unprepared(ctx context.Context, tenant, check shared.ID, n int) ([]shared.ID, error) {
	return scanCheckIDs(r.q.db.QueryContext(ctx, `
		SELECT c.finding_id::text FROM ai_check_findings c
		WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.left_out IS NULL AND c.question_id IS NULL
		ORDER BY c.finding_id LIMIT $3`, tenant.String(), check.String(), n))
}

func scanCheckIDs(rows *sql.Rows, err error) (out []shared.ID, _ error) {
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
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

// Prepare implements aicheck.Store.
func (r *AIChecks) Prepare(ctx context.Context, tenant, check shared.ID, items []aicheck.Item) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		s, err := loadAICheck(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		if s.State != aicheck.StatePreparing {
			return aicheck.ErrNotNow
		}
		for _, it := range items {
			if it.LeftOut != "" {
				if err := leaveOutOfAICheck(ctx, tx, tenant, check, it.Finding, it.LeftOut, it.Kind); err != nil {
					return err
				}
				continue
			}
			var question string
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, tokens) VALUES ($1, $2, $3, $4, 0, $5)
				ON CONFLICT (check_id, key) DO UPDATE SET tokens = GREATEST(ai_check_questions.tokens, EXCLUDED.tokens) RETURNING id::text`,
				shared.NewID().String(), check.String(), tenant.String(), it.Key, it.Tokens).Scan(&question); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
				UPDATE ai_check_findings SET question_id = $4, kind = $5, tool = $6, check_name = $7, parameter = $8, input = $9, this_only = $10, no_ground = NULLIF($11, '')
				WHERE tenant_id = $1 AND check_id = $2 AND finding_id = $3 AND left_out IS NULL`,
				tenant.String(), check.String(), it.Finding.String(), question, it.Kind, it.Tool, it.Check, it.Parameter, it.Input, it.ThisOnly, string(it.NoGround)); err != nil {
				return err
			}
		}
		return nil
	})
}

func leaveOutOfAICheck(ctx context.Context, tx *sql.Tx, tenant, check, finding shared.ID, why, kind string) error {
	_, err := tx.ExecContext(ctx, `UPDATE ai_check_findings SET left_out = $4, kind = COALESCE(NULLIF($5, ''), kind) WHERE tenant_id = $1 AND check_id = $2 AND finding_id = $3 AND left_out IS NULL AND verdict IS NULL`,
		tenant.String(), check.String(), finding.String(), why, kind)
	return err
}

// PrepareWith implements aicheck.Store. Nothing was asked yet, so no answer is
// lost: those of earlier checks are taken over again.
func (r *AIChecks) PrepareWith(ctx context.Context, tenant, check shared.ID, fingerprint string) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error { return prepareAICheckAnew(ctx, tx, tenant, check, fingerprint) })
}

func prepareAICheckAnew(ctx context.Context, tx *sql.Tx, tenant, check shared.ID, fingerprint string) error {
	s, err := loadAICheck(ctx, tx, tenant, check)
	if err != nil {
		return err
	}
	if s.State != aicheck.StatePreparing && s.State != aicheck.StateReady {
		return aicheck.ErrNotNow
	}
	if _, err := tx.ExecContext(ctx, `
			UPDATE ai_check_findings c SET question_id = NULL, no_ground = NULL, in_trial = false, this_only = false, run_id = NULL, verdict = NULL,
			       why = NULL, reason_key = NULL, answered_at = NULL,
			       left_out = CASE WHEN f.asset_out_of_scope THEN $3 WHEN f.status = ANY($4) THEN $5 WHEN `+aiCheckElsewhere+` THEN $6 END
			FROM findings f WHERE c.tenant_id = $1 AND c.check_id = $2 AND f.tenant_id = c.tenant_id AND f.id = c.finding_id
			  AND (c.question_id IS NOT NULL OR c.left_out IS NOT NULL)`,
		tenant.String(), check.String(), aicheck.LeftOutHidden, closedForAICheck(), aicheck.LeftOutClosed, aicheck.LeftOutWithAI); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ai_check_questions WHERE tenant_id = $1 AND check_id = $2`, tenant.String(), check.String()); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE ai_checks SET state = 'preparing', prepared_with = $3 WHERE tenant_id = $1 AND id = $2`,
		tenant.String(), check.String(), fingerprint)
	return err
}

// Reuse implements aicheck.Store. An answer of a trial that nobody has judged
// stays out: it would tell the person what they are to say by themselves.
func (r *AIChecks) Reuse(ctx context.Context, tenant, check shared.ID, fingerprint string) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		s, err := loadAICheck(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		if s.State != aicheck.StatePreparing {
			return aicheck.ErrNotNow
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE ai_check_findings c SET run_id = o.run_id, verdict = o.verdict, why = o.why, reason_key = o.reason_key, answered_at = o.answered_at
			FROM (
				SELECT DISTINCT ON (n.finding_id) n.finding_id, e.run_id, e.verdict, e.why, e.reason_key, e.answered_at
				FROM ai_check_findings n
				JOIN ai_check_findings e ON e.tenant_id = n.tenant_id AND e.finding_id = n.finding_id AND e.check_id <> n.check_id AND e.input = n.input
				JOIN ai_checks k ON k.tenant_id = e.tenant_id AND k.id = e.check_id AND k.connection = $3
				WHERE n.tenant_id = $1 AND n.check_id = $2 AND n.left_out IS NULL AND n.verdict IS NULL AND n.question_id IS NOT NULL AND NOT n.this_only
				  AND e.verdict IS NOT NULL AND e.run_id IS NOT NULL AND e.left_out IS NULL AND NOT e.this_only AND e.why IS DISTINCT FROM 'no_answer'
				  AND (NOT e.in_trial OR EXISTS (SELECT 1 FROM ai_check_judgements j WHERE j.tenant_id = e.tenant_id AND j.check_id = e.check_id AND j.finding_id = e.finding_id))
				ORDER BY n.finding_id, e.answered_at DESC, e.check_id
			) o
			WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.finding_id = o.finding_id`, tenant.String(), check.String(), fingerprint); err != nil {
			return err
		}
		// Without ended_at: nothing was asked for it.
		_, err = tx.ExecContext(ctx, `
			UPDATE ai_check_questions q SET state = 'answered' WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.state = 'waiting'
			  AND EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.question_id = q.id AND c.verdict IS NOT NULL)
			  AND NOT EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.question_id = q.id AND c.verdict IS NULL AND c.left_out IS NULL)`,
			tenant.String(), check.String())
		return err
	})
}

// Ready implements aicheck.Store.
func (r *AIChecks) Ready(ctx context.Context, tenant, check shared.ID) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		s, err := loadAICheck(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		if s.State != aicheck.StatePreparing {
			return aicheck.ErrNotNow
		}
		if err := answerHiddenOfAICheck(ctx, tx, tenant, check); err != nil {
			return err
		}
		all, question, err := aiCheckCandidates(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		// A question stands where the most dangerous of its findings does.
		slices.SortStableFunc(all, func(a, b aicheck.Candidate) int {
			switch {
			case aicheck.Before(a, b):
				return -1
			case aicheck.Before(b, a):
				return 1
			}
			return 0
		})
		var ids []string
		seen := map[string]bool{}
		for _, c := range all {
			if q := question[c.Finding]; !seen[q] {
				seen[q], ids = true, append(ids, q)
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE ai_check_questions q SET place = o.n FROM unnest($3::uuid[]) WITH ORDINALITY AS o(id, n)
			WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.id = o.id`, tenant.String(), check.String(), pq.Array(ids)); err != nil {
			return err
		}
		if err := pickAITrial(ctx, tx, tenant, check, all); err != nil {
			return err
		}
		next := aicheck.StateReady
		if len(all) == 0 {
			next = aicheck.StateDone
		}
		_, err = tx.ExecContext(ctx, `UPDATE ai_checks SET state = $3, ended_at = CASE WHEN $3 = 'done' THEN now() END WHERE tenant_id = $1 AND id = $2`,
			tenant.String(), check.String(), string(next))
		return err
	})
}

// answerHiddenOfAICheck gives the findings whose value is hidden to a person at
// once: no model is asked about them, so nothing has to wait for one.
func answerHiddenOfAICheck(ctx context.Context, tx *sql.Tx, tenant, check shared.ID) error {
	if _, err := tx.ExecContext(ctx, `
		UPDATE ai_check_questions q SET state = 'answered' WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.state = 'waiting'
		  AND EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.question_id = q.id AND c.no_ground = 'value_hidden' AND c.left_out IS NULL)`,
		tenant.String(), check.String()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE ai_check_findings SET verdict = $3, why = $4, answered_at = now()
		WHERE tenant_id = $1 AND check_id = $2 AND no_ground = 'value_hidden' AND left_out IS NULL AND verdict IS NULL`,
		tenant.String(), check.String(), string(aicheck.CannotTell), string(aicheck.WhyValueHidden))
	return err
}

// aiCheckCandidates reads the findings that are still to be asked.
func aiCheckCandidates(ctx context.Context, tx *sql.Tx, tenant, check shared.ID) (all []aicheck.Candidate, question map[shared.ID]string, err error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT c.finding_id::text, q.id::text, COALESCE(c.kind, ''), COALESCE(c.check_name, ''), f.severity, COALESCE(f.is_in_kev, false),
		       extract(epoch FROM now() - f.created_at)::bigint, COALESCE(c.no_ground = 'value_hidden', false)
		FROM ai_check_findings c
		`+aiCheckFindingByKey+` AND NOT f.asset_out_of_scope
		JOIN ai_check_questions q ON q.tenant_id = c.tenant_id AND q.id = c.question_id AND q.state IN ('waiting', 'asked')
		WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.left_out IS NULL AND c.verdict IS NULL ORDER BY c.finding_id`, tenant.String(), check.String())
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	question = map[shared.ID]string{}
	for rows.Next() {
		var c aicheck.Candidate
		var id, q string
		if err := rows.Scan(&id, &q, &c.Kind, &c.Check, &c.Severity, &c.Exploited, &c.Age, &c.Hidden); err != nil {
			return nil, nil, err
		}
		if c.Finding, err = shared.IDFromString(id); err != nil {
			return nil, nil, err
		}
		question[c.Finding], all = q, append(all, c)
	}
	return all, question, rows.Err()
}

// aiCheckSeed makes the choice of a trial the same after a restart.
func aiCheckSeed(check shared.ID) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(check.String()))
	return h.Sum64()
}

// pickAITrial makes a trial of these findings, and ends an earlier one.
func pickAITrial(ctx context.Context, tx *sql.Tx, tenant, check shared.ID, all []aicheck.Candidate) error {
	trial := make([]shared.ID, 0, aicheck.TrialSize)
	for _, c := range aicheck.Trial(all, aicheck.TrialSize, aiCheckSeed(check)) {
		trial = append(trial, c.Finding)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ai_check_findings SET in_trial = (finding_id = ANY($3::uuid[]))
		WHERE tenant_id = $1 AND check_id = $2 AND in_trial <> (finding_id = ANY($3::uuid[]))`, tenant.String(), check.String(), checkIDs(trial)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE ai_check_questions q SET in_trial = EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.question_id = q.id AND c.in_trial)
		WHERE q.tenant_id = $1 AND q.check_id = $2`, tenant.String(), check.String())
	return err
}

type aiCheckReader interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// loadAICheck reads a check. In a transaction it holds the row to its end.
func loadAICheck(ctx context.Context, db aiCheckReader, tenant, check shared.ID) (*aicheck.Stored, error) {
	lock := ""
	if _, ok := db.(*sql.Tx); ok {
		lock = " FOR UPDATE OF k"
	}
	var (
		s                      = aicheck.Stored{ID: check, Tenant: tenant}
		held, by, runner, zone sql.NullString
		connection, model      sql.NullString
		preparedWith           sql.NullString
		from, to               sql.NullInt64
		heldSince, tryAt       sql.NullTime
	)
	err := db.QueryRowContext(ctx, `
		SELECT k.state, k.held, k.held_since, k.try_at, k.refusing_since IS NOT NULL, k.seen_at < now() - `+aiCheckAlone+`, k.started_by::text, COALESCE(k.taken_over_by, k.started_by)::text, k.first_seen,
		       k.hours_from, k.hours_to, k.hours_zone, k.kinds, k.again, k.without_proof, k.level = 'prepare', k.connection, k.model, k.prepared_with, k.slow_since IS NOT NULL, COALESCE(k.careful_since > now() - `+aiCheckCareful+`, false), k.careful_since IS NOT NULL, k.last_ends,
		       k.limit_tokens, k.used_tokens,
		       (SELECT count(*) FROM ai_check_findings c WHERE c.tenant_id = k.tenant_id AND c.check_id = k.id AND c.in_trial AND c.left_out IS NULL AND c.verdict IS NOT NULL
		          AND NOT EXISTS (SELECT 1 FROM ai_check_judgements j WHERE j.tenant_id = c.tenant_id AND j.check_id = c.check_id AND j.finding_id = c.finding_id)),
		       (SELECT count(*) FROM ai_check_findings c JOIN ai_check_questions q ON q.tenant_id = c.tenant_id AND q.id = c.question_id AND (q.state = 'asked' OR q.ended_at IS NOT NULL)
		         WHERE k.state IN ('running', 'done') AND c.tenant_id = k.tenant_id AND c.check_id = k.id AND NOT c.in_trial AND c.left_out IS NULL)
		FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2`+lock, tenant.String(), check.String()).
		Scan(&s.State, &held, &heldSince, &tryAt, &s.Refusing, &s.NotOpened, &by, &runner, &s.FirstSeen, &from, &to, &zone, pq.Array(&s.Kinds), &s.Again, &s.WithoutProof, &s.Prepare,
			&connection, &model, &preparedWith, &s.Slow, &s.Careful, &s.Unsteady, &s.LastEnds, &s.LimitTokens, &s.UsedTokens, &s.TrialLeft, &s.AskedAfterTrial)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	s.Held, s.Connection, s.Model, s.PreparedWith = aicheck.Held(held.String), connection.String, model.String, preparedWith.String
	if heldSince.Valid {
		s.HeldSince = &heldSince.Time
	}
	if tryAt.Valid {
		s.TryAt = &tryAt.Time
	}
	if id := parseNullID(by); id != nil {
		s.StartedBy = *id
	}
	if id := parseNullID(runner); id != nil {
		s.Runner = *id
	}
	if zone.Valid {
		loc, err := time.LoadLocation(zone.String)
		if err != nil {
			return nil, fmt.Errorf("AI check: %w", err)
		}
		s.Hours = aicheck.Hours{From: int(from.Int64), To: int(to.Int64), Zone: loc}
	}
	return &s, nil
}

// Get implements aicheck.Store.
func (r *AIChecks) Get(ctx context.Context, tenant, check shared.ID) (*aicheck.Stored, error) {
	return loadAICheck(ctx, r.q.db, tenant, check)
}

// Counts implements aicheck.Store.
func (r *AIChecks) Counts(ctx context.Context, tenant, check shared.ID) (c aicheck.Counts, err error) {
	c.Reasons, c.Verdicts = map[string]int{}, map[aicheck.Verdict]int{}
	var known bool
	if err := r.q.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2),
		       count(*), count(*) FILTER (WHERE q.state = 'asked'), count(*) FILTER (WHERE q.state = 'waiting'),
		       count(*) FILTER (WHERE q.in_trial AND q.state = 'waiting'), count(*) FILTER (WHERE q.in_trial AND q.state = 'asked')
		FROM ai_check_questions q WHERE q.tenant_id = $1 AND q.check_id = $2`, tenant.String(), check.String()).
		Scan(&known, &c.Questions, &c.InQueue, &c.Waiting, &c.TrialWaiting, &c.TrialAsked); err != nil {
		return c, fmt.Errorf("AI check: %w", err)
	}
	if !known {
		return c, shared.ErrNotFound
	}
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT COALESCE(c.left_out, ''), COALESCE(c.verdict, ''), COALESCE(q.state = 'failed', false), count(*)
		FROM ai_check_findings c LEFT JOIN ai_check_questions q ON q.tenant_id = c.tenant_id AND q.id = c.question_id
		WHERE c.tenant_id = $1 AND c.check_id = $2 GROUP BY 1, 2, 3`, tenant.String(), check.String())
	if err != nil {
		return c, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var why, verdict string
		var failed bool
		var n int
		if err := rows.Scan(&why, &verdict, &failed, &n); err != nil {
			return c, err
		}
		c.Total += n
		switch {
		case verdict != "":
			c.Answered += n
			c.Verdicts[aicheck.Verdict(verdict)] += n
		case why != "":
			c.LeftOut += n
			c.Reasons[why] += n
		case failed:
			c.Failed += n
		}
	}
	return c, rows.Err()
}

// Change implements aicheck.Store.
func (r *AIChecks) Change(ctx context.Context, tenant, check shared.ID, step func(*aicheck.Check) error) (out *aicheck.Stored, err error) {
	err = r.locked(ctx, tenant, func(tx *sql.Tx) error {
		out, err = changeAICheck(ctx, tx, tenant, check, step)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func changeAICheck(ctx context.Context, tx *sql.Tx, tenant, check shared.ID, step func(*aicheck.Check) error) (*aicheck.Stored, error) {
	s, err := loadAICheck(ctx, tx, tenant, check)
	if err != nil {
		return nil, err
	}
	before := s.Check
	if err := step(&s.Check); err != nil {
		return nil, err
	}
	if s.Check == before {
		return s, nil
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE ai_checks SET state = $3, held = NULLIF($4, ''), first_seen = $5,
		       refusing_since = CASE WHEN $6 THEN COALESCE(refusing_since, now()) END, try_at = CASE WHEN $4 = 'provider' OR ($4 = 'model_away' AND $6) THEN try_at END,
		       held_since = CASE WHEN $4 = '' THEN NULL WHEN held IS NULL OR ($4 = 'not_opened' AND held <> $4) THEN now() ELSE held_since END,
		       away_since = CASE $4 WHEN '' THEN away_since WHEN 'model_away' THEN COALESCE(away_since, now()) END,
		       continued_at = CASE WHEN held IS NOT NULL AND $4 = '' THEN now() ELSE continued_at END,
		       started_at = CASE WHEN $3 = 'trial' THEN COALESCE(started_at, now()) ELSE started_at END,
		       ended_at = CASE WHEN $3 IN ('done', 'stopped') THEN COALESCE(ended_at, now()) END
		WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), string(s.State), string(s.Held), s.FirstSeen, s.Refusing); err != nil {
		return nil, err
	}
	switch {
	case before.Held != "" && s.Held == "":
		if _, err := tx.ExecContext(ctx, `UPDATE ai_check_questions SET refused = 0 WHERE tenant_id = $1 AND check_id = $2 AND refused > 0`, tenant.String(), check.String()); err != nil {
			return nil, err
		}
		if before.Held == aicheck.HeldChanged {
			all, _, err := aiCheckCandidates(ctx, tx, tenant, check)
			if err != nil {
				return nil, err
			}
			if err := pickAITrial(ctx, tx, tenant, check, all); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE ai_checks SET connection = NULL, model = NULL, sends = NULL WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String()); err != nil {
				return nil, err
			}
			s.Connection, s.Model = "", ""
		}
	case (before.Asks() || before.ContinuesByItself()) && !s.Asks() && (!s.ContinuesByItself() || s.Held == aicheck.HeldProvider):
		if err := takeBackAICheck(ctx, tx, s); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// takeBackAICheck takes the check off the runs that have not begun. One that
// somebody else asked for goes on for them.
func takeBackAICheck(ctx context.Context, tx *sql.Tx, s *aicheck.Stored) error {
	if s.Runner.IsZero() {
		return nil
	}
	var runs []string
	if err := tx.QueryRowContext(ctx, `
		WITH mine AS (
			SELECT r.id FROM ai_check_questions q JOIN ai_triage_results r ON r.tenant_id = q.tenant_id AND r.id = q.run_id AND r.status = 'pending'
			JOIN ai_triage_waiters w ON w.tenant_id = r.tenant_id AND w.run_id = r.id AND w.user_id = $3 AND w.lane = `+aiQueueOfChecks+`
			WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.state = 'asked' ORDER BY r.id FOR UPDATE OF r)
		SELECT array_agg(mine.id::text) FROM mine`, s.Tenant.String(), s.ID.String(), s.Runner.String()).Scan(pq.Array(&runs)); err != nil {
		return err
	}
	for _, run := range runs {
		if err := withdrawAIRun(ctx, tx, s.Tenant, s.Runner, run); err != nil {
			return err
		}
	}
	return nil
}

func anotherAICheckRuns(ctx context.Context, tx *sql.Tx, tenant, check shared.ID) (on bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ai_checks k WHERE k.tenant_id = $1 AND k.id <> $2 AND k.state IN ('trial', 'review', 'running'))`,
		tenant.String(), check.String()).Scan(&on)
	return on, err
}

// Start implements aicheck.Store.
func (r *AIChecks) Start(ctx context.Context, tenant, check shared.ID) (out *aicheck.Stored, err error) {
	err = r.locked(ctx, tenant, func(tx *sql.Tx) error {
		busy, err := anotherAICheckRuns(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		if !busy {
			out, err = changeAICheck(ctx, tx, tenant, check, (*aicheck.Check).Start)
			return err
		}
		if out, err = loadAICheck(ctx, tx, tenant, check); err != nil {
			return err
		}
		if out.State != aicheck.StateReady && out.State != aicheck.StateLine {
			return aicheck.ErrNotNow
		}
		out.State = aicheck.StateLine
		_, err = tx.ExecContext(ctx, `UPDATE ai_checks SET state = 'in_line', lined_up_at = COALESCE(lined_up_at, clock_timestamp()) WHERE tenant_id = $1 AND id = $2`,
			tenant.String(), check.String())
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Seen implements aicheck.Store.
func (r *AIChecks) Seen(ctx context.Context, tenant, check shared.ID) error {
	if _, err := r.q.db.ExecContext(ctx, `UPDATE ai_checks SET seen_at = now() WHERE tenant_id = $1 AND id = $2 AND seen_at < now() - interval '1 hour'`,
		tenant.String(), check.String()); err != nil {
		return fmt.Errorf("AI check: %w", err)
	}
	return nil
}

// NextInLine implements aicheck.Store.
func (r *AIChecks) NextInLine(ctx context.Context, tenant shared.ID) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		var s string
		err := tx.QueryRowContext(ctx, `
			SELECT k.id::text FROM ai_checks k WHERE k.tenant_id = $1 AND k.state = 'in_line'
			  AND NOT EXISTS (SELECT 1 FROM ai_checks o WHERE o.tenant_id = $1 AND o.state IN ('trial', 'review', 'running'))
			ORDER BY k.lined_up_at, k.id LIMIT 1`, tenant.String()).Scan(&s)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		check, err := shared.IDFromString(s)
		if err != nil {
			return err
		}
		_, err = changeAICheck(ctx, tx, tenant, check, (*aicheck.Check).Start)
		return err
	})
}

// Run implements aicheck.Store.
func (r *AIChecks) Run(ctx context.Context, tenant, check shared.ID, kinds []string) (out *aicheck.Stored, err error) {
	if len(kinds) == 0 {
		return nil, fmt.Errorf("%w: choose at least one kind of finding", shared.ErrValidation)
	}
	err = r.locked(ctx, tenant, func(tx *sql.Tx) error {
		if out, err = changeAICheck(ctx, tx, tenant, check, (*aicheck.Check).Run); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE ai_checks SET kinds = $3 WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), pq.Array(kinds)); err != nil {
			return err
		}
		out.Kinds = kinds
		_, err = tx.ExecContext(ctx, `
			UPDATE ai_check_findings SET left_out = $4 WHERE tenant_id = $1 AND check_id = $2 AND left_out IS NULL AND verdict IS NULL AND NOT (kind = ANY($3))`,
			tenant.String(), check.String(), pq.Array(kinds), aicheck.LeftOutKind)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// TakeOver implements aicheck.Store.
func (r *AIChecks) TakeOver(ctx context.Context, tenant, check, person shared.ID) (out *aicheck.Stored, err error) {
	err = r.locked(ctx, tenant, func(tx *sql.Tx) error {
		if out, err = changeAICheck(ctx, tx, tenant, check, func(c *aicheck.Check) error {
			if c.Held != aicheck.HeldNoAccess && c.Held != aicheck.HeldNotOpened {
				return aicheck.ErrNotNow
			}
			return c.Continue()
		}); err != nil {
			return err
		}
		out.Runner = person
		_, err = tx.ExecContext(ctx, `UPDATE ai_checks SET taken_over_by = $3, seen_at = now() WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), person.String())
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetLimit implements aicheck.Store.
func (r *AIChecks) SetLimit(ctx context.Context, tenant, check shared.ID, tokens int64) error {
	if tokens <= 0 {
		return fmt.Errorf("%w: a check needs a limit of tokens", shared.ErrValidation)
	}
	res, err := r.q.db.ExecContext(ctx, `UPDATE ai_checks SET limit_tokens = $3 WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), tokens)
	if err != nil {
		return fmt.Errorf("AI check: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return shared.ErrNotFound
	}
	return nil
}

// SetConnection implements aicheck.Store.
func (r *AIChecks) SetConnection(ctx context.Context, tenant, check shared.ID, fingerprint string) error {
	_, err := r.q.db.ExecContext(ctx, `UPDATE ai_checks SET connection = $3 WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), fingerprint)
	if err != nil {
		return fmt.Errorf("AI check: %w", err)
	}
	return nil
}

// Working implements aicheck.Store. It reads every organization on purpose: the
// worker looks at each check under the rights of its own.
func (r *AIChecks) Working(ctx context.Context) (out []aicheck.Working, err error) {
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT k.tenant_id::text, k.id::text, k.state FROM ai_checks k
		WHERE k.state IN ('preparing', 'in_line', 'trial', 'running')
		   OR k.ended_at > now() - interval '2 days' AND EXISTS (SELECT 1 FROM ai_check_questions q WHERE q.tenant_id = k.tenant_id AND q.check_id = k.id AND q.state = 'asked')
		ORDER BY k.created_at, k.id`)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var w aicheck.Working
		var tenant, check string
		if err := rows.Scan(&tenant, &check, &w.State); err != nil {
			return nil, err
		}
		if w.Tenant, err = shared.IDFromString(tenant); err != nil {
			return nil, err
		}
		if w.Check, err = shared.IDFromString(check); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// Ask implements aicheck.Store.
func (r *AIChecks) Ask(ctx context.Context, tenant, check shared.ID, connection string, most int) (asked int, err error) {
	err = r.locked(ctx, tenant, func(tx *sql.Tx) error {
		s, err := loadAICheck(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		if !s.Asks() || s.Runner.IsZero() {
			return nil
		}
		var there int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ai_check_questions WHERE tenant_id = $1 AND check_id = $2 AND state = 'asked'`, tenant.String(), check.String()).Scan(&there); err != nil {
			return err
		}
		done := s.AskedAfterTrial
		for there+asked < most {
			if s.State == aicheck.StateRunning && !s.FirstSeen && done >= aicheck.FirstPart {
				return nil
			}
			question, finding, members, err := nextAIQuestion(ctx, tx, s)
			if err != nil {
				return err
			}
			if question == "" {
				return nil
			}
			if finding == "" && members > 0 { // connected agents took the rest just now
				return nil
			}
			if finding == "" { // nobody is left who needs the answer
				if _, err := tx.ExecContext(ctx, `UPDATE ai_check_questions SET state = 'answered', outcome = NULL WHERE tenant_id = $1 AND id = $2`, tenant.String(), question); err != nil {
					return err
				}
				continue
			}
			aiAgents, err := openAIAgentChecks(ctx, tx, tenant, []string{finding})
			if err != nil {
				return err
			}
			if aiAgents[finding] { // the next round looks again
				return nil
			}
			if err := askAIQuestion(ctx, tx, s, question, finding, connection); err != nil {
				return err
			}
			asked++
			done += members
		}
		return nil
	})
	return asked, err
}

// nextAIQuestion finds the next question and one of its findings, after leaving
// out those that were closed or hidden meanwhile. One agent at a time checks a
// finding: it does not choose one a connected agent checks, and passes over a
// question that has no other.
func nextAIQuestion(ctx context.Context, tx *sql.Tx, s *aicheck.Stored) (question, finding string, members int, err error) {
	err = tx.QueryRowContext(ctx, `
		WITH taken AS (
			SELECT c.question_id FROM ai_runs r`+aiAgentWorkOf+`
			JOIN ai_check_findings c ON c.tenant_id = r.tenant_id AND c.finding_id = r.subject_id AND c.left_out IS NULL AND c.verdict IS NULL
			JOIN ai_check_questions o ON o.tenant_id = c.tenant_id AND o.id = c.question_id AND o.check_id = $2
			WHERE r.tenant_id = $1 AND `+aiAgentChecks+`
			GROUP BY c.question_id
			HAVING count(*) = (SELECT count(*) FROM ai_check_findings a WHERE a.tenant_id = $1 AND a.question_id = c.question_id AND a.left_out IS NULL AND a.verdict IS NULL))
		SELECT q.id::text FROM ai_check_questions q
		WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.state = 'waiting' AND (q.in_trial OR NOT $3) AND (q.ask_from IS NULL OR q.ask_from <= now())
		  AND q.id NOT IN (SELECT question_id FROM taken WHERE question_id IS NOT NULL)
		ORDER BY q.in_trial DESC, q.place, q.id LIMIT 1`, s.Tenant.String(), s.ID.String(), s.State == aicheck.StateTrial).Scan(&question)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", 0, nil
	}
	if err != nil {
		return "", "", 0, err
	}
	// Each finding is judged at the moment it would be asked: nothing is paid
	// for one that another work has by now, or that got an answer since.
	const elsewhere = `EXISTS (SELECT 1` + aiWorkHas + ` AND hc.tenant_id = f.tenant_id AND hc.finding_id = f.id AND hc.check_id <> $6)`
	const answered = `(EXISTS (SELECT 1 FROM ai_triage_results a WHERE a.tenant_id = f.tenant_id AND a.finding_id = f.id AND a.status = 'completed'
			AND a.lane IS DISTINCT FROM ` + aiQueueOfChecks + ` AND a.completed_at > k.created_at)
		OR EXISTS (SELECT 1 FROM ai_check_findings o WHERE o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.check_id <> $6
			AND o.verdict IS NOT NULL AND o.answered_at > k.created_at))`
	// A mark made while the work had a finding has its answer: it would be paid
	// for once more.
	if _, err := tx.ExecContext(ctx, `
		WITH left_now AS (UPDATE ai_check_findings c SET left_out = CASE WHEN f.asset_out_of_scope THEN $3 WHEN f.status = ANY($5) THEN $4
			WHEN `+elsewhere+` THEN $7 ELSE $8 END
		FROM findings f, ai_checks k WHERE c.tenant_id = $1 AND c.question_id = $2 AND c.left_out IS NULL AND c.verdict IS NULL
		  AND f.tenant_id = $1 AND f.id = c.finding_id AND k.tenant_id = $1 AND k.id = $6
		  AND (f.asset_out_of_scope OR f.status = ANY($5) OR `+elsewhere+` OR `+answered+`)
		RETURNING c.finding_id, c.left_out)
		DELETE FROM ai_triage_marks WHERE tenant_id = $1 AND finding_id IN (SELECT finding_id FROM left_now WHERE left_out = $8)`,
		s.Tenant.String(), question, aicheck.LeftOutHidden, aicheck.LeftOutClosed, closedForAICheck(), s.ID.String(), aicheck.LeftOutWithAI, aicheck.LeftOutAnswered); err != nil {
		return "", "", 0, err
	}
	var first sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT count(*), min(c.finding_id::text) FILTER (WHERE NOT EXISTS (
			SELECT 1 FROM ai_runs r`+aiAgentWorkOf+` WHERE r.tenant_id = c.tenant_id AND r.subject_id = c.finding_id AND `+aiAgentChecks+`)) FROM ai_check_findings c
		WHERE c.tenant_id = $1 AND c.question_id = $2 AND c.left_out IS NULL AND c.verdict IS NULL`, s.Tenant.String(), question).Scan(&members, &first)
	return question, first.String, members, err
}

// askAIQuestion puts a question into the queue for the person whose rights the
// check has. A run the finding has already answers it too.
func askAIQuestion(ctx context.Context, tx *sql.Tx, s *aicheck.Stored, question, finding, connection string) error {
	live, err := liveAIRuns(ctx, tx, s.Tenant, []string{finding})
	if err != nil {
		return err
	}
	run := live[finding]
	if run == "" {
		run = shared.NewID().String()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, requested_by, requested_at, status, lane, connection, due_at)
			VALUES ($1, $2, $3, `+aiQueueTypeOfLane+`, $5, clock_timestamp(), 'pending', $4, $6, now())`,
			run, s.Tenant.String(), finding, aitriage.LaneCheck, s.Runner.String(), connection); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ai_triage_waiters (run_id, tenant_id, user_id, lane) VALUES ($1, $2, $3, $4) ON CONFLICT (run_id, user_id) DO NOTHING`,
		run, s.Tenant.String(), s.Runner.String(), aitriage.LaneCheck); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE ai_check_questions SET state = 'asked', run_id = $3 WHERE tenant_id = $1 AND id = $2`, s.Tenant.String(), question, run)
	return err
}

// Ended implements aicheck.Store.
func (r *AIChecks) Ended(ctx context.Context, tenant, check shared.ID) (out []aicheck.Question, err error) {
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT q.id::text, COALESCE(r.id::text, ''), COALESCE(r.finding_id::text, ''), q.in_trial, COALESCE(r.status = 'completed', false), COALESCE(r.error_message, ''),
		       COALESCE(r.prompt_tokens + r.completion_tokens, 0), COALESCE(r.llm_model, ''), COALESCE(v.verdict, ''), COALESCE(v.why, ''), COALESCE(v.reasons->0->>'quote', ''),
		       q.strikes, q.refused, COALESCE(q.excused_since < now() - `+aiQuestionExcused+`, false),
		       COALESCE(r.status = 'failed', false) AND EXISTS (SELECT 1 FROM ai_check_questions o
		         WHERE o.tenant_id = q.tenant_id AND o.check_id = q.check_id AND o.outcome = 'answered' AND o.ended_at > r.requested_at)
		FROM ai_check_questions q
		LEFT JOIN ai_triage_results r ON r.tenant_id = q.tenant_id AND r.id = q.run_id
		LEFT JOIN ai_triage_verdicts v ON v.tenant_id = q.tenant_id AND v.run_id = q.run_id
		WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.state = 'asked' AND (r.id IS NULL OR r.status IN ('completed', 'failed'))
		ORDER BY r.completed_at, q.id`, tenant.String(), check.String())
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var q aicheck.Question
		var id, run, finding string
		if err := rows.Scan(&id, &run, &finding, &q.InTrial, &q.Done, &q.Code, &q.Tokens, &q.Model, &q.Verdict, &q.Why, &q.Quote, &q.Strikes, &q.Refused, &q.Excused, &q.Others); err != nil {
			return nil, err
		}
		q.Alone = q.Excused || q.Strikes > 0
		if q.ID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		if run != "" {
			if q.Run, err = shared.IDFromString(run); err != nil {
				return nil, err
			}
			if q.Finding, err = shared.IDFromString(finding); err != nil {
				return nil, err
			}
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// Members implements aicheck.Store.
func (r *AIChecks) Members(ctx context.Context, tenant, question shared.ID) (out []aicheck.Member, err error) {
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT c.finding_id::text, COALESCE(c.input, '') FROM ai_check_findings c
		WHERE c.tenant_id = $1 AND c.question_id = $2 AND c.left_out IS NULL AND c.verdict IS NULL ORDER BY c.finding_id::text`, tenant.String(), question.String())
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var m aicheck.Member
		var id string
		if err := rows.Scan(&id, &m.Input); err != nil {
			return nil, err
		}
		if m.Finding, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Settle implements aicheck.Store.
func (r *AIChecks) Settle(ctx context.Context, tenant, check shared.ID, s aicheck.Settled) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		q := s.Question
		res, err := tx.ExecContext(ctx, `
			UPDATE ai_check_questions SET outcome = $5,
			       ended_at = CASE WHEN $9 AND strikes > 0 THEN ended_at ELSE clock_timestamp() END,
			       strikes = strikes + CASE WHEN $9 THEN 1 ELSE 0 END,
			       ask_from = clock_timestamp() + make_interval(secs => NULLIF($7::float8, 0)),
			       failures = failures + CASE WHEN $5 = 'failed' THEN 1 ELSE 0 END,
			       refused = CASE $5 WHEN 'refused' THEN refused + 1 WHEN 'not_asked' THEN refused ELSE 0 END,
			       state = CASE WHEN $5 = 'answered' THEN 'answered' WHEN $5 = 'failed' AND failures + 1 >= $6 OR $9 AND strikes + 1 >= $8 THEN 'failed' ELSE 'waiting' END
			WHERE tenant_id = $1 AND check_id = $2 AND id = $3 AND state = 'asked' AND ($4::uuid IS NULL AND NOT EXISTS (SELECT 1 FROM ai_triage_results r WHERE r.tenant_id = $1 AND r.id = run_id) OR run_id = $4)`,
			tenant.String(), check.String(), q.ID.String(), nullIDValue(q.Run), string(s.Outcome), aiQuestionTries, s.Later.Seconds(), aicheck.Strikes, s.Strike)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		end := ""
		switch {
		case s.Unanswered || s.Outcome == aicheck.Refused:
			end = aicheck.EndNone
		case s.Outcome == aicheck.Answered:
			end = aicheck.EndAnswered
		case s.Outcome == aicheck.Failed:
			end = aicheck.EndUnusable
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_checks SET used_tokens = used_tokens + $3, last_ends = right(last_ends || $6, 20), away_since = CASE WHEN $5 = 'answered' THEN NULL ELSE away_since END, model = COALESCE(model, CASE WHEN $5 = 'answered' THEN NULLIF($4, '') END) WHERE tenant_id = $1 AND id = $2`,
			tenant.String(), check.String(), q.Tokens, q.Model, string(s.Outcome), end); err != nil {
			return err
		}
		for f, why := range s.LeftOut {
			if err := leaveOutOfAICheck(ctx, tx, tenant, check, f, why, ""); err != nil {
				return err
			}
		}
		if s.Outcome != aicheck.Answered {
			return nil
		}
		// What waited to be asked again after this work is answered now.
		if _, err := tx.ExecContext(ctx, `DELETE FROM ai_triage_marks WHERE tenant_id = $1 AND finding_id = ANY($2::uuid[])`,
			tenant.String(), checkIDs(s.Answered)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE ai_check_findings SET run_id = $4, verdict = $5, why = NULLIF($6, ''), reason_key = NULLIF($7, ''), answered_at = now()
			WHERE tenant_id = $1 AND question_id = $2 AND finding_id = ANY($3::uuid[]) AND left_out IS NULL AND verdict IS NULL`,
			tenant.String(), q.ID.String(), checkIDs(s.Answered), q.Run.String(), string(q.Verdict), string(q.Why), s.Reason); err != nil {
			return err
		}
		for _, m := range s.Apart {
			if err := askAIQuestionApart(ctx, tx, tenant, check, q.ID, m); err != nil {
				return err
			}
		}
		return nil
	})
}

// askApart gives a finding a question of its own, at the place of the one it
// was in.
func askAIQuestionApart(ctx context.Context, tx *sql.Tx, tenant, check, from shared.ID, m aicheck.Member) error {
	id := shared.NewID().String()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, in_trial)
		SELECT $4::uuid, q.check_id, q.tenant_id, 'apart:' || $4::uuid::text, q.place,
		       EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.finding_id = $5 AND c.in_trial)
		FROM ai_check_questions q WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.id = $3`,
		tenant.String(), check.String(), from.String(), id, m.Finding.String()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		UPDATE ai_check_findings SET question_id = $5, input = $6 WHERE tenant_id = $1 AND check_id = $2 AND question_id = $3 AND finding_id = $4 AND verdict IS NULL`,
		tenant.String(), check.String(), from.String(), m.Finding.String(), id, m.Input)
	return err
}

// KeepVerdict stores the answer of a run. A run that is done again has one
// answer, the last.
func (r *AIChecks) KeepVerdict(ctx context.Context, tenant, run shared.ID, v aicheck.Kept) error {
	reasons, err := json.Marshal(append([]aicheck.Reason{}, v.Reasons...))
	if err != nil {
		return err
	}
	missing, err := json.Marshal(append([]string{}, v.Missing...))
	if err != nil {
		return err
	}
	cut, err := json.Marshal(append([]string{}, v.Cut...))
	if err != nil {
		return err
	}
	// A worker whose claim ended does not write over the one that has the run now.
	claim, _ := aitriage.ClaimOf(ctx)
	res, err := r.q.db.ExecContext(ctx, `
		INSERT INTO ai_triage_verdicts (run_id, tenant_id, verdict, why, reasons, missing, second, cut, first_verdict, question_version, answered_by, second_answered_by, asked_as)
		SELECT r.id, r.tenant_id, $4, NULLIF($5, ''), $6, $7, NULLIF($8, ''), $9, NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, ''), NULLIF($13, ''),
		       (SELECT a.name FROM findings f JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id WHERE f.tenant_id = r.tenant_id AND f.id = r.finding_id)
		FROM ai_triage_results r
		WHERE r.tenant_id = $1 AND r.id = $2 AND r.claims = $3 AND r.status = 'processing'
		ON CONFLICT (run_id) DO UPDATE SET verdict = EXCLUDED.verdict, why = EXCLUDED.why, reasons = EXCLUDED.reasons,
			missing = EXCLUDED.missing, second = EXCLUDED.second, cut = EXCLUDED.cut,
			first_verdict = EXCLUDED.first_verdict, question_version = EXCLUDED.question_version, answered_by = EXCLUDED.answered_by,
			second_answered_by = EXCLUDED.second_answered_by, asked_as = EXCLUDED.asked_as, created_at = now()`,
		tenant.String(), run.String(), claim.Claim, string(v.Verdict), string(v.Why), reasons, missing, string(v.Second), cut,
		string(v.First), v.Question, v.Model, v.SecondModel)
	if err != nil {
		return fmt.Errorf("AI check: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("%w: the run is somebody else's", shared.ErrConflict)
	}
	return nil
}

// SetSlow implements aicheck.Store.
func (r *AIChecks) SetSlow(ctx context.Context, tenant, check shared.ID, slow bool) error {
	_, err := r.q.db.ExecContext(ctx, `
		UPDATE ai_checks SET slow_since = CASE WHEN $3 THEN COALESCE(slow_since, now()) END WHERE tenant_id = $1 AND id = $2`,
		tenant.String(), check.String(), slow)
	return err
}

// SetCareful implements aicheck.Store.
func (r *AIChecks) SetCareful(ctx context.Context, tenant, check shared.ID, careful bool) error {
	_, err := r.q.db.ExecContext(ctx, `UPDATE ai_checks SET careful_since = CASE WHEN $3 THEN now() END WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), careful)
	return err
}

// SetTryAt implements aicheck.Store.
func (r *AIChecks) SetTryAt(ctx context.Context, tenant, check shared.ID, at time.Time) error {
	_, err := r.q.db.ExecContext(ctx, `UPDATE ai_checks SET try_at = $3 WHERE tenant_id = $1 AND id = $2
		AND refusing_since IS NOT NULL AND held IN ('provider', 'model_away')`, tenant.String(), check.String(), at)
	return err
}

// TakeTry implements aicheck.Store. It names no organization: the connection of
// the platform is shared, and all that is stored is whether it answers.
func (r *AIChecks) TakeTry(ctx context.Context, connection string, now, until, since, saved time.Time) (t aicheck.Try, err error) {
	err = r.q.db.QueryRowContext(ctx, `
		WITH took AS (
			INSERT INTO ai_connection_tries AS t (connection, tried_at, next_at) VALUES ($1, $2, $3)
			ON CONFLICT (connection) DO UPDATE SET tried_at = $2, answered = NULL, away = false, next_at = $3
			WHERE (t.next_at <= $2 OR t.tried_at < $5) AND NOT (COALESCE(t.answered, false) AND t.tried_at > $4)
			RETURNING t.next_at)
		SELECT true, false, false, false, next_at FROM took
		UNION ALL
		SELECT false, t.tried_at > $4 AND COALESCE(t.answered, false), t.tried_at > $4 AND t.away,
		       t.tried_at > $4 AND NOT COALESCE(t.answered, true) AND NOT t.away, t.next_at
		FROM ai_connection_tries t WHERE t.connection = $1 AND NOT EXISTS (SELECT 1 FROM took)`,
		connection, now, until, since, saved).Scan(&t.Take, &t.Answered, &t.Away, &t.Refused, &t.Next)
	if errors.Is(err, sql.ErrNoRows) { // another check has begun this moment
		return aicheck.Try{Next: until}, nil
	}
	return t, err
}

// Tried implements aicheck.Store. What could not be asked says nothing.
func (r *AIChecks) Tried(ctx context.Context, connection string, taken time.Time, said aicheck.Tried, next time.Time) error {
	_, err := r.q.db.ExecContext(ctx, `
		UPDATE ai_connection_tries SET answered = CASE WHEN $3::boolean THEN $4::boolean END, away = $5, next_at = $6 WHERE connection = $1 AND tried_at = $2`,
		connection, taken, said.Known, said.Answered, said.Away, next)
	return err
}

// Excuse implements aicheck.Store. One that went to a person stays there.
func (r *AIChecks) Excuse(ctx context.Context, tenant, check shared.ID, questions []shared.ID) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			UPDATE ai_check_questions q SET outcome = 'not_asked', strikes = 0, ask_from = NULL, excused_since = COALESCE(q.excused_since, now())
			FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2 AND q.tenant_id = $1 AND q.check_id = $2 AND q.state = 'waiting'
			  AND (q.id = ANY($3::uuid[]) OR q.outcome = 'own_fault' AND q.ended_at > COALESCE(k.continued_at, '-infinity'))`,
			tenant.String(), check.String(), checkIDs(questions))
		return err
	})
}

// Newest implements aicheck.Store. A question the connection refused several
// times counts as often.
func (r *AIChecks) Newest(ctx context.Context, tenant, check shared.ID) (out []aicheck.Outcome, err error) {
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT COALESCE(q.outcome, ''), GREATEST(q.refused, 1) FROM ai_check_questions q JOIN ai_checks k ON k.tenant_id = q.tenant_id AND k.id = q.check_id
		WHERE q.tenant_id = $1 AND q.check_id = $2 AND q.ended_at > COALESCE(k.continued_at, '-infinity') AND q.outcome IN ('answered', 'failed', 'refused', 'own_fault')
		ORDER BY q.ended_at DESC, q.id LIMIT 20`, tenant.String(), check.String())
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var o string
		var n int
		if err := rows.Scan(&o, &n); err != nil {
			return nil, err
		}
		for range n {
			out = append(out, aicheck.Outcome(o))
		}
	}
	return out, rows.Err()
}

// aiCheckBlind: no answer of the AI about finding $3 could be seen before it is
// judged in check $2: not on the finding's page, not in another check, and not at
// an equal finding of this one, judged first or shown because the check had ended.
const aiCheckBlind = `NOT EXISTS (SELECT 1 FROM ai_triage_results r WHERE r.tenant_id = $1 AND r.finding_id = $3 AND r.status = 'completed' AND r.lane IS DISTINCT FROM ` + aiQueueOfChecks + `)
	AND NOT EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.finding_id = $3 AND c.check_id <> $2 AND c.verdict IS NOT NULL AND (NOT c.in_trial OR ` + aiCheckJudged + `))
	AND NOT EXISTS (SELECT 1 FROM ai_check_findings o JOIN ai_check_findings c ON c.tenant_id = o.tenant_id AND c.question_id = o.question_id AND c.finding_id <> o.finding_id
		WHERE o.tenant_id = $1 AND o.check_id = $2 AND o.finding_id = $3 AND c.verdict IS NOT NULL AND CASE WHEN c.in_trial THEN ` + aiCheckJudged + ` ELSE EXISTS (
			SELECT 1 FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2 AND k.state IN ('done', 'stopped')) END)`

// Judge implements aicheck.Store. SECURITY: the answer is in no other reply of
// the check before this.
func (r *AIChecks) Judge(ctx context.Context, tenant, check, finding, person shared.ID, v aicheck.Verdict) (d aicheck.Decided, err error) {
	err = r.q.inTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `
			SELECT COALESCE(c.verdict, ''), COALESCE(c.why, '') FROM ai_check_findings c
			WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.finding_id = $3 AND c.in_trial AND c.left_out IS NULL AND c.verdict IS NOT NULL`,
			tenant.String(), check.String(), finding.String()).Scan(&d.Verdict, &d.Why); errors.Is(err, sql.ErrNoRows) {
			return shared.ErrNotFound
		} else if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO ai_check_judgements (check_id, finding_id, tenant_id, judgement, person, blind) VALUES ($2, $3, $1, $4, $5, `+aiCheckBlind+`) ON CONFLICT DO NOTHING`,
			tenant.String(), check.String(), finding.String(), string(v), person.String())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return fmt.Errorf("%w: this finding was judged already", shared.ErrConflict)
		}
		return nil
	})
	if err != nil {
		return aicheck.Decided{}, err
	}
	return d, nil
}

// Judged implements aicheck.Store.
func (r *AIChecks) Judged(ctx context.Context, tenant, check shared.ID) (out []aicheck.Judged, err error) {
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT COALESCE(c.kind, ''), f.severity, COALESCE(f.is_in_kev, false), COALESCE(c.verdict, ''), j.judgement
		FROM ai_check_judgements j
		JOIN ai_check_findings c ON c.tenant_id = j.tenant_id AND c.check_id = j.check_id AND c.finding_id = j.finding_id AND c.in_trial AND c.verdict IS NOT NULL
		JOIN findings f ON f.tenant_id = j.tenant_id AND f.id = j.finding_id AND NOT f.asset_out_of_scope
		WHERE j.tenant_id = $1 AND j.check_id = $2 ORDER BY j.judged_at, j.finding_id`, tenant.String(), check.String())
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var j aicheck.Judged
		if err := rows.Scan(&j.Kind, &j.Severity, &j.Exploited, &j.AI, &j.Person); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// WeakParameter gives the weak parameter of a web finding as "place:name", empty
// when it names none. unclear: its stored key lists several parameters and none
// as its own, so it may name one and describe another.
func (r *AIChecks) WeakParameter(ctx context.Context, tenant, finding shared.ID) (parameter string, unclear bool, err error) {
	err = r.q.db.QueryRowContext(ctx, `
		SELECT COALESCE(w.param_location, '') || ':' || w.param_name,
		       COALESCE(f.identity_key->>'kind' = 'dast'
		                AND f.identity_key @? '$.fields[*] ? (@.n == "params" && @.v like_regex ",")'
		                AND NOT f.identity_key @? '$.fields[*] ? (@.n == "parameter")', false)
		FROM finding_web_locations w
		JOIN findings f ON f.tenant_id = w.tenant_id AND f.id = w.finding_id
		WHERE w.tenant_id = $1 AND w.finding_id = $2 AND w.param_name IS NOT NULL`, tenant.String(), finding.String()).Scan(&parameter, &unclear)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("AI check: %w", err)
	}
	return parameter, unclear, nil
}
