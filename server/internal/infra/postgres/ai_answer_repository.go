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
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// AIAnswers is the store of what becomes of the questions people ask the AI
// (docs/specs/ai-question-results.md).
type AIAnswers struct{ db *DB }

// NewAIAnswers returns the store.
func NewAIAnswers(db *DB) *AIAnswers { return &AIAnswers{db: db} }

var _ aitriage.Answers = (*AIAnswers)(nil)

// notOfCheck leaves out the runs of AI checks. SECURITY: a check may hold an
// answer back until a person has judged the finding, so none of its runs is read
// here, not even to say that there is one.
const notOfCheck = `lane IS DISTINCT FROM ` + aiQueueOfChecks

// aiAnswerJoins finds, for finding f, the run that waits or works, the last
// answer, the last try, and who looked at that answer.
const aiAnswerJoins = `
	LEFT JOIN LATERAL (
		SELECT r.id, r.status, CASE WHEN r.status = 'processing' THEN ''
		       WHEN EXISTS (SELECT 1 FROM ai_queue_pauses p WHERE p.scope IN (r.connection, 'org:' || r.tenant_id::text)) THEN 'paused'
		       ELSE COALESCE(r.wait_reason, '') END AS held
		FROM ai_triage_results r
		WHERE r.finding_id = f.id AND r.tenant_id = f.tenant_id AND r.status IN ('pending', 'processing') AND r.` + notOfCheck + `
		ORDER BY (r.status = 'processing') DESC, r.requested_at, r.id LIMIT 1) live ON true
	LEFT JOIN LATERAL (
		SELECT r.id, r.completed_at, lower(COALESCE(r.severity_assessment, '')) AS severity,
		       COALESCE(substring(r.metadata->>'answer' FROM '^\{"verdict":"([a-z_]+)"'), '') AS verdict
		FROM ai_triage_results r
		WHERE r.finding_id = f.id AND r.tenant_id = f.tenant_id AND r.status = 'completed' AND r.` + notOfCheck + `
		ORDER BY r.created_at DESC, r.id DESC LIMIT 1) a ON true
	LEFT JOIN LATERAL (
		SELECT r.id, r.status, r.completed_at,
		       CASE WHEN r.error_message ~ '^[a-z_]{1,64}$' THEN r.error_message ELSE 'internal_error' END AS failure
		FROM ai_triage_results r
		WHERE r.finding_id = f.id AND r.tenant_id = f.tenant_id AND r.status IN ('completed', 'failed') AND r.` + notOfCheck + `
		ORDER BY r.created_at DESC, r.id DESC LIMIT 1) try ON true
	LEFT JOIN ai_answer_looks l ON l.run_id = a.id AND l.tenant_id = f.tenant_id`

// aiAnswerState is the one map from a finding and its AI runs to a state. What a
// person decided after the answer counts as decided, whatever the answer said.
//
//nolint:gochecknoglobals // a constant built from the closed statuses
var aiAnswerState = `CASE
	WHEN live.status = 'processing' THEN 'working'
	WHEN live.held <> '' THEN 'on_hold'
	WHEN live.id IS NOT NULL THEN 'waiting'
	WHEN a.id IS NULL THEN 'no_answer'
	WHEN EXISTS (SELECT 1 FROM finding_status_approvals p
	             WHERE p.finding_id = f.id AND p.tenant_id = f.tenant_id AND p.status = 'pending' AND p.created_at >= a.completed_at) THEN 'waits_approval'
	WHEN a.verdict = 'real' AND f.status = 'false_positive' AND COALESCE(f.resolved_at < a.completed_at, true)
	     THEN CASE WHEN l.run_id IS NOT NULL THEN 'looked' ELSE 'differs_person' END
	WHEN ` + vulnerability.ClosedStatusSQL("f.status") + ` THEN 'closed'
	WHEN a.verdict = '' THEN 'older'
	WHEN a.verdict = 'likely_false_positive' THEN CASE WHEN l.run_id IS NOT NULL THEN 'looked' ELSE 'differs_scanner' END
	WHEN a.verdict <> 'real' THEN 'cannot_tell'
	WHEN a.severity NOT IN ('critical', 'high', 'medium', 'low', 'info') OR a.severity = lower(f.severity)
	     OR f.severity_overridden_at >= a.completed_at THEN 'agrees'
	WHEN l.run_id IS NOT NULL THEN 'looked'
	WHEN f.severity_overridden_at IS NOT NULL THEN 'differs_person'
	ELSE 'differs_scanner' END`

// aiAnswerGroup is the group of the list a state belongs to.
const aiAnswerGroup = `CASE WHEN s.state IN ('differs_scanner', 'differs_person') THEN 'needs_look'
	WHEN s.state IN ('waiting', 'on_hold', 'working') THEN 'working' ELSE 'finished' END`

// aiGiver finds the person run `run` is done for, as (id, name): whom the run kept
// when it was asked, else the first person who asked. A run that waits has not been
// asked yet, or not again.
func aiGiver(run string) string {
	return `LEFT JOIN LATERAL (
		SELECT g.id, g.name FROM (
			SELECT 0 AS turn, k.giver_id::text AS id, k.giver_name AS name FROM ai_triage_results k
			WHERE k.id = ` + run + ` AND k.tenant_id = $1 AND k.giver_name IS NOT NULL AND k.status <> 'pending'
			UNION ALL
			(SELECT 1, w.user_id::text, COALESCE(gu.name, '') FROM ai_triage_waiters w LEFT JOIN users gu ON gu.id = w.user_id
			 WHERE w.run_id = ` + run + ` AND w.tenant_id = $1 AND w.lane <> ` + aiQueueOfChecks + ` ORDER BY w.asked_at, w.user_id LIMIT 1)
		) g ORDER BY g.turn LIMIT 1) giver ON true`
}

func giverOf(id, name sql.NullString) *aitriage.Giver {
	if !name.Valid {
		return nil
	}
	g := &aitriage.Giver{Name: name.String}
	if p := parseNullID(id); p != nil { // else the account is gone
		g.Person = *p
	}
	return g
}

const aiLookName = `COALESCE((SELECT u.name FROM users u WHERE u.id = l.person_id), '')`

func needsLook(s aitriage.AnswerState) bool {
	return s == aitriage.StateDiffersScanner || s == aitriage.StateDiffersPerson
}

func lookOf(person sql.NullString, name string, at sql.NullTime) *aitriage.Look {
	if !at.Valid {
		return nil
	}
	l := &aitriage.Look{Name: name, At: at.Time}
	if p := parseNullID(person); p != nil {
		l.Person = *p
	}
	return l
}

// aiQuestionsSQL lists the questions; visible is what the person may open.
func aiQuestionsSQL(visible string) string {
	return `
		WITH mine AS MATERIALIZED (
			SELECT r.finding_id, max(w.asked_at) AS asked_at
			FROM ai_triage_waiters w JOIN ai_triage_results r ON r.id = w.run_id AND r.tenant_id = w.tenant_id
			WHERE w.tenant_id = $1 AND w.user_id = $2 AND w.asked_at > $3 AND w.lane <> ` + aiQueueOfChecks + ` AND r.` + notOfCheck + `
			GROUP BY r.finding_id),
		s AS MATERIALIZED (
			SELECT f.id AS finding_id, m.asked_at, ` + aiAnswerState + ` AS state, COALESCE(live.id, a.id, try.id) AS run,
			       CASE WHEN live.id IS NULL THEN a.id END AS answer, CASE WHEN live.id IS NULL THEN COALESCE(try.completed_at, a.completed_at) END AS ended,
			       CASE WHEN live.id IS NULL AND a.verdict <> 'cannot_tell' THEN a.severity ELSE '' END AS suggested,
			       CASE WHEN live.id IS NULL AND try.status = 'failed' THEN try.failure ELSE '' END AS failure
			FROM mine m
			-- The organization is compared in a way no index answers (see aiCheckFindingByKey).
			JOIN findings f ON f.id = m.finding_id AND f.tenant_id IS NOT DISTINCT FROM $1::uuid` + aiAnswerJoins + `
			WHERE NOT f.asset_out_of_scope AND ` + visible + `
			  AND ($7 = '' OR ` + aiCheckTitle + ` ILIKE $7 OR ` + aiCheckLocation + ` ILIKE $7)),
		n AS (
			SELECT count(*) FILTER (WHERE ` + aiAnswerGroup + ` = 'needs_look') AS look, count(*) FILTER (WHERE ` + aiAnswerGroup + ` = 'working') AS working,
			       count(*) FILTER (WHERE ` + aiAnswerGroup + ` = 'finished') AS finished FROM s),
		page AS (
			SELECT s.*, CASE ` + aiAnswerGroup + ` WHEN 'needs_look' THEN 1 WHEN 'working' THEN 2 ELSE 3 END AS place FROM s
			WHERE $4 = '' OR ` + aiAnswerGroup + ` = $4 ORDER BY place, s.asked_at DESC, s.finding_id LIMIT $5 OFFSET $6)
		SELECT n.look, n.working, n.finished, p.finding_id::text, COALESCE(p.run::text, ''), p.state, p.asked_at, p.ended, COALESCE(p.suggested, ''), p.failure,
		       ` + aiCheckTitle + `, ` + aiCheckLocation + `, COALESCE(f.severity, ''), l.person_id::text, ` + aiLookName + `, l.looked_at, giver.id, giver.name,
		       COALESCE((SELECT r.metadata->>'answer' FROM ai_triage_results r WHERE r.id = p.answer AND r.tenant_id = $1), '')
		FROM n LEFT JOIN page p ON true
		LEFT JOIN findings f ON f.id = p.finding_id AND f.tenant_id = $1
		LEFT JOIN ai_answer_looks l ON l.run_id = p.answer AND l.tenant_id = $1
		` + aiGiver("p.run") + `
		ORDER BY p.place, p.asked_at DESC, p.finding_id`
}

// Questions implements aitriage.Answers. SECURITY: what the person may open is
// decided here, for the rows and the numbers alike: a question about a finding
// that is not theirs any more is not there.
func (r *AIAnswers) Questions(ctx context.Context, tenant, person shared.ID, scope *shared.DataScope, of aitriage.QuestionFilter) (list []aitriage.Question, c aitriage.QuestionCounts, err error) {
	search := ""
	if of.Search != "" {
		search = wrapLikePattern(of.Search)
	}
	args := []any{tenant.String(), person.String(), of.Since, of.Group, of.Limit, of.Offset, search}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.db.QueryContext(ctx, aiQuestionsSQL(visible), args...)
	if err != nil {
		return nil, c, fmt.Errorf("AI questions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			finding, state, suggested, failure, person, giver, giverName sql.NullString
			run, name                                                    string
			asked, ended, looked                                         sql.NullTime
			q                                                            aitriage.Question
		)
		if err := rows.Scan(&c.NeedsLook, &c.Working, &c.Finished, &finding, &run, &state, &asked, &ended, &suggested, &failure,
			shown(&q.Title), &q.Location, &q.Severity, &person, &name, &looked, &giver, &giverName, &q.Written); err != nil {
			return nil, c, fmt.Errorf("AI questions: %w", err)
		}
		if !finding.Valid {
			continue // the numbers alone
		}
		if q.Finding, err = shared.IDFromString(finding.String); err != nil {
			return nil, c, err
		}
		if q.Run, err = shared.IDFromString(run); err != nil {
			return nil, c, err
		}
		q.State, q.AskedAt, q.Suggested, q.Failure = aitriage.AnswerState(state.String), asked.Time, suggested.String, failure.String
		q.NeedsLook, q.Look = needsLook(q.State), lookOf(person, name, looked)
		q.GivenBy = giverOf(giver, giverName)
		if ended.Valid {
			q.EndedAt = &ended.Time
		}
		list = append(list, q)
	}
	return list, c, rows.Err()
}

// AnswerOf implements aitriage.Answers. The caller has checked the finding.
func (r *AIAnswers) AnswerOf(ctx context.Context, tenant, finding shared.ID) (*aitriage.Answer, error) {
	var (
		a                        aitriage.Answer
		run                      string
		person, giver, giverName sql.NullString
		name                     string
		looked                   sql.NullTime
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT `+aiAnswerState+`, COALESCE(live.id, a.id, try.id)::text, l.person_id::text, `+aiLookName+`, CASE WHEN live.id IS NULL THEN l.looked_at END, f.asset_out_of_scope, giver.id, giver.name
		FROM findings f`+aiAnswerJoins+` `+aiGiver("COALESCE(live.id, a.id, try.id)")+`
		WHERE f.tenant_id = $1 AND f.id = $2 AND COALESCE(live.id, a.id, try.id) IS NOT NULL`, tenant.String(), finding.String()).
		Scan(&a.State, &run, &person, &name, &looked, &a.Hidden, &giver, &giverName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("AI answer: %w", err)
	}
	if a.Run, err = shared.IDFromString(run); err != nil {
		return nil, err
	}
	a.NeedsLook, a.Look, a.GivenBy = needsLook(a.State), lookOf(person, name, looked), giverOf(giver, giverName)
	return &a, nil
}

// KeepLook implements aitriage.Answers.
func (r *AIAnswers) KeepLook(ctx context.Context, tenant, finding, run, person shared.ID) (*aitriage.Look, bool, error) {
	var newest bool
	err := r.db.QueryRowContext(ctx, `
		SELECT NOT EXISTS (SELECT 1 FROM ai_triage_results n WHERE n.finding_id = r.finding_id AND n.tenant_id = r.tenant_id
		                   AND n.status = 'completed' AND n.`+notOfCheck+` AND (n.created_at, n.id) > (r.created_at, r.id))
		FROM ai_triage_results r
		WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.id = $3 AND r.status = 'completed' AND r.`+notOfCheck,
		tenant.String(), finding.String(), run.String()).Scan(&newest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, shared.ErrNotFound
	}
	if err != nil {
		return nil, false, fmt.Errorf("AI answer look: %w", err)
	}
	if !newest {
		return nil, false, aitriage.ErrAnswerReplaced
	}
	res, err := r.db.ExecContext(ctx, `INSERT INTO ai_answer_looks (run_id, tenant_id, person_id) VALUES ($1, $2, $3) ON CONFLICT (run_id) DO NOTHING`,
		run.String(), tenant.String(), person.String())
	if err != nil {
		return nil, false, fmt.Errorf("AI answer look: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, false, fmt.Errorf("AI answer look: %w", err)
	}
	var (
		who  sql.NullString
		name string
		at   sql.NullTime
	)
	if err := r.db.QueryRowContext(ctx, `SELECT l.person_id::text, `+aiLookName+`, l.looked_at FROM ai_answer_looks l WHERE l.tenant_id = $1 AND l.run_id = $2`,
		tenant.String(), run.String()).Scan(&who, &name, &at); err != nil {
		return nil, false, fmt.Errorf("AI answer look: %w", err)
	}
	return lookOf(who, name, at), n > 0, nil
}

// KeepSent implements aitriage.Answers.
func (r *AIAnswers) KeepSent(ctx context.Context, tenant, run shared.ID, with aitriage.Settings) error {
	settings, err := aitriage.SettingsNote(with)
	if err != nil {
		return fmt.Errorf("AI answer settings: %w", err)
	}
	claim, _ := aitriage.ClaimOf(ctx)
	// SECURITY: the lock on the account makes an erasure and this wait for each
	// other, so the old name cannot be written after it was erased.
	res, err := r.db.ExecContext(ctx, `
		WITH giver AS (
			SELECT u.id, u.name FROM ai_triage_waiters w JOIN users u ON u.id = w.user_id
			WHERE w.run_id = $2 AND w.tenant_id = $1 AND w.lane <> `+aiQueueOfChecks+`
			ORDER BY w.asked_at, w.user_id LIMIT 1 FOR KEY SHARE OF u)
		UPDATE ai_triage_results SET giver_id = (SELECT id FROM giver), giver_name = (SELECT COALESCE(name, '') FROM giver),
			metadata = COALESCE(metadata, '{}'::jsonb) || $3::jsonb
		WHERE tenant_id = $1 AND id = $2 AND ($4 = 0 OR (claims = $4 AND status = 'processing'))`,
		tenant.String(), run.String(), settings, claim.Claim)
	if err != nil {
		return fmt.Errorf("AI answer settings: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(shared.ErrNotFound, err)
	}
	return nil
}

// Givers implements aitriage.Answers.
func (r *AIAnswers) Givers(ctx context.Context, tenant shared.ID, runs []shared.ID) (map[shared.ID]aitriage.Giver, error) {
	ids := make([]string, len(runs))
	for i, id := range runs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT r.id::text, giver.id, giver.name FROM ai_triage_results r `+aiGiver("r.id")+`
		WHERE r.tenant_id = $1 AND r.id = ANY($2::uuid[])`, tenant.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("AI givers: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]aitriage.Giver{}
	for rows.Next() {
		var (
			run          string
			person, name sql.NullString
		)
		if err := rows.Scan(&run, &person, &name); err != nil {
			return nil, fmt.Errorf("AI givers: %w", err)
		}
		id, err := shared.IDFromString(run)
		if err != nil {
			return nil, err
		}
		if g := giverOf(person, name); g != nil {
			out[id] = *g
		}
	}
	return out, rows.Err()
}

// Automatic implements aitriage.Answers.
func (r *AIAnswers) Automatic(ctx context.Context, tenant shared.ID, runs []shared.ID) (map[shared.ID]aitriage.AskingRule, error) {
	ids := make([]string, len(runs))
	for i, id := range runs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT r.id::text, a.id::text, COALESCE(a.name, '') FROM ai_triage_results r
		LEFT JOIN automations a ON a.tenant_id = $1 AND a.id::text = r.automation_cause #>> '{automation_cause,workflow_id}'
		WHERE r.tenant_id = $1 AND r.id = ANY($2::uuid[]) AND r.triage_type = 'auto'`, tenant.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("automatic AI runs: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]aitriage.AskingRule{}
	for rows.Next() {
		var (
			run, name string
			rule      sql.NullString
			asking    aitriage.AskingRule
		)
		if err := rows.Scan(&run, &rule, &name); err != nil {
			return nil, fmt.Errorf("automatic AI runs: %w", err)
		}
		id, err := shared.IDFromString(run)
		if err != nil {
			return nil, err
		}
		if p := parseNullID(rule); p != nil {
			asking = aitriage.AskingRule{ID: *p, Name: name}
		}
		out[id] = asking
	}
	return out, rows.Err()
}

// forgetAIGiver puts the label of an erased person on the answers that were given
// for them, in every organization.
func forgetAIGiver(ctx context.Context, tx *sql.Tx, person shared.ID, label string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE ai_triage_results SET giver_name = $2 WHERE giver_id = $1`, person.String(), label); err != nil {
		return fmt.Errorf("forget the person of AI answers: %w", err)
	}
	return nil
}

// PaidRepeats implements aitriage.Answers. A failed run counts when it used
// tokens, for it was paid for.
func (r *AIAnswers) PaidRepeats(ctx context.Context, tenant, finding, run shared.ID, since time.Time) (n int, err error) {
	err = r.db.QueryRowContext(ctx, `
		WITH same AS (SELECT t.metadata->>'input_hash' AS input FROM ai_triage_results t WHERE t.tenant_id = $1 AND t.finding_id = $2 AND t.id = $3)
		SELECT count(*) FROM ai_triage_results r, same
		WHERE r.tenant_id = $1 AND r.finding_id = $2 AND r.`+notOfCheck+` AND r.requested_at >= $4
		  AND (r.status = 'completed' AND r.metadata->>'input_hash' = same.input OR r.status = 'failed' AND r.prompt_tokens + r.completion_tokens > 0)
		  AND EXISTS (SELECT 1 FROM ai_triage_results b WHERE b.tenant_id = $1 AND b.finding_id = $2 AND b.`+notOfCheck+`
		              AND b.status = 'completed' AND b.metadata->>'input_hash' = same.input AND (b.created_at, b.id) < (r.created_at, r.id))`,
		tenant.String(), finding.String(), run.String(), since).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("AI repeats: %w", err)
	}
	return n, nil
}

// Askers implements aitriage.Answers.
func (r *AIAnswers) Askers(ctx context.Context, tenant, run shared.ID) (out []shared.ID, err error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT w.user_id::text FROM ai_triage_waiters w JOIN ai_triage_results r ON r.id = w.run_id AND r.tenant_id = w.tenant_id
		WHERE w.tenant_id = $1 AND w.run_id = $2 AND w.lane <> `+aiQueueOfChecks+` AND r.`+notOfCheck+` ORDER BY w.asked_at, w.user_id`, tenant.String(), run.String())
	if err != nil {
		return nil, fmt.Errorf("AI askers: %w", err)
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
