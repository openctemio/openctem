package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// List implements aicheck.Reads.
func (r *AIChecks) List(ctx context.Context, tenant, person shared.ID, limit, offset int) (list []aicheck.Listed, total int, err error) {
	var who any
	if !person.IsZero() {
		who = person.String()
	}
	const mine = `FROM ai_checks k WHERE k.tenant_id = $1 AND ($2::uuid IS NULL OR k.started_by = $2::uuid OR k.taken_over_by = $2::uuid)`
	if err := r.q.db.QueryRowContext(ctx, `SELECT count(*) `+mine, tenant.String(), who).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("AI check: %w", err)
	}
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT k.id::text, k.state, COALESCE(k.held, ''), k.started_by::text, COALESCE((SELECT u.name FROM users u WHERE u.id = k.started_by), ''), k.created_at, k.ended_at
		`+mine+` ORDER BY k.created_at DESC, k.id LIMIT $3 OFFSET $4`, tenant.String(), who, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			l     aicheck.Listed
			id    string
			by    sql.NullString
			ended sql.NullTime
		)
		if err := rows.Scan(&id, &l.State, &l.Held, &by, &l.Name, &l.Created, &ended); err != nil {
			return nil, 0, err
		}
		if l.ID, err = shared.IDFromString(id); err != nil {
			return nil, 0, err
		}
		if p := parseNullID(by); p != nil {
			l.StartedBy = *p
		}
		if ended.Valid {
			l.Ended = &ended.Time
		}
		list = append(list, l)
	}
	return list, total, rows.Err()
}

// What a person knows a finding by.
const (
	aiCheckTitle    = `COALESCE(NULLIF(f.title, ''), f.message, '')`
	aiCheckLocation = `COALESCE(NULLIF(f.file_path, ''), (SELECT s.name FROM assets s WHERE s.tenant_id = f.tenant_id AND s.id = f.asset_id), '')`
)

// aiCheckJudged tells whether a person has judged the finding of the trial.
const aiCheckJudged = `EXISTS (SELECT 1 FROM ai_check_judgements j WHERE j.tenant_id = c.tenant_id AND j.check_id = c.check_id AND j.finding_id = c.finding_id)`

// aiCheckShown tells whether the answer for finding c of check $2 may be seen.
// SECURITY: not one of the trial that nobody has judged, and until the check has
// ended not that of an equal finding outside the trial either, for it is the same
// answer.
const aiCheckShown = `CASE WHEN c.in_trial THEN ` + aiCheckJudged + ` ELSE c.question_id IS NULL OR c.question_id NOT IN (
	SELECT t.question_id FROM ai_check_findings t JOIN ai_checks k ON k.tenant_id = t.tenant_id AND k.id = t.check_id AND k.state NOT IN ('done', 'stopped')
	WHERE t.tenant_id = $1 AND t.check_id = $2 AND t.in_trial AND t.left_out IS NULL AND t.question_id IS NOT NULL
	  AND NOT EXISTS (SELECT 1 FROM ai_check_judgements j WHERE j.tenant_id = t.tenant_id AND j.check_id = t.check_id AND j.finding_id = t.finding_id)) END`

// aiCheckFailure is the code of the last run of question q.
const aiCheckFailure = `COALESCE((SELECT t.error_message FROM ai_triage_results t WHERE t.tenant_id = q.tenant_id AND t.id = q.run_id AND t.error_message ~ '^[a-z_]{1,64}$'), 'no_answer')`

// CountsFor implements aicheck.Reads. SECURITY: the verdicts leave out the trial
// answers nobody has judged, for a total would tell them.
func (r *AIChecks) CountsFor(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (c aicheck.Counts, err error) {
	c.Reasons, c.Failures, c.Verdicts = map[string]int{}, map[string]int{}, map[aicheck.Verdict]int{}
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT COALESCE(c.left_out, ''), CASE WHEN `+aiCheckShown+` THEN COALESCE(c.verdict, '') ELSE '' END,
		       c.verdict IS NOT NULL, COALESCE(q.state, ''), c.in_trial, COALESCE(c.no_ground = 'value_hidden', false),
		       CASE WHEN q.state = 'failed' THEN `+aiCheckFailure+` ELSE '' END,
		       CASE WHEN q.state = 'asked' THEN COALESCE((SELECT t.status FROM ai_triage_results t WHERE t.tenant_id = q.tenant_id AND t.id = q.run_id), '') ELSE '' END, count(*)
		FROM ai_check_findings c `+aiCheckFindingByKey+`
		LEFT JOIN ai_check_questions q ON q.tenant_id = c.tenant_id AND q.id = c.question_id
		WHERE c.tenant_id = $1 AND c.check_id = $2 AND `+visible+` GROUP BY 1, 2, 3, 4, 5, 6, 7, 8`, args...)
	if err != nil {
		return c, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			why, verdict, state string
			failure, run        string
			answered, trial     bool
			hidden              bool
			n                   int
		)
		if err := rows.Scan(&why, &verdict, &answered, &state, &trial, &hidden, &failure, &run, &n); err != nil {
			return c, err
		}
		c.Total += n
		if hidden && why == "" {
			c.ValueHidden += n
		}
		switch {
		case answered:
			c.Answered += n
			if verdict != "" {
				c.Verdicts[aicheck.Verdict(verdict)] += n
			} else {
				c.HeldBack += n
			}
		case why != "":
			c.LeftOut += n
			c.Reasons[why] += n
		case state == "failed":
			c.Failed += n
			c.Failures[failure] += n
		case state == "asked":
			c.InQueue += n
			switch aitriage.TriageStatus(run) {
			case aitriage.TriageStatusProcessing:
				c.Asking += n
			case aitriage.TriageStatusPending:
				c.InLine += n
			}
			if trial {
				c.TrialAsked += n
			}
		default:
			c.Waiting += n
			if trial {
				c.TrialWaiting += n
			}
		}
	}
	return c, rows.Err()
}

// Trial implements aicheck.Reads. SECURITY: the answer is read only together
// with a judgement.
func (r *AIChecks) Trial(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (out []aicheck.TrialItem, err error) {
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT c.finding_id::text, `+aiCheckTitle+`, f.severity, COALESCE(c.kind, ''), COALESCE(f.is_in_kev, false),
		       c.verdict IS NOT NULL, COALESCE(j.judgement, ''), CASE WHEN j.judgement IS NULL THEN '' ELSE COALESCE(c.verdict, '') END, `+aiCheckLocation+`
		FROM ai_check_findings c
		`+aiCheckFindingByKey+` AND NOT f.asset_out_of_scope
		LEFT JOIN ai_check_judgements j ON j.tenant_id = c.tenant_id AND j.check_id = c.check_id AND j.finding_id = c.finding_id
		WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.in_trial AND c.left_out IS NULL AND `+visible+`
		ORDER BY c.finding_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			t  aicheck.TrialItem
			id string
		)
		if err := rows.Scan(&id, shown(&t.Title), &t.Severity, &t.Kind, &t.Exploited, &t.Answered, &t.Judged, &t.Answer, &t.Location); err != nil {
			return nil, err
		}
		if t.Finding, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Unanswered implements aicheck.Reads. A finding of an asset that is hidden from
// the lists is counted and not named here either.
func (r *AIChecks) Unanswered(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope, reason string, limit, offset int) (list []aicheck.Unanswered, total int, err error) {
	args := make([]any, 0, 8)
	args = append(args, tenant.String(), check.String())
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	args = append(args, reason, limit, offset)
	n := len(args)
	reasonArg, limitArg, offsetArg := "$"+strconv.Itoa(n-2), "$"+strconv.Itoa(n-1), "$"+strconv.Itoa(n)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT x.id::text, x.title, x.severity, x.exploited, x.kind, x.location, x.failed, x.reason, count(*) OVER ()
		FROM (SELECT f.id, `+aiCheckTitle+` AS title, f.severity, COALESCE(f.is_in_kev, false) AS exploited, COALESCE(c.kind, '') AS kind, `+aiCheckLocation+` AS location,
		             c.left_out IS NULL AS failed, COALESCE(c.left_out, `+aiCheckFailure+`) AS reason
		      FROM ai_check_findings c
		      `+aiCheckFindingByKey+` AND NOT f.asset_out_of_scope
		      LEFT JOIN ai_check_questions q ON q.tenant_id = c.tenant_id AND q.id = c.question_id
		      WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.verdict IS NULL AND (c.left_out IS NOT NULL OR q.state = 'failed') AND `+visible+`) x
		WHERE (`+reasonArg+`::text = '' OR x.reason = `+reasonArg+`)
		ORDER BY x.exploited DESC, array_position(ARRAY['critical', 'high', 'medium', 'low'], x.severity::text), x.id LIMIT `+limitArg+` OFFSET `+offsetArg, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			u  aicheck.Unanswered
			id string
		)
		if err := rows.Scan(&id, shown(&u.Title), &u.Severity, &u.Exploited, &u.Kind, &u.Location, &u.Failed, &u.Reason, &total); err != nil {
			return nil, 0, err
		}
		if u.Finding, err = shared.IDFromString(id); err != nil {
			return nil, 0, err
		}
		list = append(list, u)
	}
	if err := rows.Err(); err != nil || len(list) > 0 || offset == 0 {
		return list, total, err
	}
	// Beyond the end no row carries the number.
	_, total, err = r.Unanswered(ctx, tenant, check, scope, reason, 1, 0)
	return nil, total, err
}

// Set implements aicheck.Reads.
func (r *AIChecks) Set(ctx context.Context, tenant, check shared.ID, s aicheck.Settings) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		have, err := loadAICheck(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		if s.WithoutProof != nil && *s.WithoutProof != have.WithoutProof {
			if _, err := tx.ExecContext(ctx, `UPDATE ai_checks SET without_proof = $3 WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), *s.WithoutProof); err != nil {
				return err
			}
			if err := prepareAICheckAnew(ctx, tx, tenant, check, have.PreparedWith); err != nil {
				return err
			}
		}
		if s.LimitTokens != nil {
			if *s.LimitTokens <= 0 {
				return fmt.Errorf("%w: a check needs a limit of tokens", shared.ErrValidation)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE ai_checks SET limit_tokens = $3 WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), *s.LimitTokens); err != nil {
				return err
			}
		}
		if s.Prepare != nil {
			level := "advise"
			if *s.Prepare {
				level = "prepare"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE ai_checks SET level = $3 WHERE tenant_id = $1 AND id = $2`, tenant.String(), check.String(), level); err != nil {
				return err
			}
		}
		if s.Hours != nil {
			if err := s.Hours.Valid(); err != nil {
				return fmt.Errorf("%w: the hours need two different times of the day and a time zone", shared.ErrValidation)
			}
			var from, to, zone any
			if *s.Hours != (aicheck.Hours{}) {
				from, to, zone = s.Hours.From, s.Hours.To, s.Hours.Zone.String()
			}
			if _, err := tx.ExecContext(ctx, `UPDATE ai_checks SET hours_from = $3, hours_to = $4, hours_zone = $5 WHERE tenant_id = $1 AND id = $2`,
				tenant.String(), check.String(), from, to, zone); err != nil {
				return err
			}
		}
		return nil
	})
}

// LookedAt implements aicheck.Reads.
func (r *AIChecks) LookedAt(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (out []aicheck.Looked, err error) {
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT x.kind, count(*), count(*) FILTER (WHERE x.looked), count(*) FILTER (WHERE x.looked AND x.overturned), count(*) FILTER (WHERE x.confirmed)
		FROM (SELECT COALESCE(c.kind, '') AS kind, d.choice IS NOT NULL OR EXISTS (SELECT 1 FROM ai_check_opened o WHERE o.tenant_id = c.tenant_id AND o.check_id = c.check_id AND o.finding_id = c.finding_id) AS looked,
		             COALESCE(d.choice = 'real', false) OR f.status = 'confirmed' AS overturned, f.status = 'false_positive' AS confirmed
		      `+aiCheckAnswers+` AND c.verdict = 'likely_false_positive' AND `+visible+`) x
		GROUP BY x.kind ORDER BY x.kind`, args...)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var l aicheck.Looked
		if err := rows.Scan(&l.Kind, &l.FalsePositives, &l.LookedAt, &l.Overturned, &l.Confirmed); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Enlarge implements aicheck.Reads.
func (r *AIChecks) Enlarge(ctx context.Context, tenant, check shared.ID, kind string) error {
	return r.locked(ctx, tenant, func(tx *sql.Tx) error {
		if _, err := changeAICheck(ctx, tx, tenant, check, (*aicheck.Check).EnlargeTrial); err != nil {
			return err
		}
		all, _, err := aiCheckCandidates(ctx, tx, tenant, check)
		if err != nil {
			return err
		}
		// Nothing of the trial is left among them: it has answers or failed.
		all = slices.DeleteFunc(all, func(c aicheck.Candidate) bool { return c.Kind != kind })
		if len(all) == 0 {
			return fmt.Errorf("%w: there are no more findings of this kind", shared.ErrValidation)
		}
		more := make([]shared.ID, 0, aicheck.Enlarge)
		for _, c := range aicheck.Trial(all, aicheck.Enlarge, aiCheckSeed(check)) {
			more = append(more, c.Finding)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE ai_check_findings SET in_trial = true WHERE tenant_id = $1 AND check_id = $2 AND finding_id = ANY($3::uuid[])`,
			tenant.String(), check.String(), checkIDs(more)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE ai_check_questions q SET in_trial = true WHERE q.tenant_id = $1 AND q.check_id = $2 AND NOT q.in_trial
			  AND EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.question_id = q.id AND c.in_trial)`, tenant.String(), check.String())
		return err
	})
}

// Estimate implements aicheck.Reads. A few questions say too little about the
// others to be measured by.
func (r *AIChecks) Estimate(ctx context.Context, tenant, check shared.ID) (e aicheck.Estimate, err error) {
	const enough = 10
	var used, ended, planned int64
	if err := r.q.db.QueryRowContext(ctx, `
		SELECT k.used_tokens, count(q.id) FILTER (WHERE q.state IN ('answered', 'failed') AND q.ended_at IS NOT NULL), count(q.id) FILTER (WHERE q.state IN ('waiting', 'asked')),
		       COALESCE(sum(q.tokens) FILTER (WHERE q.state IN ('waiting', 'asked')), 0),
		       COALESCE(sum(q.tokens) FILTER (WHERE q.state IN ('answered', 'failed') AND q.ended_at IS NOT NULL), 0)
		FROM ai_checks k LEFT JOIN ai_check_questions q ON q.tenant_id = k.tenant_id AND q.check_id = k.id
		WHERE k.tenant_id = $1 AND k.id = $2 GROUP BY k.id`, tenant.String(), check.String()).Scan(&used, &ended, &e.Questions, &e.Tokens, &planned); errors.Is(err, sql.ErrNoRows) {
		return e, shared.ErrNotFound
	} else if err != nil {
		return e, fmt.Errorf("AI check: %w", err)
	}
	switch {
	case ended < enough || used == 0:
	case planned > 0:
		// What the questions so far took, against what was calculated for them: the
		// others can be longer or shorter.
		e.Tokens, e.Measured = int64(float64(e.Tokens)*float64(used)/float64(planned)), true
	default:
		e.Tokens, e.Measured = used*int64(e.Questions)/ended, true
	}
	return e, nil
}

// Speed implements aicheck.Reads.
func (r *AIChecks) Speed(ctx context.Context, tenant, check shared.ID, connection string) (s aicheck.Speed, err error) {
	var last sql.NullTime
	err = r.q.db.QueryRowContext(ctx, `
		SELECT count(q.id) FILTER (WHERE q.state IN ('waiting', 'asked') AND (k.state <> 'trial' OR q.in_trial)),
		       max(q.ended_at) FILTER (WHERE q.outcome = 'answered')
		FROM ai_checks k LEFT JOIN ai_check_questions q ON q.tenant_id = k.tenant_id AND q.check_id = k.id
		WHERE k.tenant_id = $1 AND k.id = $2 GROUP BY k.id`, tenant.String(), check.String()).Scan(&s.Left, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return s, shared.ErrNotFound
	}
	if err != nil {
		return s, fmt.Errorf("AI check: %w", err)
	}
	s.LastAnswer = last.Time
	const of = `SELECT q.ended_at FROM ai_check_questions q WHERE q.tenant_id = $1 AND q.outcome IN ('answered', 'failed') AND q.ended_at IS NOT NULL`
	if s.Hour, err = r.ended(ctx, of+` AND q.check_id = $2 AND q.ended_at > now() - interval '1 hour'`, tenant.String(), check.String()); err != nil {
		return s, err
	}
	if s.Trial, err = r.ended(ctx, of+` AND q.check_id = $2 AND q.in_trial`, tenant.String(), check.String()); err != nil || connection == "" {
		return s, err
	}
	s.Earlier, err = r.ended(ctx, of+` AND q.check_id = (SELECT id FROM ai_checks WHERE tenant_id = $1 AND id <> $2 AND state = 'done' AND connection = $3 ORDER BY ended_at DESC LIMIT 1)
		ORDER BY q.ended_at DESC LIMIT 100`, tenant.String(), check.String(), connection)
	return s, err
}

// ended measures the ends that the query gives, with the pauses between them.
func (r *AIChecks) ended(ctx context.Context, ends string, args ...any) (e aicheck.Ended, err error) {
	var (
		first, last sql.NullTime
		paused      float64
	)
	pause := "$" + strconv.Itoa(len(args)+1)
	err = r.q.db.QueryRowContext(ctx, `
		SELECT count(*), min(x.at), max(x.at), count(*) FILTER (WHERE x.gap > `+pause+`), COALESCE(sum(x.gap) FILTER (WHERE x.gap > `+pause+`), 0)
		FROM (SELECT y.ended_at AS at, EXTRACT(EPOCH FROM y.ended_at - lag(y.ended_at) OVER (ORDER BY y.ended_at))::float8 AS gap FROM (`+ends+`) y) x`,
		append(args, aicheck.Pause.Seconds())...).Scan(&e.N, &first, &last, &e.Pauses, &paused)
	if err != nil {
		return e, fmt.Errorf("AI check: %w", err)
	}
	e.First, e.Last, e.Paused = first.Time, last.Time, time.Duration(paused*float64(time.Second)).Round(time.Millisecond)
	return e, nil
}

// aiWorkHas is where a large work has a finding: it asks about it now, or is
// still to ask (in the trial, those of the trial; after it, all). What the
// finding page shows and what is refused a second question are this one rule.
// Ends in the WHERE clause; the caller adds hc.tenant_id and hc.finding_id.
const aiWorkHas = `
	FROM ai_check_findings hc
	JOIN ai_checks hk ON hk.tenant_id = hc.tenant_id AND hk.id = hc.check_id AND hk.state IN ('in_line', 'trial', 'review', 'running')
	JOIN ai_check_questions hq ON hq.tenant_id = hc.tenant_id AND hq.id = hc.question_id AND hq.state IN ('waiting', 'asked')
	LEFT JOIN ai_triage_results ht ON hq.state = 'asked' AND ht.tenant_id = hq.tenant_id AND ht.id = hq.run_id AND ht.status IN ('pending', 'processing')
	WHERE hc.left_out IS NULL AND hc.verdict IS NULL
	  AND (ht.id IS NOT NULL OR hq.state = 'waiting' AND (hk.state = 'running' OR hq.in_trial AND hk.state IN ('in_line', 'trial')))`

// AtIt implements aicheck.Reads. A finding is one of a check that works on it
// when the check is to ask about it: in the trial, those of the trial; after it,
// all. The one at the model comes first.
func (r *AIChecks) AtIt(ctx context.Context, tenant, finding shared.ID, scope *shared.DataScope) (at aicheck.At, err error) {
	args := []any{tenant.String(), finding.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	var (
		check, held, run sql.NullString
		since            sql.NullTime
	)
	err = r.q.db.QueryRowContext(ctx, `
		SELECT w.check_id, w.held, w.run, w.since
		FROM findings f LEFT JOIN LATERAL (
			SELECT hk.id::text AS check_id, hk.held, ht.status AS run, ht.requested_at AS since`+aiWorkHas+`
			  AND hc.tenant_id = f.tenant_id AND hc.finding_id = f.id
			ORDER BY ht.status = 'processing' DESC NULLS LAST, ht.requested_at, hk.created_at DESC LIMIT 1) w ON true
		WHERE f.tenant_id = $1 AND f.id = $2 AND `+visible, args...).Scan(&check, &held, &run, &since)
	if errors.Is(err, sql.ErrNoRows) {
		return at, shared.ErrNotFound
	}
	if err != nil {
		return at, fmt.Errorf("AI check: %w", err)
	}
	if !check.Valid {
		return at, nil
	}
	if at.Check, err = shared.IDFromString(check.String); err != nil {
		return at, err
	}
	if since.Valid {
		at.Since = &since.Time
	}
	switch {
	case run.String == string(aitriage.TriageStatusProcessing):
		at.State = aicheck.AtWorking
	case held.String != "":
		at.State, at.Held = aicheck.AtOnHold, aicheck.Held(held.String)
	default:
		at.State = aicheck.AtWaiting
	}
	return at, nil
}

// AskedNow implements aicheck.Reads. A finding of an asset that is hidden from
// the lists is counted and not named.
func (r *AIChecks) AskedNow(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (out []aicheck.Asked, err error) {
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT x.id::text, x.title, x.severity, x.location, x.since
		FROM (SELECT DISTINCT ON (q.id) f.id, `+aiCheckTitle+` AS title, f.severity, `+aiCheckLocation+` AS location, COALESCE(t.started_at, t.requested_at) AS since
		      FROM ai_check_findings c
		      `+aiCheckFindingByKey+` AND NOT f.asset_out_of_scope
		      JOIN ai_check_questions q ON q.tenant_id = c.tenant_id AND q.id = c.question_id AND q.state = 'asked'
		      JOIN ai_triage_results t ON t.tenant_id = q.tenant_id AND t.id = q.run_id AND t.status = 'processing'
		      WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.left_out IS NULL AND c.verdict IS NULL AND `+visible+`
		      ORDER BY q.id, f.id) x
		ORDER BY x.since, x.id LIMIT `+strconv.Itoa(aicheck.AskedShown), args...)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			a  aicheck.Asked
			id string
		)
		if err := rows.Scan(&id, shown(&a.Title), &a.Severity, &a.Location, &a.Since); err != nil {
			return nil, err
		}
		if a.Finding, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// NamesOf implements aicheck.Reads.
func (r *AIChecks) NamesOf(ctx context.Context, tenant, check shared.ID) (n aicheck.Names, err error) {
	err = r.q.db.QueryRowContext(ctx, `
		SELECT COALESCE((SELECT u.name FROM users u WHERE u.id = k.started_by), ''), COALESCE((SELECT u.name FROM users u WHERE u.id = COALESCE(k.taken_over_by, k.started_by)), ''),
		       CASE WHEN k.state = 'in_line' THEN (SELECT count(*) FROM ai_checks o WHERE o.tenant_id = $1 AND o.state = 'in_line' AND (o.lined_up_at, o.id) <= (k.lined_up_at, k.id)) ELSE 0 END
		FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2`, tenant.String(), check.String()).Scan(&n.StartedBy, &n.Runner, &n.Position)
	if errors.Is(err, sql.ErrNoRows) {
		return n, shared.ErrNotFound
	}
	if err != nil {
		return n, fmt.Errorf("AI check: %w", err)
	}
	return n, nil
}

// LeftByKind implements aicheck.Reads.
func (r *AIChecks) LeftByKind(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) (map[string]int, error) {
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT COALESCE(c.kind, ''), count(*) FROM ai_check_findings c
		`+aiCheckFindingByKey+` AND NOT f.asset_out_of_scope
		WHERE c.tenant_id = $1 AND c.check_id = $2 AND NOT c.in_trial AND c.left_out IS NULL AND c.verdict IS NULL AND `+visible+` GROUP BY 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			return nil, err
		}
		out[kind] = n
	}
	return out, rows.Err()
}

// WithoutGround implements aicheck.Reads.
func (r *AIChecks) WithoutGround(ctx context.Context, tenant, check shared.ID, scope *shared.DataScope) ([]aicheck.KindWithoutGround, error) {
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT x.kind, x.why, x.n, x.of_all FROM (
			SELECT COALESCE(c.kind, '') AS kind, COALESCE(c.no_ground, '') AS why, count(*) AS n, sum(count(*)) OVER (PARTITION BY COALESCE(c.kind, '')) AS of_all
			FROM ai_check_findings c
			`+aiCheckFindingByKey+` AND NOT f.asset_out_of_scope
			WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.left_out IS NULL AND c.verdict IS NULL AND `+visible+` GROUP BY 1, 2) x
		WHERE x.why <> '' ORDER BY x.kind, x.why`, args...)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	var out []aicheck.KindWithoutGround
	for rows.Next() {
		var k aicheck.KindWithoutGround
		if err := rows.Scan(&k.Kind, &k.Why, &k.Findings, &k.Of); err != nil {
			return nil, fmt.Errorf("AI check: %w", err)
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Export implements aicheck.Reads.
func (r *AIChecks) Export(ctx context.Context, tenant, check, person shared.ID, scope *shared.DataScope, emit func(aicheck.Exported) error) (n int, err error) {
	tx, err := beginReadSnapshot(ctx, r.q.db.DB, findingExportTimeout)
	if err != nil {
		return 0, fmt.Errorf("AI check: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var got bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('findings_export'), hashtext($1))`, tenant.String()+":"+person.String()).Scan(&got); err != nil {
		return 0, fmt.Errorf("AI check: %w", err)
	}
	if !got {
		return 0, vulnerability.ErrExportInProgress
	}
	args := []any{tenant.String(), check.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	// SECURITY: a row that is held back says that there is an answer and nothing of
	// it. These come last, in an order that does not tell it either.
	// OFFSET 0 makes the run be looked up by its key: without statistics the planner
	// reads every run of the organization for each finding.
	//nolint:gosec // G202: fixed SQL fragments with numbered placeholders
	rows, err := tx.QueryContext(ctx, `
		WITH x AS MATERIALIZED (
			SELECT c.finding_id AS id, `+aiCheckTitle+` AS title, `+aiCheckLocation+` AS location, f.severity, f.status, COALESCE(c.kind, '') AS kind,
			       COALESCE(c.tool, '') AS tool, COALESCE(c.check_name, '') AS name, c.parameter, `+aiCheckShown+` AS shown,
			       c.verdict, COALESCE(c.why, '') AS why, c.run_id, COALESCE(d.choice, '') AS choice, c.answered_at, `+aiAskedAs+` AS asked_as
			`+aiCheckAnswered+` AND `+visible+`)
		SELECT x.id::text, x.title, x.location, x.severity, x.status, x.kind, x.tool, x.name, x.parameter, NOT x.shown,
		       CASE WHEN x.shown THEN x.verdict ELSE '' END, CASE WHEN x.shown THEN x.why ELSE '' END,
		       CASE WHEN x.shown THEN COALESCE((SELECT v.reasons FROM (SELECT tenant_id, reasons FROM ai_triage_verdicts WHERE run_id = x.run_id OFFSET 0) v
		                 WHERE v.tenant_id = $1), '[]') ELSE '[]' END, x.asked_as,
		       CASE WHEN x.shown THEN COALESCE((SELECT t.llm_model FROM (SELECT tenant_id, llm_model FROM ai_triage_results WHERE id = x.run_id OFFSET 0) t
		                 WHERE t.tenant_id = $1), '') ELSE '' END,
		       CASE WHEN x.shown THEN x.choice ELSE '' END, CASE WHEN x.shown THEN x.answered_at END
		FROM x
		ORDER BY CASE WHEN x.shown THEN x.verdict END NULLS LAST, x.tool, x.name, x.id`, args...)
	if err != nil {
		return 0, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			e              aicheck.Exported
			id             string
			at             sql.NullTime
			reasons, other []byte
		)
		if err := rows.Scan(&id, shown(&e.Title), &e.Location, &e.Severity, &e.Status, &e.Kind, &e.Tool, &e.Name, &e.Parameter, &e.HeldBack,
			&e.Verdict, &e.Why, &reasons, &other, &e.Model, &e.Choice, &at); err != nil {
			return n, err
		}
		if e.Reasons, err = writtenReasons(reasons, other); err != nil {
			return n, err
		}
		if e.Finding, err = shared.IDFromString(id); err != nil {
			return n, err
		}
		if at.Valid {
			e.At = &at.Time
		}
		if err := emit(e); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

// writtenReasons are the texts of an answer, one a line, as its finding shows them.
func writtenReasons(stored, askedAs []byte) (string, error) {
	var reasons []aicheck.Reason
	if err := json.Unmarshal(stored, &reasons); err != nil {
		return "", err
	}
	names, err := askedNames(askedAs)
	if err != nil {
		return "", err
	}
	lines := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if t := aicheck.ForAnother(r.Text, names); t != "" {
			lines = append(lines, t)
		}
	}
	return strings.Join(lines, "\n"), nil
}
