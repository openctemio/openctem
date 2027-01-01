package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The results of an AI check for the person who reads them.

const (
	// closedStatusesSQL are the finding statuses that need no action.
	closedStatusesSQL = `('resolved', 'false_positive', 'accepted', 'duplicate')`

	// aiCheckGroupKey is the same for findings of one group.
	aiCheckGroupKey = `encode(sha256(convert_to(jsonb_build_array(COALESCE(c.tool, ''), COALESCE(c.check_name, ''), c.parameter, c.verdict,
		CASE WHEN c.verdict = 'cannot_tell' THEN COALESCE(c.why, '') ELSE '' END)::text, 'UTF8')), 'hex')`

	// aiCheckDecisionHolds: it was carried out and not undone, or is being
	// carried out now.
	aiCheckDecisionHolds = `(d.finished_at IS NOT NULL OR d.decided_at > now() - interval '10 minutes')
		AND NOT EXISTS (SELECT 1 FROM finding_bulk_dismissals b WHERE b.tenant_id = d.tenant_id AND b.id = d.bulk_id AND b.status = 'undone')`

	// aiCheckFindingByKey joins the finding of each answer by its key. The
	// organization is compared in a way no index answers: where the statistics do
	// not know it yet, the planner expects few findings in it and would read all of
	// them for each answer.
	// SECURITY: the join alone also finds findings on hidden assets, and no guard
	// notices a caller that forgets them. Every caller adds
	// "AND NOT f.asset_out_of_scope", except those that count or decide on named
	// findings (CountsFor, Decision) and the page of OneByOne, whose findings come
	// from a list that already left them out.
	aiCheckFindingByKey = `JOIN findings f ON f.id = c.finding_id AND f.tenant_id IS NOT DISTINCT FROM c.tenant_id`

	// aiCheckAnswered are the findings of check $2 with an answer, seen or not.
	// SECURITY: none on a hidden asset.
	aiCheckAnswered = `FROM ai_check_findings c
		` + aiCheckFindingByKey + ` AND NOT f.asset_out_of_scope
		LEFT JOIN ai_check_decisions d ON d.tenant_id = c.tenant_id AND d.id = c.decision_id AND ` + aiCheckDecisionHolds + `
		WHERE c.tenant_id = $1 AND c.check_id = $2 AND c.left_out IS NULL AND c.verdict IS NOT NULL`

	// aiCheckAnswers are those whose answer may be seen, and so decided about.
	aiCheckAnswers = aiCheckAnswered + ` AND ` + aiCheckShown

	// aiCheckWaits: a person can decide it from here.
	aiCheckWaits = `(d.id IS NULL AND (c.verdict = 'real' AND f.status = 'new' OR c.verdict = 'likely_false_positive' AND f.status NOT IN ` + closedStatusesSQL + `))`
)

// aiAskedAs gives the names of the asset that the answer of finding c was given
// about, when that is another asset than the one of finding f; else NULL. An asset
// can have been renamed since. The organization is compared in a way no index
// answers (see aiCheckFindingByKey).
const aiAskedAs = `(SELECT to_jsonb(ARRAY[COALESCE(v.asked_as, ''), COALESCE(aa.name, '')])
	FROM ai_triage_verdicts v
	JOIN ai_triage_results ar ON ar.id = v.run_id AND ar.tenant_id IS NOT DISTINCT FROM c.tenant_id AND ar.finding_id <> c.finding_id
	JOIN findings af ON af.id = ar.finding_id AND af.tenant_id IS NOT DISTINCT FROM c.tenant_id AND af.asset_id IS DISTINCT FROM f.asset_id
	LEFT JOIN assets aa ON aa.id = af.asset_id AND aa.tenant_id IS NOT DISTINCT FROM c.tenant_id
	WHERE v.run_id = c.run_id AND v.tenant_id IS NOT DISTINCT FROM c.tenant_id)`

// askedNames reads aiAskedAs; nil: the answer is the finding's own.
func askedNames(raw []byte) (names []string, err error) {
	if raw != nil {
		err = json.Unmarshal(raw, &names)
	}
	return names, err
}

// Groups implements aicheck.Groups.
func (r *AIChecks) Groups(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, v aicheck.Verdict, why aicheck.Why, limit, offset int) ([]aicheck.Group, error) {
	return r.groups(ctx, tenant, check, reader, scope, v, why, "", limit, offset)
}

func (r *AIChecks) groups(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, v aicheck.Verdict, why aicheck.Why, key string, limit, offset int) (out []aicheck.Group, err error) {
	args := []any{tenant.String(), check.String(), string(v), key, limit, offset, reader.String(), string(why)}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		WITH mine AS MATERIALIZED (
			SELECT `+aiCheckGroupKey+` AS key, COALESCE(c.tool, '') AS tool, COALESCE(c.check_name, '') AS check_name, c.parameter, c.verdict,
			       CASE WHEN c.verdict = 'cannot_tell' THEN COALESCE(c.why, '') ELSE '' END AS why,
			       c.finding_id, COALESCE(c.question_id, c.finding_id) AS question, f.severity, COALESCE(f.is_in_kev, false) AS exploited, `+aiCheckWaits+` AS waits
			`+aiCheckAnswers+` AND `+visible+`),
		per AS (SELECT tool, check_name, verdict, count(*) AS n FROM mine GROUP BY 1, 2, 3),
		page AS (
			SELECT key, tool, check_name, parameter, verdict, why, count(*) AS n, count(*) FILTER (WHERE waits) AS waiting, count(DISTINCT question) AS answers,
			       count(*) FILTER (WHERE severity = 'critical') AS critical, count(*) FILTER (WHERE severity = 'high') AS high,
			       count(*) FILTER (WHERE severity = 'medium') AS medium, count(*) FILTER (WHERE severity = 'low') AS low,
			       count(*) FILTER (WHERE exploited) AS dangerous
			FROM mine WHERE ($3 = '' OR verdict = $3) AND ($4 = '' OR key = $4) AND ($8 = '' OR why = $8)
			GROUP BY 1, 2, 3, 4, 5, 6)
		SELECT p.key, p.tool, p.check_name, p.parameter, p.verdict, p.why, p.n, p.waiting, p.answers, p.critical, p.high, p.medium, p.low, p.dangerous,
		       COALESCE((SELECT jsonb_object_agg(o.verdict, o.n) FROM per o WHERE o.tool = p.tool AND o.check_name = p.check_name AND o.verdict <> p.verdict), '{}'),
		       s.person::text, s.name, s.opened_at, w.person::text, w.name, w.decided_at
		FROM (SELECT * FROM page ORDER BY waiting = 0, dangerous DESC, critical DESC, high DESC, waiting DESC, key LIMIT $5 OFFSET $6) p
		LEFT JOIN LATERAL (
			SELECT o.person, COALESCE(u.name, '') AS name, o.opened_at FROM mine m
			JOIN ai_check_opened o ON o.tenant_id = $1 AND o.check_id = $2 AND o.finding_id = m.finding_id AND o.person <> $7::uuid
			  AND o.opened_at > now() - interval '15 minutes'
			JOIN users u ON u.id = o.person
			WHERE m.key = p.key ORDER BY o.opened_at DESC LIMIT 1) s ON true
		LEFT JOIN LATERAL (
			SELECT d.person, COALESCE(u.name, '') AS name, d.decided_at FROM ai_check_decisions d LEFT JOIN users u ON u.id = d.person
			WHERE d.tenant_id = $1 AND d.check_id = $2 AND d.group_key = p.key AND `+aiCheckDecisionHolds+`
			ORDER BY d.decided_at DESC LIMIT 1) w ON true
		ORDER BY p.waiting = 0, p.dangerous DESC, p.critical DESC, p.high DESC, p.waiting DESC, p.key`, args...)
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			g                           aicheck.Group
			critical, high, medium, low int
			others                      []byte
			seenID, seenName            sql.NullString
			byID, byName                sql.NullString
			seenAt, byAt                sql.NullTime
		)
		if err := rows.Scan(&g.Key, &g.Tool, &g.Check, &g.Parameter, &g.Verdict, &g.Why, &g.Findings, &g.Waiting, &g.Answers, &critical, &high, &medium, &low, &g.Exploited,
			&others, &seenID, &seenName, &seenAt, &byID, &byName, &byAt); err != nil {
			return nil, err
		}
		g.Severities = map[string]int{}
		for name, n := range map[string]int{pkgSevCritical: critical, pkgSevHigh: high, pkgSevMedium: medium, pkgSevLow: low, string(vulnerability.SeverityInfo): g.Findings - critical - high - medium - low} {
			if n > 0 {
				g.Severities[name] = n
			}
		}
		if err := json.Unmarshal(others, &g.Others); err != nil {
			return nil, err
		}
		g.SeenBy, g.DecidedBy = seenOf(seenID, seenName, seenAt), seenOf(byID, byName, byAt)
		out = append(out, g)
	}
	return out, rows.Err()
}

func seenOf(id, name sql.NullString, at sql.NullTime) *aicheck.Seen {
	if !at.Valid {
		return nil
	}
	s := &aicheck.Seen{Name: name.String, At: at.Time}
	if p := parseNullID(id); p != nil {
		s.Person = *p
	}
	return s
}

// Group implements aicheck.Groups.
func (r *AIChecks) Group(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, key string) (*aicheck.Group, []aicheck.GroupFinding, error) {
	if key == "" {
		return nil, nil, shared.ErrNotFound
	}
	found, err := r.groups(ctx, tenant, check, reader, scope, "", "", key, 1, 0)
	if err != nil {
		return nil, nil, err
	}
	if len(found) == 0 {
		return nil, nil, shared.ErrNotFound
	}
	args := []any{tenant.String(), check.String(), key, reader.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	rows, err := r.q.db.QueryContext(ctx, `
		SELECT c.finding_id::text, COALESCE(c.reason_key, ''), COALESCE((SELECT v.reasons->0->>'quote' FROM ai_triage_verdicts v WHERE v.tenant_id = c.tenant_id AND v.run_id = c.run_id), ''),
		       COALESCE(c.input, ''), f.severity, COALESCE(f.is_in_kev, false), `+aiCheckWaits+`,
		       EXISTS (SELECT 1 FROM ai_check_opened o WHERE o.tenant_id = c.tenant_id AND o.check_id = c.check_id AND o.finding_id = c.finding_id AND o.person = $4::uuid),
		       `+aiCheckTitle+`, `+aiCheckLocation+`, `+aiAskedAs+`
		`+aiCheckAnswers+` AND `+aiCheckGroupKey+` = $3 AND `+visible+` ORDER BY c.finding_id`, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	var out []aicheck.GroupFinding
	for rows.Next() {
		var (
			g     aicheck.GroupFinding
			id    string
			other []byte
		)
		if err := rows.Scan(&id, &g.Reason, &g.Quote, &g.Input, &g.Severity, &g.Exploited, &g.Waiting, &g.Opened, shown(&g.Title), &g.Location, &other); err != nil {
			return nil, nil, err
		}
		names, err := askedNames(other)
		if err != nil {
			return nil, nil, err
		}
		g.Quote = aicheck.ForAnother(g.Quote, names)
		if g.Finding, err = shared.IDFromString(id); err != nil {
			return nil, nil, err
		}
		out = append(out, g)
	}
	return &found[0], out, rows.Err()
}

// OneByOne implements aicheck.Groups. The conditions are those of
// aicheck.AskTwice.
func (r *AIChecks) OneByOne(ctx context.Context, tenant, check, reader shared.ID, scope *shared.DataScope, limit, offset int) (out []aicheck.Single, total int, err error) {
	args := append(make([]any, 0, 8), tenant.String(), check.String())
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	from := aiCheckAnswers + ` AND c.verdict = 'likely_false_positive' AND ` + aiCheckWaits + `
		AND (f.severity NOT IN ('medium', 'low', 'info', 'none') OR COALESCE(f.is_in_kev, false)) AND ` + visible
	n := len(args)
	if limit <= 0 {
		total, err = r.countOneByOne(ctx, from, args)
		return nil, total, err
	}
	args = append(args, reader.String(), limit, offset)
	const order = ` ORDER BY COALESCE(f.is_in_kev, false) DESC, CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, c.finding_id`
	// The page and the number of all come from one pass over the answers.
	rows, err := r.q.db.QueryContext(ctx, `
		WITH x AS (SELECT c.finding_id AS id, count(*) OVER () AS total `+from+order+fmt.Sprintf(` LIMIT $%d OFFSET $%d)`, n+2, n+3)+`
		SELECT x.total, c.finding_id::text, `+aiCheckGroupKey+`, COALESCE(c.verdict, ''), COALESCE(c.reason_key, ''),
		       COALESCE((SELECT v.reasons->0->>'quote' FROM ai_triage_verdicts v WHERE v.tenant_id = c.tenant_id AND v.run_id = c.run_id), ''),
		       f.severity, COALESCE(f.is_in_kev, false),
		       EXISTS (SELECT 1 FROM ai_check_opened o WHERE o.tenant_id = c.tenant_id AND o.check_id = c.check_id AND o.finding_id = c.finding_id AND o.person = `+fmt.Sprintf("$%d", n+1)+`::uuid),
		       `+aiCheckTitle+`, `+aiCheckLocation+`, `+aiAskedAs+`
		FROM x JOIN ai_check_findings c ON c.tenant_id = $1 AND c.check_id = $2 AND c.finding_id = x.id `+aiCheckFindingByKey+order, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("AI check: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var other []byte
		s, id := aicheck.Single{GroupFinding: aicheck.GroupFinding{Waiting: true}}, ""
		if err := rows.Scan(&total, &id, &s.Group, &s.Verdict, &s.Reason, &s.Quote, &s.Severity, &s.Exploited, &s.Opened, shown(&s.Title), &s.Location, &other); err != nil {
			return nil, 0, err
		}
		names, err := askedNames(other)
		if err != nil {
			return nil, 0, err
		}
		s.Quote = aicheck.ForAnother(s.Quote, names)
		if s.Finding, err = shared.IDFromString(id); err != nil {
			return nil, 0, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil || len(out) > 0 || offset == 0 {
		return out, total, err
	}
	total, err = r.countOneByOne(ctx, from, args[:n]) // behind the last page
	return nil, total, err
}

func (r *AIChecks) countOneByOne(ctx context.Context, from string, args []any) (total int, err error) {
	if err := r.q.db.QueryRowContext(ctx, `SELECT count(*) `+from, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("AI check: %w", err)
	}
	return total, nil
}

// Open implements aicheck.Groups.
func (r *AIChecks) Open(ctx context.Context, tenant, check, finding, person shared.ID, scope *shared.DataScope) (*aicheck.Opened, error) {
	args := []any{tenant.String(), check.String(), finding.String()}
	visible, args := aiAnswerVisibleCond(ctx, "f", "$1", scope, args)
	// The others with this answer: those the reader may open.
	theirs, args := aiAnswerVisibleCond(ctx, "ef", "$1", scope, args)
	var (
		o                            aicheck.Opened
		reasons, missing, cut, other []byte
	)
	err := r.q.db.QueryRowContext(ctx, `
		SELECT a.verdict, COALESCE(a.why, ''), a.answered_at, COALESCE(v.reasons, '[]'), COALESCE(v.missing, '[]'), COALESCE(v.cut, '[]'), COALESCE(v.second, ''), COALESCE(t.llm_model, ''), COALESCE(a.input, ''),
		       (SELECT count(*) FROM ai_check_findings e JOIN findings ef ON ef.id = e.finding_id AND ef.tenant_id = e.tenant_id
		        WHERE e.tenant_id = $1 AND e.check_id = $2 AND e.question_id = a.question_id AND e.verdict IS NOT NULL AND NOT ef.asset_out_of_scope AND `+theirs+`), a.asked_as
		FROM (SELECT c.verdict, c.why, c.answered_at, c.run_id, c.question_id, c.input, `+aiAskedAs+` AS asked_as `+aiCheckAnswers+` AND c.finding_id = $3 AND `+visible+`) a
		LEFT JOIN ai_triage_verdicts v ON v.tenant_id = $1 AND v.run_id = a.run_id
		LEFT JOIN ai_triage_results t ON t.tenant_id = $1 AND t.id = a.run_id`, args...).
		Scan(&o.Verdict, &o.Why, &o.At, &reasons, &missing, &cut, &o.Second, &o.Model, &o.Input, &o.Together, &other)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	if err := errors.Join(json.Unmarshal(reasons, &o.Reasons), json.Unmarshal(missing, &o.Missing), json.Unmarshal(cut, &o.Cut)); err != nil {
		return nil, err
	}
	names, err := askedNames(other)
	if err != nil {
		return nil, err
	}
	if names != nil {
		o.Reasons = aicheck.ForAnotherReasons(o.Reasons, names)
		for i := range o.Missing {
			o.Missing[i] = aicheck.ForAnother(o.Missing[i], names)
		}
		o.Missing = slices.DeleteFunc(o.Missing, func(m string) bool { return m == "" })
	}
	if _, err := r.q.db.ExecContext(ctx, `
		INSERT INTO ai_check_opened (check_id, finding_id, person, tenant_id) VALUES ($2, $3, $4, $1)
		ON CONFLICT (check_id, finding_id, person) DO UPDATE SET opened_at = now()`,
		tenant.String(), check.String(), finding.String(), person.String()); err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	return &o, nil
}

// Decision implements aicheck.Groups.
func (r *AIChecks) Decision(ctx context.Context, tenant, id shared.ID) (*aicheck.Decision, error) {
	var (
		d                   = aicheck.Decision{ID: id}
		check, person, bulk sql.NullString
		counts              []byte
	)
	err := r.q.db.QueryRowContext(ctx, `
		SELECT d.check_id::text, d.person::text, d.bulk_id::text, d.group_key, COALESCE(d.reason_key, ''), d.choice, d.token, d.finished_at IS NOT NULL, d.counts
		FROM ai_check_decisions d WHERE d.tenant_id = $1 AND d.id = $2`, tenant.String(), id.String()).
		Scan(&check, &person, &bulk, &d.Group.Key, &d.Reason, &d.Choice, &d.Token, &d.Finished, &counts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("AI check: %w", err)
	}
	for from, to := range map[*sql.NullString]*shared.ID{&check: &d.Check, &person: &d.Person, &bulk: &d.Bulk} {
		if p := parseNullID(*from); p != nil {
			*to = *p
		}
	}
	if err := json.Unmarshal(counts, &d.Counts); err != nil {
		return nil, err
	}
	d.Findings, err = scanCheckIDs(r.q.db.QueryContext(ctx, `
		SELECT c.finding_id::text FROM ai_check_findings c WHERE c.tenant_id = $1 AND c.decision_id = $2 ORDER BY c.finding_id`, tenant.String(), id.String()))
	if err != nil || d.Finished || d.Choice != aicheck.ChoiceReal {
		return &d, err
	}
	d.Moved, err = scanCheckIDs(r.q.db.QueryContext(ctx, `
		SELECT c.finding_id::text FROM ai_check_findings c `+aiCheckFindingByKey+`
		WHERE c.tenant_id = $1 AND c.decision_id = $2 AND f.status = 'confirmed' ORDER BY c.finding_id`, tenant.String(), id.String()))
	return &d, err
}

// Claim implements aicheck.Groups.
func (r *AIChecks) Claim(ctx context.Context, tenant shared.ID, d aicheck.Decision) error {
	return r.q.inTx(ctx, func(tx *sql.Tx) error {
		// One decision of a check at a time: the second one sees the first.
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2 FOR UPDATE`, tenant.String(), d.Check.String()).Scan(new(int)); errors.Is(err, sql.ErrNoRows) {
			return shared.ErrNotFound
		} else if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO ai_check_decisions (id, check_id, tenant_id, tool, check_name, parameter, verdict, group_key, reason_key, token, choice, person)
			VALUES ($3, $2, $1, $4, $5, $6, $7, $8, NULLIF($9, ''), $10, $11, $12) ON CONFLICT DO NOTHING`,
			tenant.String(), d.Check.String(), d.ID.String(), d.Group.Tool, d.Group.Check, d.Group.Parameter, string(d.Group.Verdict), d.Group.Key, d.Reason, d.Token, string(d.Choice), d.Person.String())
		if err != nil {
			return fmt.Errorf("AI check: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return aicheck.ErrSetChanged
		}
		res, err = tx.ExecContext(ctx, `
			UPDATE ai_check_findings t SET decision_id = $3
			WHERE t.tenant_id = $1 AND t.check_id = $2 AND t.finding_id IN (SELECT c.finding_id `+aiCheckAnswers+` AND c.finding_id = ANY($4::uuid[]) AND `+aiCheckWaits+`)`,
			tenant.String(), d.Check.String(), d.ID.String(), checkIDs(d.Findings))
		if err != nil {
			return fmt.Errorf("AI check: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if int(n) != len(d.Findings) {
			return aicheck.ErrSetChanged
		}
		return nil
	})
}

// Drop implements aicheck.Groups.
func (r *AIChecks) Drop(ctx context.Context, tenant, id shared.ID) error {
	_, err := r.q.db.ExecContext(ctx, `DELETE FROM ai_check_decisions WHERE tenant_id = $1 AND id = $2 AND finished_at IS NULL`, tenant.String(), id.String())
	return err
}

// FinishDecision implements aicheck.Groups.
func (r *AIChecks) FinishDecision(ctx context.Context, tenant shared.ID, d aicheck.Decision, notDone []shared.ID) error {
	counts, err := json.Marshal(d.Counts)
	if err != nil {
		return err
	}
	var bulk any
	if !d.Bulk.IsZero() {
		bulk = d.Bulk.String()
	}
	return r.q.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE ai_check_findings SET decision_id = NULL WHERE tenant_id = $1 AND decision_id = $2 AND finding_id = ANY($3::uuid[])`,
			tenant.String(), d.ID.String(), checkIDs(notDone)); err != nil {
			return fmt.Errorf("AI check: %w", err)
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE ai_check_decisions SET finished_at = now(), counts = $3, bulk_id = $4 WHERE tenant_id = $1 AND id = $2 AND finished_at IS NULL`,
			tenant.String(), d.ID.String(), counts, bulk)
		return err
	})
}

// GroupsWaiting implements aicheck.Groups. It is a number for the pace of the
// check and shown to nobody.
func (r *AIChecks) GroupsWaiting(ctx context.Context, tenant, check shared.ID) (n int, err error) {
	err = r.q.db.QueryRowContext(ctx, `SELECT count(DISTINCT `+aiCheckGroupKey+`) `+aiCheckAnswers+` AND `+aiCheckWaits, tenant.String(), check.String()).Scan(&n)
	return n, err
}
