package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// aiMailRetry is how long a taken e-mail stays with its worker, and
	// aiMailTries how often it is tried.
	aiMailRetry = `interval '15 minutes'`
	aiMailTries = `40`
)

var _ aicheck.Mails = (*AIChecks)(nil)

// MailsDue implements aicheck.Mails. The events of all checks come from their
// state now: after five minutes, unless the person read the notice in the
// product, and not after three days. A used up budget counts once for each UTC
// month, a model that is away after two hours and at most once a day,
// a connection that refuses once until it has answered. It reads every organization on purpose;
// each row carries its own.
func (r *AIChecks) MailsDue(ctx context.Context, now time.Time) (out []aicheck.Mail, err error) {
	rows, err := r.q.db.QueryContext(ctx, `
		WITH due AS (
			SELECT k.tenant_id, k.id, COALESCE(k.taken_over_by, k.started_by) AS person, COALESCE(k.held, '') AS why, e.event, e.since,
			       CASE e.event WHEN 'budget' THEN $2 ELSE (extract(epoch FROM e.since) * 1000000)::bigint::text END AS occurrence
			FROM ai_checks k
			CROSS JOIN LATERAL (
				SELECT 'stands_still' AS event, CASE WHEN k.held = 'provider' THEN COALESCE(k.refusing_since, k.held_since) ELSE k.held_since END AS since
				WHERE k.state IN ('trial', 'review', 'running') AND k.held IN ('limit', 'answers_fail', 'provider', 'not_allowed', 'connection_changed', 'first_500', 'not_opened')
				UNION ALL
				SELECT 'budget', k.held_since WHERE k.state IN ('trial', 'review', 'running') AND k.held = 'budget'
				UNION ALL
				SELECT 'model_away', k.away_since WHERE k.state IN ('trial', 'review', 'running') AND k.held = 'model_away'
				UNION ALL
				SELECT 'done', k.ended_at WHERE k.state = 'done'
				UNION ALL
				SELECT 'trial_waits', (SELECT max(q.ended_at) FROM ai_check_questions q WHERE q.tenant_id = k.tenant_id AND q.check_id = k.id AND q.in_trial)
				WHERE k.state = 'review' AND k.held IS NULL
				  AND NOT EXISTS (SELECT 1 FROM ai_check_judgements j WHERE j.tenant_id = k.tenant_id AND j.check_id = k.id)
				  AND EXISTS (SELECT 1 FROM ai_check_findings c WHERE c.tenant_id = k.tenant_id AND c.check_id = k.id AND c.in_trial AND c.verdict IS NOT NULL)
			) e
			WHERE COALESCE(k.taken_over_by, k.started_by) IS NOT NULL
			  AND e.since <= $1::timestamptz - CASE e.event WHEN 'model_away' THEN interval '2 hours' ELSE interval '5 minutes' END
			  AND (e.event IN ('budget', 'model_away') OR e.since > $1::timestamptz - interval '3 days')
		)
		SELECT d.tenant_id::text, d.id::text, d.person::text, d.event, d.why, d.occurrence, d.since
		FROM due d
		WHERE NOT EXISTS (
				SELECT 1 FROM ai_check_mails m
				WHERE m.tenant_id = d.tenant_id AND m.check_id = d.id AND m.event = d.event AND m.occurrence = d.occurrence
				  AND (m.closed_at IS NOT NULL OR m.attempts >= `+aiMailTries+` OR m.taken_at > $1::timestamptz - `+aiMailRetry+`))
		  AND NOT (d.event = 'model_away' AND EXISTS (
				SELECT 1 FROM ai_check_mails m
				WHERE m.tenant_id = d.tenant_id AND m.check_id = d.id AND m.event = 'model_away' AND m.sent_at > $1::timestamptz - interval '24 hours'))
		  AND NOT (d.event <> 'model_away' AND EXISTS (
				SELECT 1 FROM notifications n
				LEFT JOIN notification_reads nr ON nr.notification_id = n.id AND nr.user_id = d.person
				LEFT JOIN notification_state ns ON ns.tenant_id = n.tenant_id AND ns.user_id = d.person
				WHERE n.tenant_id = d.tenant_id AND n.audience = 'user' AND n.audience_id = d.person
				  AND n.resource_type = 'ai_check' AND n.resource_id = d.id AND n.created_at >= d.since - interval '1 minute'
				  AND (nr.notification_id IS NOT NULL OR n.created_at <= ns.last_read_all_at)))
		ORDER BY d.since, d.id
		LIMIT 500`, now, now.UTC().Format("2006-01"))
	if err != nil {
		return nil, fmt.Errorf("AI check e-mails: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			m                     aicheck.Mail
			tenant, check, person string
		)
		if err := rows.Scan(&tenant, &check, &person, &m.Event, &m.Why, &m.Occurrence, &m.Since); err != nil {
			return nil, err
		}
		for _, x := range []struct {
			to   *shared.ID
			from string
		}{{&m.Tenant, tenant}, {&m.Check, check}, {&m.Person, person}} {
			if *x.to, err = shared.IDFromString(x.from); err != nil {
				return nil, err
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// TakeMail implements aicheck.Mails.
func (r *AIChecks) TakeMail(ctx context.Context, m aicheck.Mail, now time.Time) (bool, error) {
	res, err := r.q.db.ExecContext(ctx, `
		INSERT INTO ai_check_mails AS m (check_id, tenant_id, event, occurrence, attempts, taken_at)
		SELECT k.id, k.tenant_id, $3, $4, 1, $5 FROM ai_checks k WHERE k.tenant_id = $1 AND k.id = $2
		ON CONFLICT (check_id, event, occurrence) DO UPDATE SET attempts = m.attempts + 1, taken_at = EXCLUDED.taken_at
		WHERE m.tenant_id = $1 AND m.closed_at IS NULL AND m.attempts < `+aiMailTries+` AND m.taken_at <= $5::timestamptz - `+aiMailRetry,
		m.Tenant.String(), m.Check.String(), string(m.Event), m.Occurrence, now)
	if err != nil {
		return false, fmt.Errorf("AI check e-mail: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CloseMail implements aicheck.Mails.
func (r *AIChecks) CloseMail(ctx context.Context, m aicheck.Mail, sent bool) error {
	_, err := r.q.db.ExecContext(ctx, `
		UPDATE ai_check_mails SET closed_at = now(), sent_at = CASE WHEN $5 THEN now() END
		WHERE tenant_id = $1 AND check_id = $2 AND event = $3 AND occurrence = $4`,
		m.Tenant.String(), m.Check.String(), string(m.Event), m.Occurrence, sent)
	return err
}
