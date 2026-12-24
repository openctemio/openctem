package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// WorkMailRepository keeps the queue of e-mails about people's own work
// (docs/specs/personal-email.md). Every statement names the organization.
type WorkMailRepository struct{ db *DB }

// NewWorkMailRepository creates the repository.
func NewWorkMailRepository(db *DB) *WorkMailRepository { return &WorkMailRepository{db: db} }

var _ workmail.Store = (*WorkMailRepository)(nil)

// Enqueue adds one waiting row per person and item, for active members of
// the organization that sends work e-mail; the same waiting event is kept
// once. An organization with it off queues nothing.
func (r *WorkMailRepository) Enqueue(ctx context.Context, ev workmail.Event) error {
	items, users := make([]string, len(ev.ItemIDs)), make([]string, len(ev.UserIDs))
	for i, id := range ev.ItemIDs {
		items[i] = id.String()
	}
	for i, id := range ev.UserIDs {
		users[i] = id.String()
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO work_email_queue (tenant_id, user_id, kind, item_kind, item_id, notification_type, severity)
		SELECT m.tenant_id, m.user_id, $2, $3, i.id, $4, $5
		FROM tenant_members m
		JOIN work_email_settings s ON s.tenant_id = m.tenant_id AND s.enabled_at IS NOT NULL
		CROSS JOIN unnest($6::uuid[]) AS i(id)
		WHERE m.tenant_id = $1 AND m.status = 'active'
		  AND ($8::uuid IS NULL OR m.user_id <> $8::uuid)
		  AND (m.user_id = ANY($7::uuid[]) OR EXISTS (
			SELECT 1 FROM group_members gm JOIN groups g ON g.id = gm.group_id
			WHERE g.id = $9::uuid AND g.tenant_id = $1 AND g.is_active AND gm.user_id = m.user_id))
		ON CONFLICT (tenant_id, user_id, kind, item_id) WHERE done_at IS NULL DO NOTHING`,
		ev.TenantID.String(), string(ev.Kind), string(ev.Item), ev.Type, ev.Severity,
		pq.Array(items), pq.Array(users), nullIDPtr(ev.ActorID), nullIDPtr(ev.GroupID))
	if err != nil {
		return fmt.Errorf("queue work e-mail: %w", err)
	}
	return nil
}

// mayGetNowSQL: no e-mail in the last MinInterval and fewer than MaxPerDay in
// 24 hours, for the person q at time $1.
var mayGetNowSQL = fmt.Sprintf(`NOT EXISTS (
		SELECT 1 FROM work_email_sends s WHERE s.tenant_id = q.tenant_id AND s.user_id = q.user_id
		  AND s.sent_at > $1::timestamptz - interval '%d seconds')
	  AND (SELECT count(*) FROM work_email_sends s WHERE s.tenant_id = q.tenant_id AND s.user_id = q.user_id
		  AND s.sent_at > $1::timestamptz - interval '24 hours') < %d`,
	int(workmail.MinInterval.Seconds()), workmail.MaxPerDay)

var holdSQL = fmt.Sprintf(`$1::timestamptz - interval '%d seconds'`, int(workmail.Hold.Seconds()))

// Waiting lists the organizations with an event that waited for Hold.
func (r *WorkMailRepository) Waiting(ctx context.Context, now time.Time) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT tenant_id::text FROM work_email_queue
		WHERE done_at IS NULL AND created_at <= `+holdSQL, now)
	if err != nil {
		return nil, fmt.Errorf("list organizations with work e-mail: %w", err)
	}
	return scanIDs(rows)
}

// Due lists people of these organizations whose oldest event waited for Hold
// and who may get an e-mail now, the longest waiting first.
func (r *WorkMailRepository) Due(ctx context.Context, now time.Time, organizations []shared.ID, limit int) ([]workmail.Person, error) {
	raw := make([]string, len(organizations))
	for i, id := range organizations {
		raw[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT q.tenant_id::text, q.user_id::text FROM (
			SELECT tenant_id, user_id, min(created_at) AS oldest FROM work_email_queue
			WHERE done_at IS NULL AND created_at <= `+holdSQL+` AND tenant_id = ANY($3::uuid[])
			GROUP BY tenant_id, user_id) q
		WHERE `+mayGetNowSQL+`
		ORDER BY q.oldest LIMIT $2`, now, limit, pq.Array(raw))
	if err != nil {
		return nil, fmt.Errorf("list due work e-mail: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []workmail.Person
	for rows.Next() {
		var p workmail.Person
		if err := rows.Scan(&p.TenantID, &p.UserID); err != nil {
			return nil, fmt.Errorf("scan due work e-mail: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Take reserves the e-mail and hands out every waiting event of the person in
// one transaction. One worker per person at a time: a second one finds the
// lock taken, or the reservation already there.
func (r *WorkMailRepository) Take(ctx context.Context, p workmail.Person, now time.Time) (send shared.ID, entries []workmail.Entry, ok bool, err error) {
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var free bool
		if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('work_email:' || $1 || ':' || $2, 0))`,
			p.TenantID.String(), p.UserID.String()).Scan(&free); err != nil || !free {
			return err
		}
		id := shared.NewID()
		//nolint:gosec // G202: holdSQL and mayGetNowSQL are fixed SQL; every value is a parameter
		res, err := tx.ExecContext(ctx, `
			INSERT INTO work_email_sends (id, tenant_id, user_id, sent_at)
			SELECT $2, q.tenant_id, q.user_id, $1
			FROM (SELECT $3::uuid AS tenant_id, $4::uuid AS user_id) q
			WHERE EXISTS (SELECT 1 FROM work_email_queue w WHERE w.tenant_id = q.tenant_id AND w.user_id = q.user_id
				AND w.done_at IS NULL AND w.created_at <= `+holdSQL+`)
			  AND `+mayGetNowSQL, now, id.String(), p.TenantID.String(), p.UserID.String())
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		rows, err := tx.QueryContext(ctx, `
			UPDATE work_email_queue SET done_at = $3, attempts = attempts + 1
			WHERE tenant_id = $1 AND user_id = $2 AND done_at IS NULL
			RETURNING id::text, kind, item_kind, item_id::text, notification_type, severity, created_at`,
			p.TenantID.String(), p.UserID.String(), now)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var e workmail.Entry
			var kind, item string
			if err := rows.Scan(&e.ID, &kind, &item, &e.ItemID, &e.Type, &e.Severity, &e.CreatedAt); err != nil {
				return err
			}
			e.Kind, e.Item = workmail.Kind(kind), participation.ItemKind(item)
			entries = append(entries, e)
		}
		send, ok = id, true
		return rows.Err()
	})
	if err != nil {
		return shared.ID{}, nil, false, fmt.Errorf("take work e-mail: %w", err)
	}
	return send, entries, ok, nil
}

// Release removes the reservation of an e-mail nobody needed.
func (r *WorkMailRepository) Release(ctx context.Context, p workmail.Person, send shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM work_email_sends WHERE tenant_id = $1 AND user_id = $2 AND id = $3`,
		p.TenantID.String(), p.UserID.String(), send.String()); err != nil {
		return fmt.Errorf("release work e-mail: %w", err)
	}
	return nil
}

// Return makes entries wait again after a failed check or send, unless they
// were tried maxAttempts times or the same event was queued meanwhile.
func (r *WorkMailRepository) Return(ctx context.Context, p workmail.Person, send shared.ID, ids []shared.ID, maxAttempts int) error {
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE work_email_queue q SET done_at = NULL
		WHERE q.tenant_id = $1 AND q.user_id = $2 AND q.id = ANY($3::uuid[]) AND q.attempts < $4
		  AND NOT EXISTS (SELECT 1 FROM work_email_queue w WHERE w.tenant_id = q.tenant_id AND w.user_id = q.user_id
			AND w.kind = q.kind AND w.item_id = q.item_id AND w.done_at IS NULL)`,
		p.TenantID.String(), p.UserID.String(), pq.Array(raw), maxAttempts); err != nil {
		return fmt.Errorf("give work e-mail back: %w", err)
	}
	return r.Release(ctx, p, send)
}

// Recipient reads the person as they are now. Someone who is not a member of
// the organization is not active and has no address.
func (r *WorkMailRepository) Recipient(ctx context.Context, p workmail.Person) (workmail.Recipient, error) {
	var (
		to     workmail.Recipient
		on     sql.NullTime
		muted  sql.NullString
		minSev sql.NullString
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT u.email, t.name,
		       m.status = 'active' AND u.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now()),
		       s.enabled_at, COALESCE(np.work_email, true), np.muted_types::text, np.min_severity
		FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		JOIN tenants t ON t.id = m.tenant_id
		LEFT JOIN work_email_settings s ON s.tenant_id = m.tenant_id
		LEFT JOIN notification_preferences np ON np.tenant_id = m.tenant_id AND np.user_id = m.user_id
		WHERE m.tenant_id = $1 AND m.user_id = $2`, p.TenantID.String(), p.UserID.String()).
		Scan(&to.Email, &to.Organization, &to.Active, &on, &to.WantsMail, &muted, &minSev)
	if errors.Is(err, sql.ErrNoRows) {
		return workmail.Recipient{}, nil
	}
	if err != nil {
		return workmail.Recipient{}, fmt.Errorf("read work e-mail recipient: %w", err)
	}
	if on.Valid {
		to.OnSince = &on.Time
	}
	var types []string
	if muted.Valid && muted.String != "" {
		if err := json.Unmarshal([]byte(muted.String), &types); err != nil {
			return workmail.Recipient{}, fmt.Errorf("read muted types: %w", err)
		}
	}
	to.Prefs = notification.ReconstitutePref(p.TenantID, p.UserID, true, "none", types, minSev.String, time.Time{})
	return to, nil
}

// notTheirsSQL: the entry q says that a finding or task is on the person, and
// it is not any more: they are not its assignee, nor an active team's member.
const notTheirsSQL = `(q.kind IN ('assigned', 'due_soon', 'overdue') AND NOT CASE q.item_kind
			WHEN 'finding' THEN
				EXISTS (SELECT 1 FROM findings f WHERE f.tenant_id = q.tenant_id AND f.id = q.item_id AND f.assigned_to = q.user_id)
				OR EXISTS (SELECT 1 FROM finding_group_assignments a
					JOIN groups g ON g.id = a.group_id AND g.tenant_id = a.tenant_id AND g.is_active
					JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = q.user_id
					WHERE a.tenant_id = q.tenant_id AND a.finding_id = q.item_id)
			WHEN 'task' THEN
				EXISTS (SELECT 1 FROM remediation_tasks t WHERE t.tenant_id = q.tenant_id AND t.id = q.item_id
					AND (t.assignee_user_id = q.user_id OR EXISTS (SELECT 1 FROM groups g
						JOIN group_members gm ON gm.group_id = g.id AND gm.user_id = q.user_id
						WHERE g.id = t.assignee_group_id AND g.tenant_id = t.tenant_id AND g.is_active)))
			ELSE false END)`

// LeaveOut returns the entries about a finding that is held, hidden as out of
// scope or gone, those
// whose notice the person read since the event, and those about an assignment
// or a deadline that is no longer theirs.
func (r *WorkMailRepository) LeaveOut(ctx context.Context, p workmail.Person, entries []workmail.Entry) (map[shared.ID]bool, error) {
	ids := make([]string, len(entries))
	for i, e := range entries {
		ids[i] = e.ID.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT q.id::text FROM work_email_queue q
		WHERE q.tenant_id = $1 AND q.user_id = $2 AND q.id = ANY($3::uuid[])
		  AND ((q.item_kind = 'finding' AND NOT EXISTS (
				SELECT 1 FROM findings f WHERE f.tenant_id = q.tenant_id AND f.id = q.item_id
				  AND NOT f.asset_out_of_scope AND `+vulnerability.NotHeldSQL("f.verification_state")+`))
			OR EXISTS (
				SELECT 1 FROM notifications n
				LEFT JOIN notification_reads nr ON nr.notification_id = n.id AND nr.user_id = q.user_id
				LEFT JOIN notification_state ns ON ns.tenant_id = n.tenant_id AND ns.user_id = q.user_id
				WHERE n.tenant_id = q.tenant_id AND n.resource_id = q.item_id
				  AND n.notification_type = q.notification_type
				  AND n.audience = 'user' AND n.audience_id = q.user_id
				  AND n.created_at >= q.created_at - interval '1 minute'
				  AND (nr.notification_id IS NOT NULL OR n.created_at <= ns.last_read_all_at))
			OR `+notTheirsSQL+`)`,
		p.TenantID.String(), p.UserID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("check work e-mail: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[shared.ID]bool{}
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan work e-mail check: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// Prune deletes entries handled and e-mails sent before done, and entries that
// wait since before waiting: nobody is e-mailed about them any more.
func (r *WorkMailRepository) Prune(ctx context.Context, done, waiting time.Time) (int64, error) {
	var total int64
	for _, x := range []struct {
		q      string
		before time.Time
	}{
		{`DELETE FROM work_email_queue WHERE done_at IS NOT NULL AND done_at < $1`, done},
		{`DELETE FROM work_email_queue WHERE done_at IS NULL AND created_at < $1`, waiting},
		{`DELETE FROM work_email_sends WHERE sent_at < $1`, done},
	} {
		res, err := r.db.ExecContext(ctx, x.q, x.before)
		if err != nil {
			return total, fmt.Errorf("prune work e-mail: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// ReadSettings reads the organization's choice; no row is an organization from
// before the upgrade.
func (r *WorkMailRepository) ReadSettings(ctx context.Context, tenantID shared.ID) (workmail.Settings, error) {
	var on, notice sql.NullTime
	err := r.db.QueryRowContext(ctx, `SELECT enabled_at, notice_done_at FROM work_email_settings WHERE tenant_id = $1`, tenantID.String()).Scan(&on, &notice)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return workmail.Settings{}, fmt.Errorf("read work e-mail settings: %w", err)
	}
	out := workmail.Settings{Enabled: on.Valid, Notice: !on.Valid && !notice.Valid}
	if on.Valid {
		out.Since = &on.Time
	}
	return out, nil
}

// Switch turns it on from now, or off. Turning on what is on keeps the
// time it started.
func (r *WorkMailRepository) Switch(ctx context.Context, tenantID shared.ID, on bool, by shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO work_email_settings AS s (tenant_id, enabled_at, notice_done_at, updated_by)
		VALUES ($1, CASE WHEN $2 THEN now() END, now(), $3)
		ON CONFLICT (tenant_id) DO UPDATE
		SET enabled_at = CASE WHEN $2 THEN now() END, notice_done_at = COALESCE(s.notice_done_at, now()),
		    updated_by = EXCLUDED.updated_by, updated_at = now()
		WHERE (s.enabled_at IS NOT NULL) <> $2`, tenantID.String(), on, nullIDPtr(&by))
	if err != nil {
		return false, fmt.Errorf("save work e-mail settings: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DismissNotice marks the administrators' notice done.
func (r *WorkMailRepository) DismissNotice(ctx context.Context, tenantID, by shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO work_email_settings AS s (tenant_id, notice_done_at, updated_by) VALUES ($1, now(), $2)
		ON CONFLICT (tenant_id) DO UPDATE SET notice_done_at = now(), updated_by = EXCLUDED.updated_by, updated_at = now()
		WHERE s.notice_done_at IS NULL`, tenantID.String(), nullIDPtr(&by)); err != nil {
		return fmt.Errorf("dismiss work e-mail notice: %w", err)
	}
	return nil
}

// dueWindowDays is how long before the deadline a person hears.
const dueWindowDays = 3

// dueSoonSQL picks the open findings whose deadline is within the window ($2
// days), in the organizations with work e-mail on; a finding that entered the
// window before the organization turned it on is left out. It runs every ten
// minutes over every organization, so it repeats the conditions of
// idx_findings_sla_breach_due and reads only that range of the index: a
// breach is never announced before the deadline.
var dueSoonSQL = `
			SELECT f.tenant_id, f.id, f.severity, f.assigned_to, 'due_soon' AS kind,
			       COALESCE(f.sla_started_at, f.created_at) AS clock
			FROM findings f
			JOIN work_email_settings s ON s.tenant_id = f.tenant_id AND s.enabled_at IS NOT NULL
			WHERE f.sla_deadline > $1::timestamptz
			  AND f.sla_deadline <= $1::timestamptz + make_interval(days => $2)
			  AND f.sla_deadline >= s.enabled_at + make_interval(days => $2)
			  AND f.sla_breach_notified_at IS NULL AND f.sla_deadline IS NOT NULL AND NOT f.branch_only
			  AND f.status <> 'fix_applied' AND ` + vulnerability.OpenStatusSQL("f.status") + `
			  AND NOT f.asset_out_of_scope AND ` + vulnerability.NotHeldSQL("f.verification_state")

// overdueSQL is the findings of $1, in organization $2, whose breach was just announced.
var overdueSQL = `
			SELECT f.tenant_id, f.id, f.severity, f.assigned_to, 'overdue' AS kind,
			       COALESCE(f.sla_started_at, f.created_at) AS clock
			FROM findings f
			JOIN work_email_settings s ON s.tenant_id = f.tenant_id AND f.sla_deadline >= s.enabled_at
			WHERE f.id = ANY($1::uuid[]) AND f.tenant_id = $2 AND f.sla_deadline <= now() AND NOT f.branch_only
			  AND f.status <> 'fix_applied' AND ` + vulnerability.OpenStatusSQL("f.status") + `
			  AND NOT f.asset_out_of_scope AND ` + vulnerability.NotHeldSQL("f.verification_state")

// queueDeadlinesSQL queues the findings of due for the assignee or the members
// of the assigned team who can get e-mail now: active, with an address, and
// not switched off. The marker keeps it to once per person, kind and SLA clock.
func queueDeadlinesSQL(due string) string {
	return `
		WITH due AS (` + due + `
		), who AS (
			SELECT d.*, d.assigned_to AS user_id FROM due d WHERE d.assigned_to IS NOT NULL
			UNION
			SELECT d.*, gm.user_id FROM due d
			JOIN finding_group_assignments a ON a.tenant_id = d.tenant_id AND a.finding_id = d.id
			JOIN groups g ON g.id = a.group_id AND g.tenant_id = d.tenant_id AND g.is_active
			JOIN group_members gm ON gm.group_id = g.id
		), fresh AS (
			INSERT INTO work_email_due_sent (tenant_id, finding_id, user_id, kind, clock)
			SELECT w.tenant_id, w.id, w.user_id, w.kind, w.clock FROM who w
			JOIN tenant_members m ON m.tenant_id = w.tenant_id AND m.user_id = w.user_id AND m.status = 'active'
			  AND (m.expires_at IS NULL OR m.expires_at > now())
			JOIN users u ON u.id = m.user_id AND u.status = 'active' AND u.email <> ''
			LEFT JOIN notification_preferences np ON np.tenant_id = m.tenant_id AND np.user_id = m.user_id
			WHERE COALESCE(np.work_email, true)
			ON CONFLICT DO NOTHING
			RETURNING tenant_id, finding_id, user_id, kind
		)
		INSERT INTO work_email_queue (tenant_id, user_id, kind, item_kind, item_id, notification_type, severity)
		SELECT n.tenant_id, n.user_id, n.kind, 'finding', n.finding_id, 'sla_breach', d.severity
		FROM fresh n JOIN due d ON d.id = n.finding_id
		ON CONFLICT (tenant_id, user_id, kind, item_id) WHERE done_at IS NULL DO NOTHING`
}

// EnqueueDueSoon queues the findings that are due within dueWindowDays. One
// that is held or hidden as out of scope, or whose fix is already claimed, is
// left out.
func (r *WorkMailRepository) EnqueueDueSoon(ctx context.Context, now time.Time) (int64, error) {
	res, err := r.db.ExecContext(ctx, queueDeadlinesSQL(dueSoonSQL), now, dueWindowDays)
	if err != nil {
		return 0, fmt.Errorf("queue deadlines for work e-mail: %w", err)
	}
	return res.RowsAffected()
}

// EnqueueOverdueTx queues findings of an organization whose SLA breach is being announced in tx,
// so nothing has to search for them. A breach from before the organization
// turned work e-mail on is left out.
func (r *WorkMailRepository) EnqueueOverdueTx(ctx context.Context, tx *sql.Tx, tenantID string, findingIDs []string) error {
	if _, err := tx.ExecContext(ctx, queueDeadlinesSQL(overdueSQL), pq.Array(findingIDs), tenantID); err != nil {
		return fmt.Errorf("queue overdue findings for work e-mail: %w", err)
	}
	return nil
}
