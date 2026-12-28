package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	appjira "github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// JiraChangeRepository keeps what webhook messages and reading share about
// the changes of linked tickets (docs/specs/jira-changes-without-webhook.md):
// jira_change_reads, jira_change_entries and jira_own_moves.
type JiraChangeRepository struct {
	db    *DB
	slots *lockSlots
}

// Ticket locks pin a pool connection each, as the finding locks do
// (findingLockSlots); an organization's slow site cannot hold them all.
const (
	issueLockSlots          = 8
	issueLockSlotsPerTenant = 3
	// issueLockWait bounds the wait for another change of the same ticket.
	issueLockWait = 20 * time.Second
)

// NewJiraChangeRepository creates the repository.
func NewJiraChangeRepository(db *DB) *JiraChangeRepository {
	return &JiraChangeRepository{db: db, slots: newLockSlots(issueLockSlots, issueLockSlotsPerTenant)}
}

var _ appjira.ChangeStore = (*JiraChangeRepository)(nil)

// FollowsTicket reads the switch.
func (r *JiraChangeRepository) FollowsTicket(ctx context.Context, tenantID, integrationID shared.ID) (bool, error) {
	st, err := NewTicketingSyncSettingsRepository(r.db).Get(ctx, tenantID, integrationID)
	return st.FindingFollowsTicket, err
}

// RecordMessage remembers the time of a signed message (written at most once
// a minute).
func (r *JiraChangeRepository) RecordMessage(ctx context.Context, tenantID, integrationID shared.ID, applied bool) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO jira_change_reads AS c (tenant_id, integration_id, last_message_at, last_ignored_message_at)
		VALUES ($1, $2, CASE WHEN $3::boolean THEN now() END, CASE WHEN NOT $3::boolean THEN now() END)
		ON CONFLICT (tenant_id, integration_id) DO UPDATE SET
			last_message_at = COALESCE(EXCLUDED.last_message_at, c.last_message_at),
			last_ignored_message_at = COALESCE(EXCLUDED.last_ignored_message_at, c.last_ignored_message_at)
		WHERE COALESCE(CASE WHEN $3::boolean THEN c.last_message_at ELSE c.last_ignored_message_at END, '-infinity') < now() - interval '1 minute'`,
		tenantID.String(), integrationID.String(), applied)
	if err != nil {
		return fmt.Errorf("record jira message: %w", err)
	}
	return nil
}

// LockIssue takes an advisory lock on one ticket, on a connection of its own.
func (r *JiraChangeRepository) LockIssue(ctx context.Context, tenantID, integrationID shared.ID, issueID string) (func(), error) {
	key := "jira-issue|" + tenantID.String() + "|" + integrationID.String() + "|" + issueID
	wctx, cancel := context.WithTimeout(ctx, issueLockWait)
	defer cancel()
	release, err := r.slots.acquire(wctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("lock ticket: %w", err)
	}
	conn, err := r.db.Conn(wctx)
	if err != nil {
		release()
		return nil, fmt.Errorf("lock ticket: %w", err)
	}
	if _, err := conn.ExecContext(wctx, `SELECT pg_advisory_lock(hashtextextended($1, 0))`, key); err != nil {
		// A canceled wait may leave the lock request behind: drop the connection.
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
		release()
		return nil, fmt.Errorf("lock ticket: %w", err)
	}
	return func() {
		defer release()
		uctx, ucancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ucancel()
		if _, err := conn.ExecContext(uctx, `SELECT pg_advisory_unlock(hashtextextended($1, 0))`, key); err != nil {
			// Never hand a connection that may still hold the lock back to the pool.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	}, nil
}

// Handled lists what was handled of one ticket.
func (r *JiraChangeRepository) Handled(ctx context.Context, tenantID, integrationID shared.ID, issueID string) ([]appjira.HandledChange, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT kind, entry_id, entry_at FROM jira_change_entries
		WHERE tenant_id = $1 AND integration_id = $2 AND issue_id = $3`,
		tenantID.String(), integrationID.String(), issueID)
	if err != nil {
		return nil, fmt.Errorf("list handled jira changes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []appjira.HandledChange
	for rows.Next() {
		var h appjira.HandledChange
		if err := rows.Scan(&h.Kind, &h.ID, &h.At); err != nil {
			return nil, fmt.Errorf("scan handled jira change: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// MarkHandled records changes as handled; one already recorded stays.
func (r *JiraChangeRepository) MarkHandled(ctx context.Context, tenantID, integrationID shared.ID, issueID string, changes ...appjira.HandledChange) error {
	if len(changes) == 0 {
		return nil
	}
	kinds, ids, ats := make([]string, len(changes)), make([]string, len(changes)), make([]string, len(changes))
	for i, c := range changes {
		kinds[i], ids[i], ats[i] = string(c.Kind), c.ID, c.At.UTC().Format(time.RFC3339Nano)
	}
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO jira_change_entries (tenant_id, integration_id, issue_id, kind, entry_id, entry_at)
		SELECT $1, $2, $3, k, e, a FROM unnest($4::text[], $5::text[], $6::timestamptz[]) AS t(k, e, a)
		ON CONFLICT DO NOTHING`,
		tenantID.String(), integrationID.String(), issueID, pq.Array(kinds), pq.Array(ids), pq.Array(ats)); err != nil {
		return fmt.Errorf("record handled jira changes: %w", err)
	}
	return nil
}

// RecordMove stores a move the platform is about to make.
func (r *JiraChangeRepository) RecordMove(ctx context.Context, m appjira.OwnMove) (shared.ID, error) {
	id := shared.NewID()
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO jira_own_moves (id, tenant_id, integration_id, issue_key, from_status_id, from_status, to_status_id, to_status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id.String(), m.TenantID.String(), m.IntegrationID.String(), safetext.SingleLine(m.IssueKey, 64),
		safetext.SingleLine(m.From.ID, 64), safetext.SingleLine(m.From.Name, 128),
		safetext.SingleLine(m.To.ID, 64), safetext.SingleLine(m.To.Name, 128)); err != nil {
		return id, fmt.Errorf("record own jira move: %w", err)
	}
	return id, nil
}

// ConfirmMove records that the tracker made the move.
func (r *JiraChangeRepository) ConfirmMove(ctx context.Context, tenantID, moveID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE jira_own_moves SET confirmed_at = now() WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), moveID.String()); err != nil {
		return fmt.Errorf("confirm own jira move: %w", err)
	}
	return nil
}

// DropMove removes a move the tracker refused.
func (r *JiraChangeRepository) DropMove(ctx context.Context, tenantID, moveID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM jira_own_moves WHERE tenant_id = $1 AND id = $2 AND entry_id IS NULL`,
		tenantID.String(), moveID.String()); err != nil {
		return fmt.Errorf("drop own jira move: %w", err)
	}
	return nil
}

// MatchMove uses up the oldest recorded move that fits the entry. Statuses
// are compared by id when both sides have one, else by name; an unknown
// status before the move fits any.
func (r *JiraChangeRepository) MatchMove(ctx context.Context, m appjira.OwnMove, entryID string) (bool, error) {
	if was, err := r.WasOwnMove(ctx, m.TenantID, m.IntegrationID, entryID); err != nil || was {
		return was, err
	}
	var one int
	err := r.db.QueryRowContext(ctx, `
		UPDATE jira_own_moves SET entry_id = $4
		WHERE tenant_id = $1 AND id = (
			SELECT id FROM jira_own_moves
			WHERE tenant_id = $1 AND integration_id = $2 AND issue_key = $3 AND entry_id IS NULL
			  AND created_at > now() - CASE WHEN confirmed_at IS NULL THEN $9::interval ELSE $10::interval END
			  AND CASE WHEN to_status_id <> '' AND $7::text <> '' THEN to_status_id = $7::text ELSE lower(to_status) = lower($8::text) END
			  AND ((from_status_id = '' AND from_status = '')
			       OR CASE WHEN from_status_id <> '' AND $5::text <> '' THEN from_status_id = $5::text ELSE lower(from_status) = lower($6::text) END)
			ORDER BY created_at, id LIMIT 1 FOR UPDATE)
		RETURNING 1`,
		m.TenantID.String(), m.IntegrationID.String(), m.IssueKey, entryID,
		m.From.ID, m.From.Name, m.To.ID, m.To.Name,
		pgSeconds(appjira.OwnMoveOpenFor), pgSeconds(appjira.OwnMoveKeptFor)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("match own jira move: %w", err)
	}
	return true, nil
}

// WasOwnMove reports whether the entry matched a recorded move.
func (r *JiraChangeRepository) WasOwnMove(ctx context.Context, tenantID, integrationID shared.ID, entryID string) (bool, error) {
	var was bool
	if err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM jira_own_moves WHERE tenant_id = $1 AND integration_id = $2 AND entry_id = $3)`,
		tenantID.String(), integrationID.String(), entryID).Scan(&was); err != nil {
		return false, fmt.Errorf("look up own jira move: %w", err)
	}
	return was, nil
}

func pgSeconds(d time.Duration) string { return fmt.Sprintf("%d seconds", int64(d.Seconds())) }

// RecordComment stores a comment that is about to be sent.
func (r *JiraChangeRepository) RecordComment(ctx context.Context, c appjira.OwnComment) (shared.ID, error) {
	id := shared.NewID()
	if _, err := r.db.ExecContext(ctx, `
		INSERT INTO jira_own_comments (id, tenant_id, integration_id, issue_key, text_hash) VALUES ($1, $2, $3, $4, $5)`,
		id.String(), c.TenantID.String(), c.IntegrationID.String(), safetext.SingleLine(c.IssueKey, 64), c.TextHash); err != nil {
		return id, fmt.Errorf("record own jira comment: %w", err)
	}
	return id, nil
}

// ConfirmComment stores the id the tracker gave the comment.
func (r *JiraChangeRepository) ConfirmComment(ctx context.Context, tenantID, recordID shared.ID, commentID string) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE jira_own_comments SET comment_id = $3 WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), recordID.String(), commentID); err != nil {
		return fmt.Errorf("confirm own jira comment: %w", err)
	}
	return nil
}

// DropComment removes a comment the tracker refused.
func (r *JiraChangeRepository) DropComment(ctx context.Context, tenantID, recordID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM jira_own_comments WHERE tenant_id = $1 AND id = $2 AND comment_id IS NULL`,
		tenantID.String(), recordID.String()); err != nil {
		return fmt.Errorf("drop own jira comment: %w", err)
	}
	return nil
}

// MatchComment finds a comment among ours, by its id or by the text of a
// record that has no id yet; the match gives that record the id.
func (r *JiraChangeRepository) MatchComment(ctx context.Context, c appjira.OwnComment, commentID string, byText bool) (appjira.CommentMatch, error) {
	var same sql.NullBool
	if err := r.db.QueryRowContext(ctx, `
		SELECT bool_or(text_hash = $4) FROM jira_own_comments WHERE tenant_id = $1 AND integration_id = $2 AND comment_id = $3`,
		c.TenantID.String(), c.IntegrationID.String(), commentID, c.TextHash).Scan(&same); err != nil {
		return appjira.CommentMatch{}, fmt.Errorf("find own jira comment: %w", err)
	}
	if same.Valid {
		return appjira.CommentMatch{Own: true, SameText: same.Bool}, nil
	}
	if !byText {
		return appjira.CommentMatch{}, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE jira_own_comments SET comment_id = $4
		WHERE tenant_id = $1 AND id = (
			SELECT id FROM jira_own_comments
			WHERE tenant_id = $1 AND integration_id = $2 AND issue_key = $3 AND comment_id IS NULL AND text_hash = $5
			ORDER BY created_at, id LIMIT 1 FOR UPDATE)`,
		c.TenantID.String(), c.IntegrationID.String(), c.IssueKey, commentID, c.TextHash)
	if err != nil {
		return appjira.CommentMatch{}, fmt.Errorf("match own jira comment: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return appjira.CommentMatch{}, fmt.Errorf("match own jira comment: %w", err)
	}
	return appjira.CommentMatch{Own: n > 0, SameText: n > 0}, nil
}

// OwnAccount is the tracker account of the connection as last read.
func (r *JiraChangeRepository) OwnAccount(ctx context.Context, tenantID, integrationID shared.ID) (string, error) {
	var account string
	err := r.db.QueryRowContext(ctx, `SELECT own_account FROM jira_change_reads WHERE tenant_id = $1 AND integration_id = $2`,
		tenantID.String(), integrationID.String()).Scan(&account)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("read jira account: %w", err)
	}
	return account, nil
}

// LinkedIssues finds which of the changed tickets the connection links: an
// active link by the ticket's id (by key for a link that stored no id), or a
// campaign's epic on the connection's site.
func (r *JiraChangeRepository) LinkedIssues(ctx context.Context, tenantID, integrationID shared.ID, site string, issues []appjira.ChangedIssue) ([]appjira.LinkedIssue, error) {
	if len(issues) == 0 {
		return nil, nil
	}
	ids, keys := make([]string, len(issues)), make([]string, len(issues))
	for i, is := range issues {
		ids[i], keys[i] = is.ID, is.Key
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.id, c.key, min(l.at), bool_or(l.platform)
		FROM unnest($3::text[], $4::text[]) WITH ORDINALITY AS c(id, key, n)
		JOIN (
			SELECT external_id, external_key, created_at AS at, source = 'platform' AS platform
			FROM ticket_links
			WHERE tenant_id = $1 AND integration_id = $2 AND state = 'active'
			  AND (external_id = ANY($3::text[]) OR (external_id = '' AND external_key = ANY($4::text[])))
			UNION ALL
			SELECT '', issue_key, created_at, true
			FROM remediation_campaign_tickets
			WHERE tenant_id = $1 AND provider = 'jira' AND issue_key = ANY($4::text[])
			  AND $5 <> '' AND starts_with(issue_url, $5 || '/browse/')
		) l ON l.external_id = c.id OR (l.external_id = '' AND l.external_key = c.key)
		GROUP BY c.id, c.key, c.n ORDER BY c.n`,
		tenantID.String(), integrationID.String(), pq.Array(ids), pq.Array(keys), site)
	if err != nil {
		return nil, fmt.Errorf("find linked jira tickets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []appjira.LinkedIssue
	for rows.Next() {
		var l appjira.LinkedIssue
		if err := rows.Scan(&l.ID, &l.Key, &l.LinkedAt, &l.ByPlatform); err != nil {
			return nil, fmt.Errorf("scan linked jira ticket: %w", err)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// jiraHasLinks: the connection (r, i) links at least one ticket, or an epic
// of a campaign is on its site.
const jiraHasLinks = `(EXISTS (SELECT 1 FROM ticket_links l
		WHERE l.tenant_id = i.tenant_id AND l.integration_id = i.id AND l.state = 'active')
	OR EXISTS (SELECT 1 FROM remediation_campaign_tickets e
		WHERE e.tenant_id = i.tenant_id AND e.provider = 'jira' AND COALESCE(i.base_url, '') <> ''
		  AND starts_with(e.issue_url, rtrim(i.base_url, '/') || '/browse/')))`

// jiraWebhookWorks: a secret is set and a signed message arrived lately ($1).
const jiraWebhookWorks = `(COALESCE(i.metadata ->> 'webhook_secret_encrypted', '') <> ''
	AND COALESCE(r.last_message_at > now() - $1::interval, false))`

// State reads the connection's state for the console. Another tenant's
// connection, or one that is not Jira, is shared.ErrNotFound.
func (r *JiraChangeRepository) State(ctx context.Context, tenantID, integrationID shared.ID) (*appjira.ReadState, error) {
	var st appjira.ReadState
	var started, success, message, ignored sql.NullTime
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(s.finding_follows_ticket, false), i.status = 'disabled', `+jiraHasLinks+`, `+jiraWebhookWorks+`,
		       r.started_at, r.last_success_at, r.last_message_at, r.last_ignored_message_at,
		       COALESCE(r.failures, 0), COALESCE(r.problem, ''), COALESCE(r.problem_project, '')
		FROM integrations i
		LEFT JOIN ticketing_sync_settings s ON s.tenant_id = i.tenant_id AND s.integration_id = i.id
		LEFT JOIN jira_change_reads r ON r.tenant_id = i.tenant_id AND r.integration_id = i.id
		WHERE i.tenant_id = $2 AND i.id = $3 AND i.provider = 'jira'`,
		pgSeconds(appjira.WebhookSilence), tenantID.String(), integrationID.String()).
		Scan(&st.FollowsTicket, &st.Disabled, &st.HasLinks, &st.WebhookWorks, &started, &success, &message, &ignored,
			&st.Failures, &st.Problem, &st.ProblemProject)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read jira change state: %w", err)
	}
	st.StartedAt = started.Time
	st.LastSuccessAt, st.LastMessageAt, st.LastIgnoredMessageAt = timeOrNil(success), timeOrNil(message), timeOrNil(ignored)
	return &st, nil
}

func timeOrNil(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	at := t.Time.UTC()
	return &at
}

// ClaimDue leases reads that are due: switch on, connection not disabled, at
// least one linked ticket, no other replica at it.
//
// A connection with a problem that was written to since its last round may be
// repaired (a new token), so its back-off ends early: after ReadEvery, never
// sooner. updated_at moves with every write, also with those of background
// work, so nothing may be due at once because of it. While the tracker asked
// to wait, nothing is. A lease or a next round later than any that is given was
// stored while the server clock ran ahead: it holds nothing back.
func (r *JiraChangeRepository) ClaimDue(ctx context.Context, limit int, lease time.Duration) ([]appjira.ChangeRead, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS (
			SELECT r.tenant_id, r.integration_id, `+jiraWebhookWorks+` AS webhook_works
			FROM jira_change_reads r
			JOIN ticketing_sync_settings s ON s.tenant_id = r.tenant_id AND s.integration_id = r.integration_id AND s.finding_follows_ticket
			JOIN integrations i ON i.tenant_id = r.tenant_id AND i.id = r.integration_id AND i.provider = 'jira' AND i.status <> 'disabled'
			WHERE (r.lease_until IS NULL OR r.lease_until < now() OR r.lease_until > now() + $3::interval + $5::interval)
			  AND (r.wait_until IS NULL OR r.wait_until <= now())
			  AND (r.next_run_at <= now() OR r.next_run_at > now() + $6::interval + $5::interval
			       OR (r.problem <> '' AND i.updated_at > r.last_run_at AND r.last_run_at < now() - $4::interval))
			  AND `+jiraHasLinks+`
			ORDER BY r.next_run_at
			LIMIT $2
			FOR UPDATE OF r SKIP LOCKED
		)
		UPDATE jira_change_reads r
		SET lease_token = uuid_generate_v7(), lease_until = now() + $3::interval, last_run_at = now()
		FROM due
		WHERE r.tenant_id = due.tenant_id AND r.integration_id = due.integration_id
		RETURNING r.tenant_id, r.integration_id, r.lease_token, r.started_at, r.read_from, r.failures, due.webhook_works`,
		pgSeconds(appjira.WebhookSilence), limit, pgSeconds(lease), pgSeconds(appjira.ReadEvery),
		pgSeconds(shared.ClockTolerance), pgSeconds(appjira.ReadMaxGap))
	if err != nil {
		return nil, fmt.Errorf("claim jira reads: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []appjira.ChangeRead
	for rows.Next() {
		var c appjira.ChangeRead
		var tid, iid, token string
		var from []byte
		if err := rows.Scan(&tid, &iid, &token, &c.StartedAt, &from, &c.Failures, &c.WebhookWorks); err != nil {
			return nil, fmt.Errorf("scan jira read: %w", err)
		}
		if c.TenantID, err = shared.IDFromString(tid); err != nil {
			return nil, err
		}
		if c.IntegrationID, err = shared.IDFromString(iid); err != nil {
			return nil, err
		}
		if c.Lease, err = shared.IDFromString(token); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(from, &c.ReadFrom); err != nil {
			return nil, fmt.Errorf("read the place of a jira read: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FinishRead stores a round's result while the lease is still this one's.
func (r *JiraChangeRepository) FinishRead(ctx context.Context, c appjira.ChangeRead, res appjira.ReadResult) error {
	from, err := json.Marshal(res.ReadFrom)
	if err != nil {
		return fmt.Errorf("encode the place: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE jira_change_reads SET
			read_from = $4, own_account = CASE WHEN $5::text <> '' THEN $5::text ELSE own_account END,
			next_run_at = now() + $6::interval, wait_until = CASE WHEN $7::boolean THEN now() + $6::interval END,
			failures = CASE WHEN $10::boolean THEN 0 ELSE LEAST(failures + 1, 1000) END,
			last_success_at = CASE WHEN $10::boolean THEN now() ELSE last_success_at END,
			problem = $8::text, problem_project = $9::text, lease_token = NULL, lease_until = NULL
		WHERE tenant_id = $1 AND integration_id = $2 AND lease_token = $3`,
		c.TenantID.String(), c.IntegrationID.String(), c.Lease.String(), string(from), safetext.SingleLine(res.OwnAccount, 128),
		pgSeconds(res.NextIn), res.Wait, res.Problem, safetext.SingleLine(res.ProblemProject, 64), res.Read); err != nil {
		return fmt.Errorf("store jira read: %w", err)
	}
	return nil
}

// Purge deletes records past their use, for every tenant, in batches.
func (r *JiraChangeRepository) Purge(ctx context.Context) (int64, error) {
	var total int64
	for _, q := range []struct {
		sql string
		age time.Duration
	}{
		{`DELETE FROM jira_change_entries WHERE ctid = ANY (ARRAY(
			SELECT ctid FROM jira_change_entries WHERE handled_at < now() - $1::interval LIMIT 5000))`, appjira.ChangeRetention},
		{`DELETE FROM jira_own_moves WHERE ctid = ANY (ARRAY(
			SELECT ctid FROM jira_own_moves WHERE created_at < now() - $1::interval LIMIT 5000))`, appjira.ChangeRetention},
		// With an id the record stays as long as the connection: the ticket's
		// comments are read again whenever it changes.
		{`DELETE FROM jira_own_comments WHERE ctid = ANY (ARRAY(
			SELECT ctid FROM jira_own_comments WHERE comment_id IS NULL AND created_at < now() - $1::interval LIMIT 5000))`, appjira.ChangeRetention},
	} {
		res, err := r.db.ExecContext(ctx, q.sql, pgSeconds(q.age))
		if err != nil {
			return total, fmt.Errorf("purge jira changes: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}
