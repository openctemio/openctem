package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// NotificationRepository implements notification.Repository.
type NotificationRepository struct {
	db *DB
}

// NewNotificationRepository creates a new notification repository.
func NewNotificationRepository(db *DB) *NotificationRepository {
	return &NotificationRepository{db: db}
}

// Create inserts a new notification, with its assets when it stands for a
// list of them.
func (r *NotificationRepository) Create(ctx context.Context, n *notification.Notification) error {
	if len(n.Assets()) == 0 {
		return r.createWith(ctx, r.db, n)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin notification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := r.createWith(ctx, tx, n); err != nil {
		return err
	}
	if err := insertNoticeAssets(ctx, tx, n); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit notification: %w", err)
	}
	return nil
}

// execContexter is the part of *sql.DB and *sql.Tx that writes use.
type execContexter interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (r *NotificationRepository) createWith(ctx context.Context, db execContexter, n *notification.Notification) error {
	query := `
		INSERT INTO notifications (id, tenant_id, audience, audience_id, notification_type, title, body, severity, resource_type, resource_id, url, actor_id, created_at, reason, message_code, message_params)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, LEAST($13::timestamptz, NOW()), NULLIF($14, ''), NULLIF($15, ''), $16::jsonb)`

	var audienceID, resourceID, actorID *string
	if n.AudienceID() != nil {
		s := n.AudienceID().String()
		audienceID = &s
	}
	if n.ResourceID() != nil {
		s := n.ResourceID().String()
		resourceID = &s
	}
	if n.ActorID() != nil {
		s := n.ActorID().String()
		actorID = &s
	}

	code, params, err := messageColumns(n)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, query,
		n.ID(),
		n.TenantID(),
		n.Audience(),
		audienceID,
		n.NotificationType(),
		n.Title(),
		n.Body(),
		n.Severity(),
		n.ResourceType(),
		resourceID,
		n.URL(),
		actorID,
		n.CreatedAt(),
		n.Reason(),
		code,
		params,
	)
	if err != nil {
		return fmt.Errorf("failed to create notification: %w", err)
	}
	return nil
}

// CreateCoalesced stores a notification for one user, folding it into that
// user's unread notification of the same type about the same resource when
// one was sent within notification.CoalesceWindow: the existing row takes the
// new title, body, severity, actor and time and counts one more event, so a
// busy item is one line in the inbox, not a flood. Reports whether it
// merged. Tenant and user come from the notification itself and every
// statement filters on both.
func (r *NotificationRepository) CreateCoalesced(ctx context.Context, n *notification.Notification) (merged bool, err error) {
	if n.Audience() != notification.AudienceUser || n.AudienceID() == nil || n.ResourceID() == nil {
		return false, r.Create(ctx, n)
	}
	var actorID *string
	if n.ActorID() != nil {
		s := n.ActorID().String()
		actorID = &s
	}
	code, params, err := messageColumns(n)
	if err != nil {
		return false, err
	}
	var mergedID string
	err = r.db.WriteRow(ctx, `
		UPDATE notifications SET title = $5, body = $6, severity = $7, actor_id = $8, url = $9,
		       message_code = NULLIF($14, ''), message_params = $15::jsonb,
		       reason = COALESCE(NULLIF($10, ''), reason), created_at = LEAST($11::timestamptz, NOW()), coalesced_count = coalesced_count + 1
		WHERE id = (
			SELECT x.id FROM notifications x
			LEFT JOIN notification_state ns ON ns.tenant_id = x.tenant_id AND ns.user_id = $2
			WHERE x.tenant_id = $1 AND x.audience = 'user' AND x.audience_id = $2
			  AND x.notification_type = $3 AND x.resource_type = $12 AND x.resource_id = $4
			  AND x.created_at > LEAST($11::timestamptz, NOW()) - $13::interval
			  AND x.created_at > COALESCE(ns.last_read_all_at, '-infinity'::timestamptz)
			  AND NOT EXISTS (SELECT 1 FROM notification_reads nr WHERE nr.notification_id = x.id AND nr.user_id = $2)
			ORDER BY x.created_at DESC LIMIT 1
			FOR UPDATE OF x SKIP LOCKED)
		RETURNING id`,
		n.TenantID(), n.AudienceID().String(), n.NotificationType(), n.ResourceID().String(),
		n.Title(), n.Body(), n.Severity(), actorID, n.URL(), n.Reason(), n.CreatedAt(), n.ResourceType(),
		fmt.Sprintf("%d seconds", int(notification.CoalesceWindow.Seconds())), code, params).Scan(&mergedID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, r.Create(ctx, n)
	}
	if err != nil {
		return false, fmt.Errorf("failed to coalesce notification: %w", err)
	}
	// The live push names the row that exists, not the unsaved new id.
	id, err := shared.IDFromString(mergedID)
	if err != nil {
		return true, fmt.Errorf("coalesced notification id: %w", err)
	}
	n.MergedInto(id)
	return true, nil
}

// CreateListMerged stores a notification for one user, merging it into that
// user's unread notification of the same type about the same resource sent
// within notification.CoalesceWindow when there is one: the caller's merge
// function combines the two messages (a list of entries), the row takes the
// merged text, severity, actor and time, and counts one more event.
// Otherwise the notice is inserted as it is.
//
// It runs in one transaction that first takes an advisory lock on tenant,
// recipient, type and resource, so two changes at the same moment, on this
// or another API replica, cannot create two notices or lose an entry. Tenant
// and recipient are in every statement.
func (r *NotificationRepository) CreateListMerged(ctx context.Context, n *notification.Notification, merge notification.ListMerge) error {
	if n.Audience() != notification.AudienceUser || n.AudienceID() == nil || n.ResourceID() == nil || merge == nil {
		return r.Create(ctx, n)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin list merge: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	key := fmt.Sprintf("%s|%s|%s|%s|%s", n.TenantID(), n.AudienceID(), n.NotificationType(), n.ResourceType(), n.ResourceID())
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key); err != nil {
		return fmt.Errorf("lock notification: %w", err)
	}

	var (
		id, code string
		params   sql.NullString
		count    int
	)
	err = tx.QueryRowContext(ctx, `
		SELECT x.id, COALESCE(x.message_code, ''), x.message_params::text, x.coalesced_count
		FROM notifications x
		LEFT JOIN notification_state ns ON ns.tenant_id = x.tenant_id AND ns.user_id = $2
		WHERE x.tenant_id = $1 AND x.audience = 'user' AND x.audience_id = $2
		  AND x.notification_type = $3 AND x.resource_type = $5 AND x.resource_id = $4
		  AND x.created_at > LEAST($6::timestamptz, NOW()) - $7::interval
		  AND x.created_at > COALESCE(ns.last_read_all_at, '-infinity'::timestamptz)
		  AND NOT EXISTS (SELECT 1 FROM notification_reads nr WHERE nr.notification_id = x.id AND nr.user_id = $2)
		ORDER BY x.created_at DESC LIMIT 1
		FOR UPDATE OF x`,
		n.TenantID(), n.AudienceID().String(), n.NotificationType(), n.ResourceID().String(), n.ResourceType(),
		n.CreatedAt(), fmt.Sprintf("%d seconds", int(n.MergeWindow().Seconds())),
	).Scan(&id, &code, &params, &count)
	if errors.Is(err, sql.ErrNoRows) {
		if err := r.createWith(ctx, tx, n); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err != nil {
		return fmt.Errorf("find notification to merge: %w", err)
	}

	existing := &notification.Message{Code: code}
	if params.Valid && params.String != "" {
		if err := json.Unmarshal([]byte(params.String), &existing.Params); err != nil {
			existing = nil // unreadable: the new notice stands on its own
		}
	}
	merged, title, body, mergeErr := merge(existing, n.Message())
	if mergeErr == nil {
		mergeErr = merged.Validate()
	}
	if mergeErr != nil || merged == nil {
		// Never lose the notice: store it on its own.
		if err := r.createWith(ctx, tx, n); err != nil {
			return err
		}
		return tx.Commit()
	}
	n.ApplyMerge(title, body, merged)
	mcode, mparams, err := messageColumns(n)
	if err != nil {
		return err
	}
	var actorID *string
	if n.ActorID() != nil {
		s := n.ActorID().String()
		actorID = &s
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE notifications SET title = $4, body = $5, severity = $6, actor_id = $7, url = $8,
		       message_code = NULLIF($9, ''), message_params = $10::jsonb,
		       created_at = LEAST($11::timestamptz, NOW()), coalesced_count = coalesced_count + 1
		WHERE id = $1 AND tenant_id = $2 AND audience = 'user' AND audience_id = $3`,
		id, n.TenantID(), n.AudienceID().String(), title, body, n.Severity(), actorID, n.URL(),
		mcode, mparams, n.CreatedAt()); err != nil {
		return fmt.Errorf("merge notification: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit list merge: %w", err)
	}
	// The live push names the row that exists.
	mergedID, err := shared.IDFromString(id)
	if err != nil {
		return fmt.Errorf("merged notification id: %w", err)
	}
	n.MergedInto(mergedID)
	return nil
}

// List returns notifications visible to a user with audience filtering and read status.
// Uses COUNT(*) OVER() window function to get total count in a single query.
// Group membership is resolved via subquery to avoid an extra DB roundtrip.
func (r *NotificationRepository) List(
	ctx context.Context,
	tenantID, userID shared.ID,
	filter notification.ListFilter,
	page pagination.Pagination,
) (pagination.Result[*notification.Notification], error) {
	var result pagination.Result[*notification.Notification]

	// Build WHERE clause
	where, args := r.buildWhereClause(tenantID, userID, filter)

	// Single query with COUNT(*) OVER() to avoid a separate count query.
	query := `
		SELECT
			n.id, n.tenant_id, n.audience, n.audience_id,
			n.notification_type, n.title, n.body, n.severity,
			n.resource_type, n.resource_id, n.url,
			n.actor_id, n.created_at,
			COALESCE(n.reason, ''), n.coalesced_count,
			COALESCE(n.message_code, ''), n.message_params,
			(nr.notification_id IS NOT NULL OR n.created_at <= COALESCE(ns.last_read_all_at, '-infinity'::timestamptz)) AS is_read,
			COUNT(*) OVER() AS total_count
		FROM notifications n
		LEFT JOIN notification_reads nr ON nr.notification_id = n.id AND nr.user_id = $2
		LEFT JOIN notification_state ns ON ns.tenant_id = $1 AND ns.user_id = $2
		LEFT JOIN notification_preferences np ON np.tenant_id = $1 AND np.user_id = $2
		` + where + `
		ORDER BY n.created_at DESC, n.id DESC
		LIMIT $` + fmt.Sprintf("%d", len(args)+1) + ` OFFSET $` + fmt.Sprintf("%d", len(args)+2)

	args = append(args, page.PerPage, (page.Page-1)*page.PerPage)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return result, fmt.Errorf("failed to list notifications: %w", err)
	}
	defer rows.Close()

	var total int
	items := make([]*notification.Notification, 0, capHint(page.PerPage))
	for rows.Next() {
		n, totalCount, err := r.scanNotificationWithTotal(rows)
		if err != nil {
			return result, fmt.Errorf("failed to scan notification: %w", err)
		}
		items = append(items, n)
		total = totalCount
	}
	if err := rows.Err(); err != nil {
		return result, fmt.Errorf("notification rows error: %w", err)
	}

	if items == nil {
		items = make([]*notification.Notification, 0)
	}

	result.Data = items
	result.Total = int64(total)
	result.Page = page.Page
	result.PerPage = page.PerPage
	result.TotalPages = (total + page.PerPage - 1) / page.PerPage
	return result, nil
}

// UnreadCount returns the count of unread notifications for a user.
// Group membership is resolved via subquery to avoid an extra DB roundtrip.
func (r *NotificationRepository) UnreadCount(
	ctx context.Context,
	tenantID, userID shared.ID,
	scope *shared.DataScope,
) (int, error) {
	audienceClause := r.buildAudienceClause()
	args := []any{tenantID, userID}

	query := `
		SELECT COUNT(*)
		FROM notifications n
		LEFT JOIN notification_reads nr ON nr.notification_id = n.id AND nr.user_id = $2
		LEFT JOIN notification_state ns ON ns.tenant_id = $1 AND ns.user_id = $2
		LEFT JOIN notification_preferences np ON np.tenant_id = $1 AND np.user_id = $2
		WHERE n.tenant_id = $1
		  AND n.created_at > COALESCE(ns.last_read_all_at, '-infinity'::timestamptz)
		  AND nr.notification_id IS NULL
		  AND n.created_at > NOW() - INTERVAL '30 days'
		  AND (` + audienceClause + `)
		  AND ` + preferenceFilter("n.notification_type", "n.severity")
	cond, args := notificationScopeCond(scope, "$2", args)
	query += " AND " + cond

	var count int
	if err := r.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("failed to count unread notifications: %w", err)
	}
	return count, nil
}

// ListRecipients returns the active tenant members in the notification's
// audience whose preferences allow it: the users a real-time push goes to.
// The audience and preference rules are the ones List and UnreadCount apply,
// so a push never reaches anyone whose inbox would not show the notification.
func (r *NotificationRepository) ListRecipients(ctx context.Context, n *notification.Notification) ([]shared.ID, error) {
	var audienceID *string
	if n.AudienceID() != nil {
		s := n.AudienceID().String()
		audienceID = &s
	}

	var resourceID *string
	if n.ResourceID() != nil {
		s := n.ResourceID().String()
		resourceID = &s
	}

	var actorID *string
	if n.ActorID() != nil {
		s := n.ActorID().String()
		actorID = &s
	}

	// A notice about a list of assets carries the text of all of them: only
	// owners get it as stored. Everyone else gets their own (AssetSetViewers).
	assetSet := n.IsAssetSet()

	// $1 tenant, $2 audience, $3 audience_id, $4 type, $5 severity,
	// $6 resource_type, $7 resource_id, $8 actor (never told about their own
	// act by a notice to everyone). A finding or asset notice reaches only
	// owners/admins, full-data roles, the finding's assignee and members whose scope covers the asset
	// (fail closed: no scope row, no push), the same rule the inbox applies;
	// a private program asset (RFC-065 §15.3) reaches only owners and the
	// program's members, so its title and body are never pushed to anyone
	// else.
	query := `
		SELECT tm.user_id
		FROM tenant_members tm
		JOIN users pu ON pu.id = tm.user_id AND pu.status = 'active'
		LEFT JOIN notification_preferences np ON np.tenant_id = tm.tenant_id AND np.user_id = tm.user_id
		WHERE tm.tenant_id = $1
		  AND tm.status = 'active' AND (tm.expires_at IS NULL OR tm.expires_at > now())
		  AND (
			($2::text = 'all' AND tm.user_id IS DISTINCT FROM $8::uuid)
			OR ($2::text = 'user' AND tm.user_id = $3::uuid)
			OR ($2::text = 'group' AND tm.user_id IN (
				SELECT gm.user_id FROM group_members gm
				INNER JOIN groups g ON g.id = gm.group_id
				WHERE g.id = $3::uuid AND g.tenant_id = $1 AND g.is_active = true
			))
		  )
		  AND ` + preferenceFilter("$4::text", "$5::text") + `
		  AND (
			COALESCE($6::text, '') NOT IN ('finding', 'asset', 'remediation_task')
			OR EXISTS (
				SELECT 1 FROM v_user_effective_role ver
				WHERE ver.user_id = tm.user_id AND ver.tenant_id = $1
				  AND ver.role = 'owner')
			OR (NOT $9::boolean AND $6::text = 'remediation_task' AND ` + taskReadableSQL("$1", "tm.user_id", "$7::uuid") + `)
			OR (NOT $9::boolean AND $6::text IN ('finding', 'asset') AND NOT EXISTS (
				SELECT 1 FROM assets ph
				WHERE ph.id = ` + notificationAssetExpr("$6::text", "$7::uuid", "$1") + `
				  AND ` + filterspec.HiddenAssetWhereExpr("tm.user_id", "$1") + `)
			  AND (
				EXISTS (
					SELECT 1 FROM v_user_effective_role ver
					WHERE ver.user_id = tm.user_id AND ver.tenant_id = $1
					  AND ver.role = 'admin')
				OR EXISTS (
					SELECT 1 FROM v_user_role_grants ur
					JOIN roles ro ON ro.id = ur.role_id
					WHERE ur.tenant_id = $1 AND ur.user_id = tm.user_id AND ro.has_full_data_access = TRUE
					  AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id))
				OR EXISTS (
					SELECT 1 FROM user_accessible_assets uaa
					WHERE uaa.user_id = tm.user_id AND uaa.tenant_id = $1
					  AND uaa.asset_id = ` + notificationAssetExpr("$6::text", "$7::uuid", "$1") + `)
				OR tm.user_id = ` + notificationAssigneeExpr("$6::text", "$7::uuid", "$1") + `))
		  )`

	rows, err := r.db.QueryContext(ctx, query,
		n.TenantID(), n.Audience(), audienceID, n.NotificationType(), n.Severity(),
		n.ResourceType(), resourceID, actorID, assetSet)
	if err != nil {
		return nil, fmt.Errorf("failed to list notification recipients: %w", err)
	}
	defer rows.Close()

	var recipients []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan notification recipient: %w", err)
		}
		recipients = append(recipients, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("notification recipient rows error: %w", err)
	}
	return recipients, nil
}

// MarkAsRead marks a single notification as read, verifying tenant ownership.
func (r *NotificationRepository) MarkAsRead(ctx context.Context, tenantID shared.ID, notificationID notification.ID, userID shared.ID) error {
	query := `
		INSERT INTO notification_reads (notification_id, user_id)
		SELECT $1, $2
		FROM notifications
		WHERE id = $1 AND tenant_id = $3
		ON CONFLICT DO NOTHING`

	result, err := r.db.ExecContext(ctx, query, notificationID.String(), userID.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("mark notification as read: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("get rows affected: %w", err)
	}
	if rows == 0 {
		return notification.ErrNotificationNotFound
	}
	return nil
}

// MarkAllAsRead updates the watermark for a user. The watermark is the later
// of now and the newest notification time in the organization, so a row whose
// time is ahead of the database clock (written before the insert clamp
// existed, or by a skewed writer) is read too and never stays unread.
func (r *NotificationRepository) MarkAllAsRead(ctx context.Context, tenantID, userID shared.ID) error {
	query := `
		WITH mark AS (
			SELECT GREATEST(NOW(), COALESCE(MAX(created_at), NOW())) AS at
			FROM notifications WHERE tenant_id = $1
		)
		INSERT INTO notification_state (tenant_id, user_id, last_read_all_at)
		SELECT $1, $2, mark.at FROM mark
		ON CONFLICT (tenant_id, user_id)
		DO UPDATE SET last_read_all_at = GREATEST(notification_state.last_read_all_at, EXCLUDED.last_read_all_at)`

	_, err := r.db.ExecContext(ctx, query, tenantID, userID)
	if err != nil {
		return fmt.Errorf("failed to mark all as read: %w", err)
	}
	return nil
}

// MarkMatchingAsRead marks as read the unread notifications the user's list
// shows under filter. The rows come from the list's own WHERE clause, so
// nothing outside the reader's audience, preferences or data scope is touched,
// and a notification of another severity or type stays unread. The watermark
// is left alone.
func (r *NotificationRepository) MarkMatchingAsRead(ctx context.Context, tenantID, userID shared.ID, filter notification.ListFilter) (int64, error) {
	unread := false
	filter.IsRead = &unread
	where, args := r.buildWhereClause(tenantID, userID, filter)

	//nolint:gosec // G202: the WHERE clause is built from fixed SQL, values are bound
	query := `
		INSERT INTO notification_reads (notification_id, user_id)
		SELECT n.id, $2
		FROM notifications n
		LEFT JOIN notification_reads nr ON nr.notification_id = n.id AND nr.user_id = $2
		LEFT JOIN notification_state ns ON ns.tenant_id = $1 AND ns.user_id = $2
		LEFT JOIN notification_preferences np ON np.tenant_id = $1 AND np.user_id = $2
		` + where + `
		ON CONFLICT DO NOTHING`

	res, err := r.db.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("failed to mark matching notifications as read: %w", err)
	}
	return res.RowsAffected()
}

// DeleteOlderThan removes old notifications.
func (r *NotificationRepository) DeleteOlderThan(ctx context.Context, age time.Duration) (int64, error) {
	query := `DELETE FROM notifications WHERE created_at < NOW() - $1::interval`

	res, err := r.db.ExecContext(ctx, query, fmt.Sprintf("%d seconds", int(age.Seconds())))
	if err != nil {
		return 0, fmt.Errorf("failed to delete old notifications: %w", err)
	}
	return res.RowsAffected()
}

// GetPreferences returns user notification preferences.
func (r *NotificationRepository) GetPreferences(ctx context.Context, tenantID, userID shared.ID) (*notification.Preferences, error) {
	query := `
		SELECT tenant_id, user_id, in_app_enabled, email_digest, muted_types, min_severity, updated_at, auto_watch, work_email
		FROM notification_preferences
		WHERE tenant_id = $1 AND user_id = $2`

	var (
		tID, uID       shared.ID
		inAppEnabled   bool
		emailDigest    string
		mutedTypesJSON sql.NullString
		minSeverity    sql.NullString
		updatedAt      time.Time
		autoWatch      bool
		workEmail      bool
	)

	err := r.db.QueryRowContext(ctx, query, tenantID, userID).Scan(
		&tID, &uID, &inAppEnabled, &emailDigest, &mutedTypesJSON, &minSeverity, &updatedAt, &autoWatch, &workEmail,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return notification.DefaultPreferences(tenantID, userID), nil
		}
		return nil, fmt.Errorf("failed to get preferences: %w", err)
	}

	var mutedTypes []string
	if mutedTypesJSON.Valid && mutedTypesJSON.String != "" {
		if err := json.Unmarshal([]byte(mutedTypesJSON.String), &mutedTypes); err != nil {
			mutedTypes = nil
		}
	}

	return notification.ReconstitutePref(tID, uID, inAppEnabled, emailDigest, mutedTypes, minSeverity.String, updatedAt).WithAutoWatch(autoWatch).WithWorkEmail(workEmail), nil
}

// AutoWatchEnabled reports whether the person is watched automatically on the
// items they take part in. No preferences row means on.
func (r *NotificationRepository) AutoWatchEnabled(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
	var on bool
	err := r.db.QueryRowContext(ctx, `SELECT auto_watch FROM notification_preferences WHERE tenant_id = $1 AND user_id = $2`,
		tenantID.String(), userID.String()).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read auto watch preference: %w", err)
	}
	return on, nil
}

// UpsertPreferences creates or updates notification preferences.
func (r *NotificationRepository) UpsertPreferences(
	ctx context.Context,
	tenantID, userID shared.ID,
	params notification.PreferencesParams,
) (*notification.Preferences, error) {
	var mutedTypesJSON *string
	if params.MutedTypes != nil {
		b, err := json.Marshal(params.MutedTypes)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal muted_types: %w", err)
		}
		s := string(b)
		mutedTypesJSON = &s
	}

	var minSev *string
	if params.MinSeverity != "" {
		minSev = &params.MinSeverity
	}

	query := `
		INSERT INTO notification_preferences (tenant_id, user_id, in_app_enabled, email_digest, muted_types, min_severity, updated_at, auto_watch, work_email)
		VALUES ($1, $2, $3, $4, $5, $6, NOW(), COALESCE($7, TRUE), COALESCE($8, TRUE))
		ON CONFLICT (tenant_id, user_id)
		DO UPDATE SET
			in_app_enabled = $3,
			email_digest = $4,
			muted_types = $5,
			min_severity = $6,
			auto_watch = COALESCE($7, notification_preferences.auto_watch),
			work_email = COALESCE($8, notification_preferences.work_email),
			updated_at = NOW()
		RETURNING tenant_id, user_id, in_app_enabled, email_digest, muted_types, min_severity, updated_at, auto_watch, work_email`

	var (
		tID, uID          shared.ID
		inAppEnabled      bool
		emailDigest       string
		retMutedTypesJSON sql.NullString
		retMinSeverity    sql.NullString
		updatedAt         time.Time
		autoWatch         bool
		workEmail         bool
	)

	err := r.db.QueryRowContext(ctx, query, tenantID, userID, params.InAppEnabled, params.EmailDigest, mutedTypesJSON, minSev, params.AutoWatch, params.WorkEmail).Scan(
		&tID, &uID, &inAppEnabled, &emailDigest, &retMutedTypesJSON, &retMinSeverity, &updatedAt, &autoWatch, &workEmail,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to upsert preferences: %w", err)
	}

	var retMutedTypes []string
	if retMutedTypesJSON.Valid && retMutedTypesJSON.String != "" {
		if jsonErr := json.Unmarshal([]byte(retMutedTypesJSON.String), &retMutedTypes); jsonErr != nil {
			retMutedTypes = nil
		}
	}

	return notification.ReconstitutePref(tID, uID, inAppEnabled, emailDigest, retMutedTypes, retMinSeverity.String, updatedAt).WithAutoWatch(autoWatch).WithWorkEmail(workEmail), nil
}

// ============================================
// HELPERS
// ============================================

// buildAudienceClause returns the audience filtering SQL fragment using a subquery
// for group membership. This eliminates a separate DB roundtrip to fetch group IDs.
// Expects $1 = tenantID and $2 = userID in the query args.
func (r *NotificationRepository) buildAudienceClause() string {
	return `(n.audience = 'all' AND n.actor_id IS DISTINCT FROM $2::uuid)` +
		` OR (n.audience = 'user' AND n.audience_id = $2)` +
		` OR (n.audience = 'group' AND n.audience_id IN (` +
		`SELECT g.id FROM groups g ` +
		`INNER JOIN group_members gm ON gm.group_id = g.id ` +
		`WHERE g.tenant_id = $1 AND gm.user_id = $2 AND g.is_active = true` +
		`))`
}

// preferenceFilter returns the SQL predicate for "the user's notification
// preferences allow a notification of type typeExpr and severity sevExpr".
// It expects notification_preferences joined as np. With a LEFT JOIN a user
// who never saved preferences gets the defaults: in-app on, nothing muted,
// no severity floor. It is the SQL twin of notification.Preferences.Allows.
func preferenceFilter(typeExpr, sevExpr string) string {
	return `(COALESCE(np.in_app_enabled, TRUE)` +
		` AND NOT COALESCE(np.muted_types @> jsonb_build_array(` + typeExpr + `), FALSE)` +
		` AND (COALESCE(np.min_severity, '') = ''` +
		` OR ` + severityRankSQL(sevExpr) + ` >= ` + severityRankSQL("np.min_severity") + `))`
}

// severityRankSQL mirrors notification.severityRank.
func severityRankSQL(expr string) string {
	return `(CASE ` + expr +
		` WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3` +
		` WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END)`
}

func (r *NotificationRepository) buildWhereClause(tenantID, userID shared.ID, filter notification.ListFilter) (string, []any) {
	args := []any{tenantID, userID}
	audienceClause := r.buildAudienceClause()

	where := `WHERE n.tenant_id = $1 AND n.created_at > NOW() - INTERVAL '30 days' AND (` + audienceClause + `)` +
		` AND ` + preferenceFilter("n.notification_type", "n.severity")

	if filter.Severity != "" {
		args = append(args, filter.Severity)
		where += fmt.Sprintf(" AND n.severity = $%d", len(args))
	}

	if filter.Type != "" {
		args = append(args, filter.Type)
		where += fmt.Sprintf(" AND n.notification_type = $%d", len(args))
	}

	readerCond, args := notificationScopeCond(filter.DataScope, "$2", args)
	where += " AND " + readerCond

	if filter.IsRead != nil {
		if *filter.IsRead {
			where += " AND (nr.notification_id IS NOT NULL OR n.created_at <= COALESCE(ns.last_read_all_at, '-infinity'::timestamptz))"
		} else {
			where += " AND nr.notification_id IS NULL AND n.created_at > COALESCE(ns.last_read_all_at, '-infinity'::timestamptz)"
		}
	}

	return where, args
}

// notificationAssetExpr is the asset a notification is about: the resource
// itself for an asset notification, the finding's asset for a finding one,
// NULL otherwise.
func notificationAssetExpr(typeExpr, idExpr, tenantExpr string) string {
	return `(CASE ` + typeExpr +
		` WHEN 'asset' THEN ` + idExpr +
		` WHEN 'finding' THEN (SELECT f.asset_id FROM findings f WHERE f.id = ` + idExpr + ` AND f.tenant_id = ` + tenantExpr + `)` +
		` END)`
}

// notificationScopeCond hides finding and asset notifications whose asset is
// outside the reader's data scope (a finding's assignee still sees those about
// it), and a remediation task notification unless the reader may read at least
// one of the task's member findings: in their data scope, and a pentest finding
// only as a member of its campaign (the rules TaskService.GetTask applies).
// Owners and administrators are not narrowed by the campaign rule. A nil scope
// is a reader without a data scope: only the campaign rule applies.
// userExpr is the SQL expression of the reader; other notifications are
// unaffected.
func notificationScopeCond(scope *shared.DataScope, userExpr string, args []any) (string, []any) {
	readable := "(" + orgAdminSQL("n.tenant_id", userExpr) + " OR " +
		vulnerability.FindingMemberVisibilitySQL("tf", "n.tenant_id", userExpr) + ")"
	if scope == nil {
		// Hidden only when no active member is readable and some member, past
		// ones included, is not the reader's to open.
		return `(COALESCE(n.resource_type, '') <> 'remediation_task'` +
			` OR EXISTS (` + taskMemberInScopeSQL("n.tenant_id", "n.resource_id", readable) + `)` +
			` OR NOT EXISTS (SELECT 1 FROM remediation_task_members rtm
				JOIN findings tf ON tf.tenant_id = rtm.tenant_id AND tf.id = rtm.finding_id
				WHERE rtm.tenant_id = n.tenant_id AND rtm.task_id = n.resource_id AND NOT ` + readable + `))`, args
	}
	cond, scopeArgs := filterspec.AssigneeScopeSQL(notificationAssetExpr("n.resource_type", "n.resource_id", "n.tenant_id"),
		notificationAssigneeExpr("n.resource_type", "n.resource_id", "n.tenant_id"), scope, len(args)+1)
	args = append(args, scopeArgs...)
	// A notice about a list of assets shows when at least one is the
	// reader's to see; its text is then built from those.
	setCond, setArgs := filterspec.ScopeSQL("na.asset_id", scope, len(args)+1)
	args = append(args, setArgs...)
	taskCond, args := dataScopeCond("tf.asset_id", scope, args)
	return `(COALESCE(n.resource_type, '') NOT IN ('finding', 'asset', 'remediation_task')` +
		` OR (n.resource_type IN ('finding', 'asset') AND NOT ` + assetSetSQL + ` AND ` + cond + `)` +
		` OR (` + assetSetSQL + ` AND EXISTS (SELECT 1 FROM notification_assets na
			JOIN assets sa ON sa.id = na.asset_id AND sa.tenant_id = na.tenant_id AND sa.deleted_at IS NULL
			WHERE na.notification_id = n.id AND na.tenant_id = n.tenant_id AND ` + setCond + `))` +
		` OR (n.resource_type = 'remediation_task' AND EXISTS (` + taskMemberInScopeSQL("n.tenant_id", "n.resource_id", taskCond+" AND "+readable) + `)))`, args
}

// taskReadableSQL is true when the user, a member who is not the owner of the
// organization, can read at least one member finding of the task: its asset
// is not hidden from them and is in their data scope, and a pentest finding
// only as a member of its campaign.
func taskReadableSQL(tenantExpr, userExpr, taskExpr string) string {
	return `EXISTS (` + taskMemberInScopeSQL(tenantExpr, taskExpr, `NOT EXISTS (
					SELECT 1 FROM assets ph WHERE ph.id = tf.asset_id AND `+filterspec.HiddenAssetWhereExpr(userExpr, tenantExpr)+`)
				  AND (
					EXISTS (
						SELECT 1 FROM v_user_effective_role ver
						WHERE ver.user_id = `+userExpr+` AND ver.tenant_id = `+tenantExpr+`
						  AND ver.role = 'admin')
					OR EXISTS (
						SELECT 1 FROM v_user_role_grants ur
						JOIN roles ro ON ro.id = ur.role_id
						WHERE ur.tenant_id = `+tenantExpr+` AND ur.user_id = `+userExpr+` AND ro.has_full_data_access = TRUE
						  AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id))
					OR EXISTS (
						SELECT 1 FROM user_accessible_assets uaa
						WHERE uaa.user_id = `+userExpr+` AND uaa.tenant_id = `+tenantExpr+`
						  AND uaa.asset_id = tf.asset_id))
				  AND (`+orgAdminSQL(tenantExpr, userExpr)+` OR `+vulnerability.FindingMemberVisibilitySQL("tf", tenantExpr, userExpr)+`)`) + `)`
}

// orgAdminSQL is true when the user is an owner or administrator of the tenant.
func orgAdminSQL(tenantExpr, userExpr string) string {
	return `EXISTS (SELECT 1 FROM v_user_effective_role oa WHERE oa.tenant_id = ` + tenantExpr +
		` AND oa.user_id = ` + userExpr + ` AND oa.role IN ('owner', 'admin'))`
}

// notificationAssigneeExpr is the assignee of the finding a notice is about
// (NULL for anything else): they may open it without holding its asset. A
// pentest finding only as a member of its campaign, like the finding itself.
func notificationAssigneeExpr(typeExpr, idExpr, tenantExpr string) string {
	return `(SELECT nf.assigned_to FROM findings nf WHERE ` + typeExpr + ` = 'finding' AND nf.id = ` + idExpr + ` AND nf.tenant_id = ` + tenantExpr +
		` AND ` + vulnerability.FindingMemberVisibilitySQL("nf", tenantExpr, "nf.assigned_to") + `)`
}

// taskMemberInScopeSQL selects a row when one active member finding of the
// task is inside the scope predicate scopeCond (written over tf.asset_id).
func taskMemberInScopeSQL(tenantExpr, taskExpr, scopeCond string) string {
	return `SELECT 1 FROM remediation_task_members rtm
		JOIN findings tf ON tf.tenant_id = rtm.tenant_id AND tf.id = rtm.finding_id
		WHERE rtm.tenant_id = ` + tenantExpr + ` AND rtm.task_id = ` + taskExpr + `
		  AND rtm.left_at IS NULL AND ` + scopeCond
}

// rowScanner interface for scanning from both *sql.Row and *sql.Rows
type notifRowScanner interface {
	Scan(dest ...any) error
}

func (r *NotificationRepository) scanNotificationWithTotal(scanner notifRowScanner) (*notification.Notification, int, error) {
	var (
		id               shared.ID
		tenantID         shared.ID
		audience         string
		audienceIDStr    sql.NullString
		notificationType string
		title            string
		body             sql.NullString
		severity         string
		resourceType     sql.NullString
		resourceIDStr    sql.NullString
		url              sql.NullString
		actorIDStr       sql.NullString
		createdAt        time.Time
		reason           string
		count            int
		messageCode      string
		messageParams    []byte
		isRead           bool
		totalCount       int
	)

	err := scanner.Scan(
		&id, &tenantID, &audience, &audienceIDStr,
		&notificationType, &title, &body, &severity,
		&resourceType, &resourceIDStr, &url,
		&actorIDStr, &createdAt, &reason, &count, &messageCode, &messageParams, &isRead, &totalCount,
	)
	if err != nil {
		return nil, 0, err
	}

	var audienceID, resourceID, actorID *shared.ID
	if audienceIDStr.Valid {
		parsed, parseErr := shared.IDFromString(audienceIDStr.String)
		if parseErr == nil {
			audienceID = &parsed
		}
	}
	if resourceIDStr.Valid {
		parsed, parseErr := shared.IDFromString(resourceIDStr.String)
		if parseErr == nil {
			resourceID = &parsed
		}
	}
	if actorIDStr.Valid {
		parsed, parseErr := shared.IDFromString(actorIDStr.String)
		if parseErr == nil {
			actorID = &parsed
		}
	}

	n := notification.Reconstitute(
		id, tenantID, audience, audienceID,
		notificationType, title, body.String, severity,
		resourceType.String, resourceID, url.String,
		actorID, createdAt, isRead,
	)
	n.SetDelivery(reason, count)
	n.SetMessage(notification.ParseMessage(messageCode, messageParams))
	return n, totalCount, nil
}

// messageColumns are the stored message_code and message_params of a notice
// (empty code and NULL values when it has none). The values travel as JSON
// text cast to jsonb.
func messageColumns(n *notification.Notification) (string, *string, error) {
	m := n.Message()
	if m == nil {
		return "", nil, nil
	}
	b, err := m.ParamsJSON()
	if err != nil {
		return "", nil, fmt.Errorf("notification message values: %w", err)
	}
	if len(b) == 0 {
		return m.Code, nil, nil
	}
	js := string(b)
	return m.Code, &js, nil
}
