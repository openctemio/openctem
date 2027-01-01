package controller

// In-app notice of findings past their deadline, to each person who may see
// them, with or without a notification channel
// (server/docs/specs/overdue-notices.md).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// OverdueScope resolves what a stored person may see (*datascope.Enforcer).
type OverdueScope interface {
	ForUser(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error)
}

// OverdueRights says whether a person holds a permission
// (*accesscontrol.RoleService).
type OverdueRights interface {
	HasPermission(ctx context.Context, tenantID, userID, permission string) (bool, error)
}

// OverdueInbox writes an in-app notice (*integration.NotificationService).
type OverdueInbox interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

type overdueNotices struct {
	inbox  OverdueInbox
	scope  OverdueScope
	rights OverdueRights
}

// SetOverdueNotices wires the in-app notice of overdue findings. Safe after
// construction and before the controller starts.
func (c *SLAEscalationController) SetOverdueNotices(inbox OverdueInbox, scope OverdueScope, rights OverdueRights) {
	c.overdue = &overdueNotices{inbox: inbox, scope: scope, rights: rights}
}

// overdueNoticeGap is the least time between two of these notices to one
// person in one organization.
const overdueNoticeGap = "24 hours"

// overdueNoticeURL is the findings list filtered to missed deadlines.
const overdueNoticeURL = "/findings?state=open&sla_status=overdue,exceeded"

// overdueForNoticeSQL is the announced breaches that are still open and that
// the governing SLA policy tells people about. Pentest findings are left out:
// only their campaign members see them.
var overdueForNoticeSQL = `
		FROM findings f` + effectivePolicyJoin + `
		WHERE f.sla_breach_notified_at IS NOT NULL
		  AND f.sla_deadline < NOW()
		  AND COALESCE(pol.escalation_enabled, TRUE)
		  AND f.source <> 'pentest'
		  AND f.status <> 'fix_applied'
		  AND NOT f.branch_only
		  AND NOT f.asset_out_of_scope
		  AND ` + vulnerability.OpenStatusSQL("f.status") + `
		  AND ` + vulnerability.NotHeldSQL("f.verification_state")

// tellOverdue tells, organization by organization, the people whose overdue
// findings changed. Every read and write carries one organization's id.
func (c *SLAEscalationController) tellOverdue(ctx context.Context) error {
	if c.overdue == nil {
		return nil
	}
	// The ordered scalar subquery is one probe of idx_findings_sla_breach_notified
	// per organization; an EXISTS reads the findings table instead.
	tenants, err := c.ids(ctx, `
		SELECT t.id FROM tenants t
		WHERE t.status = 'active'
		  AND (EXISTS (SELECT 1 FROM sla_overdue_notices n WHERE n.tenant_id = t.id)
		       OR (SELECT o.sla_breach_notified_at FROM findings o WHERE o.tenant_id = t.id
		           AND o.sla_breach_notified_at IS NOT NULL AND `+vulnerability.OpenStatusSQL("o.status")+`
		           ORDER BY o.sla_breach_notified_at DESC LIMIT 1) IS NOT NULL)`)
	if err != nil {
		return fmt.Errorf("overdue notice: list organizations: %w", err)
	}
	for _, tenantID := range tenants {
		if err := c.tellOrganizationOverdue(ctx, tenantID); err != nil {
			return err
		}
	}
	return nil
}

func (c *SLAEscalationController) tellOrganizationOverdue(ctx context.Context, tenantID shared.ID) error {
	// Only people who were not told within the gap are looked at; with none,
	// nothing of the organization's findings is read.
	people, err := c.ids(ctx, `
		SELECT m.user_id FROM tenant_members m
		WHERE m.tenant_id = $1 AND m.status = 'active'
		  AND NOT EXISTS (SELECT 1 FROM sla_overdue_notices n WHERE n.tenant_id = m.tenant_id
		                  AND n.user_id = m.user_id AND n.told_at > NOW() - INTERVAL '`+overdueNoticeGap+`')`,
		tenantID.String())
	if err != nil {
		return fmt.Errorf("overdue notice: list members: %w", err)
	}
	if len(people) == 0 {
		return nil
	}
	org := &orgOverdue{tenantID: tenantID, added: map[time.Time]int{}}
	err = c.db.QueryRowContext(ctx, `SELECT f.sla_breach_notified_at`+overdueForNoticeSQL+`
		AND f.tenant_id = $1 ORDER BY f.sla_breach_notified_at DESC LIMIT 1`, tenantID.String()).Scan(&org.newest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("overdue notice: newest breach: %w", err)
	}
	for _, userID := range people {
		if err := c.tellPersonOverdue(ctx, org, userID); err != nil {
			// One person's failure costs nobody else their notice.
			c.logger.Warn("overdue notice not written", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// orgOverdue is what one pass knows of an organization, shared by the members
// who see all of it. Counts are read only when somebody has news.
type orgOverdue struct {
	tenantID shared.ID
	newest   sql.NullTime // of the latest announced breach; none: nothing is overdue
	total    *int
	added    map[time.Time]int // by the newest breach a person was told of
}

func (c *SLAEscalationController) ids(ctx context.Context, query string, args ...any) ([]shared.ID, error) {
	rows, err := c.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// tellPersonOverdue sends at most one notice: they start having overdue
// findings, more became overdue since the last notice, or none is left.
func (c *SLAEscalationController) tellPersonOverdue(ctx context.Context, org *orgOverdue, userID shared.ID) error {
	o, tenantID := c.overdue, org.tenantID
	var told sql.NullTime
	err := c.db.QueryRowContext(ctx, `SELECT newest_breach_at FROM sla_overdue_notices WHERE tenant_id = $1 AND user_id = $2`,
		tenantID.String(), userID.String()).Scan(&told)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read last notice: %w", err)
	}
	if !org.newest.Valid && !told.Valid {
		return nil // nothing is overdue and they were told nothing
	}

	allowed, err := o.rights.HasPermission(ctx, tenantID.String(), userID.String(), permission.FindingsRead.String())
	if err != nil || !allowed {
		return err
	}
	news, err := c.overdueNews(ctx, org, userID, told)
	if err != nil || news == nil {
		return err
	}

	switch {
	case !told.Valid && news.total > 0:
		return c.claimAndTell(ctx, tenantID, userID, overdueNotice(news.total, 0), `
			INSERT INTO sla_overdue_notices (tenant_id, user_id, told_at, newest_breach_at)
			VALUES ($1, $2, NOW(), $3) ON CONFLICT (tenant_id, user_id) DO NOTHING`, news.newest)
	case told.Valid && news.total == 0:
		return c.claimAndTell(ctx, tenantID, userID, overdueClearedNotice(), `
			DELETE FROM sla_overdue_notices
			WHERE tenant_id = $1 AND user_id = $2 AND told_at <= NOW() - INTERVAL '`+overdueNoticeGap+`'`)
	case told.Valid && news.added > 0:
		return c.claimAndTell(ctx, tenantID, userID, overdueNotice(news.total, news.added), `
			UPDATE sla_overdue_notices SET told_at = NOW(), newest_breach_at = $3
			WHERE tenant_id = $1 AND user_id = $2 AND told_at <= NOW() - INTERVAL '`+overdueNoticeGap+`'`, news.newest)
	case told.Valid && org.newest.Time.After(told.Time):
		// The newer breaches are outside what they see: remember that they were
		// looked at, so the next pass does not count again.
		_, err := c.db.ExecContext(ctx, `UPDATE sla_overdue_notices SET newest_breach_at = $3 WHERE tenant_id = $1 AND user_id = $2`,
			tenantID.String(), userID.String(), org.newest.Time)
		return err
	}
	return nil
}

// overdueCounts is what a person sees: all overdue findings, those newer than
// their last notice, and the newest breach among them.
type overdueCounts struct {
	total, added int
	newest       time.Time
}

// overdueNews counts for one person; nil when nothing changed for them.
func (c *SLAEscalationController) overdueNews(ctx context.Context, org *orgOverdue, userID shared.ID, told sql.NullTime) (*overdueCounts, error) {
	if !org.newest.Valid {
		return &overdueCounts{}, nil // nothing is overdue for anybody
	}
	scope, err := c.overdue.scope.ForUser(ctx, org.tenantID, userID)
	if err != nil {
		return nil, fmt.Errorf("resolve data scope: %w", err)
	}
	newer := !told.Valid || org.newest.Time.After(told.Time)
	var news *overdueCounts
	switch {
	case scope == nil && newer:
		news, err = c.countForAll(ctx, org, told)
	case scope == nil:
	case !newer:
		// Nothing newer anywhere: they can only have none left.
		var left bool
		if left, err = c.anyOverdueFor(ctx, org.tenantID, scope); err == nil && !left {
			news = &overdueCounts{}
		}
	default:
		news, err = c.countFor(ctx, org.tenantID, scope, told)
	}
	if err != nil {
		return nil, fmt.Errorf("count overdue findings: %w", err)
	}
	return news, nil
}

// countForAll counts for a person who sees the whole organization; the answers
// are read once per pass.
func (c *SLAEscalationController) countForAll(ctx context.Context, org *orgOverdue, told sql.NullTime) (*overdueCounts, error) {
	if org.total == nil {
		var n int
		if err := c.db.QueryRowContext(ctx, `SELECT COUNT(*)`+overdueForNoticeSQL+` AND f.tenant_id = $1`,
			org.tenantID.String()).Scan(&n); err != nil {
			return nil, err
		}
		org.total = &n
	}
	news := &overdueCounts{total: *org.total, newest: org.newest.Time}
	if !told.Valid {
		return news, nil
	}
	added, known := org.added[told.Time]
	if !known {
		if err := c.db.QueryRowContext(ctx, `SELECT COUNT(*)`+overdueForNoticeSQL+
			` AND f.tenant_id = $1 AND f.sla_breach_notified_at > $2`, org.tenantID.String(), told.Time).Scan(&added); err != nil {
			return nil, err
		}
		org.added[told.Time] = added
	}
	news.added = added
	return news, nil
}

// scopedOverdue narrows the overdue findings to the rows the person's findings
// list shows them. args are the parameters after the organization's.
func scopedOverdue(tenantID shared.ID, scope *shared.DataScope, args ...any) (string, []any) {
	all := append([]any{tenantID.String()}, args...)
	cond, scopeArgs := filterspec.AssigneeScopeSQL("f.asset_id", "f.assigned_to", scope, len(all)+1)
	return overdueForNoticeSQL + ` AND f.tenant_id = $1 AND ` + cond, append(all, scopeArgs...)
}

func (c *SLAEscalationController) anyOverdueFor(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (bool, error) {
	from, args := scopedOverdue(tenantID, scope)
	var left bool
	err := c.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1`+from+`)`, args...).Scan(&left)
	return left, err
}

func (c *SLAEscalationController) countFor(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, told sql.NullTime) (*overdueCounts, error) {
	from, args := scopedOverdue(tenantID, scope, told)
	var news overdueCounts
	var newest sql.NullTime
	err := c.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE f.sla_breach_notified_at > $2::timestamptz),
		MAX(f.sla_breach_notified_at)`+from, args...).Scan(&news.total, &news.added, &newest)
	news.newest = newest.Time
	return &news, err
}

// claimAndTell writes the notice only when claim changed a row, so two
// replicas never both send it.
func (c *SLAEscalationController) claimAndTell(ctx context.Context, tenantID, userID shared.ID,
	p notificationdom.NotificationParams, claim string, extra ...any) error {
	res, err := c.db.ExecContext(ctx, claim, append([]any{tenantID.String(), userID.String()}, extra...)...)
	if err != nil {
		return fmt.Errorf("record overdue notice: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	uid := userID
	p.TenantID, p.Audience, p.AudienceID = tenantID, notificationdom.AudienceUser, &uid
	p.NotificationType, p.URL = notificationdom.TypeSLABreach, overdueNoticeURL
	if err := c.overdue.inbox.Notify(ctx, p); err != nil {
		// Forget the claim so the next pass tells them.
		_, ferr := c.db.ExecContext(ctx, `DELETE FROM sla_overdue_notices WHERE tenant_id = $1 AND user_id = $2`,
			tenantID.String(), userID.String())
		return errors.Join(err, ferr)
	}
	return nil
}

// overdueNotice names counts only: no finding title or asset name.
func overdueNotice(total, added int) notificationdom.NotificationParams {
	title := fmt.Sprintf("%d findings are overdue", total)
	if total == 1 {
		title = "1 finding is overdue"
	}
	code, body := "sla.overdue", "Their remediation deadline has passed."
	if added > 0 {
		code, body = "sla.overdue_more", fmt.Sprintf("Newly overdue since the last notice: %d.", added)
	}
	return notificationdom.NotificationParams{
		Severity: notificationdom.SeverityHigh,
		Title:    title,
		Body:     body,
		Message:  notificationdom.Msg(code, "count", total, "added", added),
	}
}

func overdueClearedNotice() notificationdom.NotificationParams {
	return notificationdom.NotificationParams{
		Severity: notificationdom.SeverityInfo,
		Title:    "No overdue findings left",
		Body:     "None of the findings you can see is past its deadline.",
		Message:  notificationdom.Msg("sla.overdue_cleared"),
	}
}
