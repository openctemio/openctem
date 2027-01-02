package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ remediation.GroupWorkReader = (*FindingRemediationKeyRepository)(nil)

// A finding is in a task as a primary member; it has an issue of its own when
// a ticket link of the finding is active. Both are read within the tenant of
// the finding.
const (
	findingInTaskSQL = `EXISTS (SELECT 1 FROM remediation_task_members m
		WHERE m.tenant_id = f.tenant_id AND m.finding_id = f.id AND m.role = 'primary' AND m.left_at IS NULL)`
	findingHasTicketSQL = `EXISTS (SELECT 1 FROM ticket_links tl
		WHERE tl.tenant_id = f.tenant_id AND tl.finding_id = f.id AND tl.state = 'active')`
)

// groupWorkWhere is the filter of ListGroups: $1 the tenant, $2 the closed
// statuses.
func groupWorkWhere(scopeCond string, freeOnly bool) string {
	where := ` WHERE frk.tenant_id = $1
		AND f.source <> 'pentest'
		AND NOT f.branch_only
		AND f.status <> ALL($2::text[])
		AND ` + scopeCond
	if freeOnly {
		where += ` AND NOT ` + findingInTaskSQL
	}
	return where
}

// ListGroupsWork is ListGroups with how far the work on each group is.
func (r *FindingRemediationKeyRepository) ListGroupsWork(ctx context.Context, tenantID shared.ID, excludeStatuses []string,
	scope *shared.DataScope, freeOnly bool) ([]remediation.GroupWork, error) {
	scopeCond, args := dataScopeCond("f.asset_id", scope, []any{tenantID.String(), pq.Array(excludeStatuses)})
	q := `
		SELECT frk.remediation_key,
		       MAX(frk.title),
		       COUNT(*)::int,
		       COUNT(DISTINCT f.asset_id)::int,
		       COUNT(*) FILTER (WHERE f.severity = 'critical')::int,
		       COUNT(*) FILTER (WHERE f.severity = 'high')::int,
		       COUNT(*) FILTER (WHERE f.severity = 'medium')::int,
		       COUNT(*) FILTER (WHERE f.severity = 'low')::int,
		       COUNT(*) FILTER (WHERE f.severity NOT IN ('critical', 'high', 'medium', 'low'))::int,
		       COUNT(*) FILTER (WHERE ` + findingInTaskSQL + `)::int,
		       COUNT(*) FILTER (WHERE ` + findingHasTicketSQL + `)::int,
		       COUNT(*) FILTER (WHERE f.status = 'new')::int
		FROM finding_remediation_keys frk
		JOIN findings f ON f.id = frk.finding_id AND f.tenant_id = frk.tenant_id` +
		groupWorkWhere(scopeCond, freeOnly) + `
		  AND NOT f.asset_out_of_scope
		GROUP BY frk.remediation_key
		ORDER BY 3 DESC, 1`

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list remediation group work: %w", err)
	}
	defer func() { _ = rows.Close() }()

	groups := make([]remediation.GroupWork, 0)
	for rows.Next() {
		var (
			g                          remediation.GroupWork
			crit, high, med, low, info int
		)
		if err := rows.Scan(&g.Key, &g.Title, &g.FindingCount, &g.AssetCount, &crit, &high, &med, &low, &info,
			&g.InTask, &g.WithTicket, &g.NotConfirmed); err != nil {
			return nil, err
		}
		g.SeverityCounts = map[string]int{pkgSevCritical: crit, pkgSevHigh: high, pkgSevMedium: med, pkgSevLow: low, pkgSevInfo: info}
		g.FixAvailable = true
		groups = append(groups, g)
	}
	return groups, rows.Err()
}

// GroupOwners counts the findings of each group of keys by the primary owner
// of their asset: the first primary user who is a member, else the first
// primary group of the tenant (as the preview of a task from a query does).
func (r *FindingRemediationKeyRepository) GroupOwners(ctx context.Context, tenantID shared.ID, keys, excludeStatuses []string,
	scope *shared.DataScope, freeOnly bool) (map[string][]remediation.GroupOwner, error) {
	out := map[string][]remediation.GroupOwner{}
	if len(keys) == 0 {
		return out, nil
	}
	scopeCond, args := dataScopeCond("f.asset_id", scope, []any{tenantID.String(), pq.Array(excludeStatuses), pq.Array(keys)})
	q := `
		WITH o AS (
			SELECT frk.remediation_key AS key, f.id, f.created_at,
			       NOT ` + findingInTaskSQL + ` AND NOT ` + findingHasTicketSQL + ` AS free,
			       (SELECT ao.user_id FROM asset_owners ao
			         JOIN tenant_members tm ON tm.user_id = ao.user_id AND tm.tenant_id = f.tenant_id
			        WHERE ao.asset_id = f.asset_id AND ao.ownership_type = 'primary' AND ao.user_id IS NOT NULL
			        ORDER BY ao.assigned_at, ao.id LIMIT 1) AS user_id,
			       (SELECT ao.group_id FROM asset_owners ao
			         JOIN groups g ON g.id = ao.group_id AND g.tenant_id = f.tenant_id
			        WHERE ao.asset_id = f.asset_id AND ao.ownership_type = 'primary' AND ao.group_id IS NOT NULL
			        ORDER BY ao.assigned_at, ao.id LIMIT 1) AS group_id
			FROM finding_remediation_keys frk
			JOIN findings f ON f.id = frk.finding_id AND f.tenant_id = frk.tenant_id` +
		groupWorkWhere(scopeCond, freeOnly) + `
			  AND NOT f.asset_out_of_scope
			  AND frk.remediation_key = ANY($3::text[])
		), owned AS (
			SELECT key, id, created_at, free, user_id, CASE WHEN user_id IS NULL THEN group_id END AS group_id
			FROM o WHERE user_id IS NOT NULL OR group_id IS NOT NULL
		)
		SELECT w.key, w.user_id, w.group_id, COALESCE(u.name, g.name, ''), count(*)::int,
		       (array_agg(w.id::text ORDER BY w.created_at, w.id) FILTER (WHERE w.free))[1:500]
		FROM owned w
		LEFT JOIN users u ON u.id = w.user_id
		LEFT JOIN groups g ON g.tenant_id = $1 AND g.id = w.group_id
		GROUP BY 1, 2, 3, 4
		ORDER BY 1, 5 DESC, 4, 2, 3`

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("remediation group owners: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			key         string
			o           remediation.GroupOwner
			user, group sql.NullString
			free        []string
		)
		if err := rows.Scan(&key, &user, &group, &o.Name, &o.Findings, pq.Array(&free)); err != nil {
			return nil, err
		}
		o.UserID, o.GroupID = rtNullID(user), rtNullID(group)
		for _, s := range free {
			id, err := shared.IDFromString(s)
			if err != nil {
				return nil, err
			}
			o.Free = append(o.Free, id)
		}
		out[key] = append(out[key], o)
	}
	return out, rows.Err()
}

// TicketKeys: the key of the active tracker issue of each finding that has one.
func (r *FindingRemediationKeyRepository) TicketKeys(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]string, error) {
	ids := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `SELECT finding_id, min(external_key) FROM ticket_links
		WHERE tenant_id = $1 AND state = 'active' AND finding_id = ANY($2::uuid[])
		GROUP BY finding_id`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("ticket keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := map[shared.ID]string{}
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			return nil, err
		}
		fid, err := shared.IDFromString(id)
		if err != nil {
			return nil, err
		}
		out[fid] = key
	}
	return out, rows.Err()
}

// OwnerName: the name of a member or a team of the organization.
func (r *FindingRemediationKeyRepository) OwnerName(ctx context.Context, tenantID, id shared.ID, team bool) (string, error) {
	q := `SELECT u.name FROM users u JOIN tenant_members tm ON tm.user_id = u.id
		WHERE tm.tenant_id = $1 AND u.id = $2`
	if team {
		q = `SELECT name FROM groups WHERE tenant_id = $1 AND id = $2`
	}
	var name string
	err := r.db.QueryRowContext(ctx, q, tenantID.String(), id.String()).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("owner name: %w", err)
	}
	return name, nil
}
