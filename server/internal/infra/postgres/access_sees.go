package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/accessreview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

type accessQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// accessSees answers "how much does this account see" for many accounts of one
// organization at once. It follows the asset read rule: a role with full data
// access sees everything; anyone else sees their rows of
// user_accessible_assets (one per asset, so two teams do not count it twice)
// without deleted and out-of-scope assets and without the private program
// assets hidden from them. An account that is not an active member sees
// nothing.
//
// An account with no assets has its open assigned findings counted instead,
// without those on assets hidden from it or from the viewer.
//
// viewer is who reads the answer: private program assets hidden from them are
// not counted either. nil is an owner; the zero id counts none of them.
func accessSees(ctx context.Context, q accessQuerier, tenantID shared.ID, userIDs []shared.ID, viewer *shared.ID) (map[shared.ID]accessreview.Sees, error) {
	out := make(map[shared.ID]accessreview.Sees, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}
	ids := pq.Array(reviewIDs(userIDs))
	tid := tenantID.String()

	viewerHidden := ""
	if viewer != nil {
		viewerHidden = " OR (" + filterspec.HiddenAssetWhereExpr("'"+viewer.String()+"'::uuid", "$1") + ")"
	}
	// One index-only scan of the accounts' scope rows, subtracting the few
	// deleted and out-of-scope assets as it goes.
	//nolint:gosec // G202: fixed SQL; the viewer is a typed id, values bound
	rows, err := q.QueryContext(ctx, `
		WITH who AS (SELECT u AS user_id,
		                    principal_is_active($1, u) AS active,
		                    EXISTS (SELECT 1 FROM v_user_role_grants ur
		                            JOIN roles ro ON ro.id = ur.role_id
		                            WHERE ur.tenant_id = $1 AND ur.user_id = u AND ro.has_full_data_access
		                              AND (ro.tenant_id IS NULL OR ro.tenant_id = ur.tenant_id)) AS full_data
		             FROM unnest($2::uuid[]) AS u),
		     gone AS (SELECT id FROM assets
		              WHERE tenant_id = $1 AND (deleted_at IS NOT NULL OR out_of_scope_hides(out_of_scope_kind))),
		     private AS (SELECT DISTINCT pl.asset_id FROM asset_program_links pl
		                 JOIN bounty_programs pp ON pp.tenant_id = pl.tenant_id AND pp.id = pl.program_id
		                 WHERE pl.tenant_id = $1 AND pp.visibility = 'private'),
		     counted AS (SELECT s.user_id, count(*) - count(g.id) AS n
		                 FROM user_accessible_assets s LEFT JOIN gone g ON g.id = s.asset_id
		                 WHERE s.tenant_id = $1
		                   AND s.user_id = ANY(ARRAY(SELECT user_id FROM who WHERE active AND NOT full_data))
		                 GROUP BY s.user_id)
		SELECT w.user_id, w.active AND w.full_data,
		       CASE WHEN w.active AND NOT w.full_data THEN
		         coalesce(c.n, 0)
		         - (SELECT count(*) FROM private p
		            JOIN user_accessible_assets s ON s.user_id = w.user_id AND s.tenant_id = $1 AND s.asset_id = p.asset_id
		            JOIN assets ph ON ph.id = p.asset_id
		            WHERE NOT EXISTS (SELECT 1 FROM gone g WHERE g.id = p.asset_id)
		              AND ((`+filterspec.HiddenAssetWhereExpr("w.user_id", "$1")+`)`+viewerHidden+`))
		       ELSE 0 END
		FROM who w LEFT JOIN counted c ON c.user_id = w.user_id`, tid, ids)
	if err != nil {
		return nil, fmt.Errorf("count what accounts see: %w", err)
	}
	var none []shared.ID
	err = collectRows(rows, func() error {
		var id string
		var s accessreview.Sees
		if err := rows.Scan(&id, &s.Everything, &s.Assets); err != nil {
			return err
		}
		uid, err := shared.IDFromString(id)
		if err != nil {
			return err
		}
		out[uid] = s
		if !s.Everything && s.Assets == 0 {
			none = append(none, uid)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("count what accounts see: %w", err)
	}

	rows, err = q.QueryContext(ctx, `
		SELECT gm.user_id, g.name FROM group_members gm
		JOIN groups g ON g.id = gm.group_id AND g.tenant_id = $1 AND g.is_active
		WHERE gm.user_id = ANY($2::uuid[]) AND (gm.expires_at IS NULL OR gm.expires_at > now())
		ORDER BY lower(g.name), g.id`, tid, ids)
	if err != nil {
		return nil, fmt.Errorf("teams of accounts: %w", err)
	}
	err = collectRows(rows, func() error {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		uid := shared.MustIDFromString(id)
		s := out[uid]
		s.Teams = append(s.Teams, name)
		out[uid] = s
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("teams of accounts: %w", err)
	}

	if len(none) == 0 {
		return out, nil
	}
	// An account with no assets may still work on findings assigned to it.
	active := vulnerability.ActiveFindingStatuses()
	statuses := make([]string, len(active))
	for i, s := range active {
		statuses[i] = string(s)
	}
	//nolint:gosec // G202: fixed SQL; the viewer is a typed id, values bound
	rows, err = q.QueryContext(ctx, `
		SELECT f.assigned_to, count(*) FROM findings f
		WHERE f.tenant_id = $1 AND f.assigned_to = ANY($2::uuid[]) AND f.status = ANY($3)
		  AND NOT EXISTS (SELECT 1 FROM assets ph WHERE ph.id = f.asset_id
		                  AND ((`+filterspec.HiddenAssetWhereExpr("f.assigned_to", "$1")+`)`+viewerHidden+`))
		GROUP BY f.assigned_to`, tid, pq.Array(reviewIDs(none)), pq.Array(statuses))
	if err != nil {
		return nil, fmt.Errorf("assigned findings: %w", err)
	}
	err = collectRows(rows, func() error {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return err
		}
		uid := shared.MustIDFromString(id)
		s := out[uid]
		s.Findings = n
		out[uid] = s
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("assigned findings: %w", err)
	}
	return out, nil
}

// collectRows runs fn for every row and closes the result.
func collectRows(rows *sql.Rows, fn func() error) error {
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := fn(); err != nil {
			return err
		}
	}
	return rows.Err()
}

func reviewIDs(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}
