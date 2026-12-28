package postgres

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// maxPoolEditors bounds the directory read.
const maxPoolEditors = 200

// ClaimUnansweredPools marks, across organizations (a system sweep), up to
// limit pools that a sensor uses, nobody answered for and nobody was told
// about, and returns them. The mark and the read are one statement, so two
// replicas never get the same pool.
func (r *ProxyPoolRepository) ClaimUnansweredPools(ctx context.Context, limit int) ([]proxypool.UnansweredPool, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS MATERIALIZED (SELECT q.tenant_id, q.id FROM proxy_pools q
		         WHERE q.carries_set_at IS NULL AND q.reach_notice_at IS NULL
		           AND EXISTS (SELECT 1 FROM proxy_sensor_assignments a WHERE a.tenant_id = q.tenant_id AND a.pool_id = q.id)
		         ORDER BY q.created_at, q.id
		         LIMIT $1
		         FOR UPDATE SKIP LOCKED)
		UPDATE proxy_pools p SET reach_notice_at = now()
		  FROM due
		 WHERE p.tenant_id = due.tenant_id AND p.id = due.id
		RETURNING p.tenant_id, p.id, p.name,
		          (SELECT count(*) FROM proxy_sensor_assignments a WHERE a.tenant_id = p.tenant_id AND a.pool_id = p.id)`, limit)
	if err != nil {
		return nil, fmt.Errorf("claim unanswered proxy pools: %w", err)
	}
	defer rows.Close()
	var out []proxypool.UnansweredPool
	for rows.Next() {
		var p proxypool.UnansweredPool
		if err := rows.Scan(&p.TenantID, &p.ID, &p.Name, &p.Sensors); err != nil {
			return nil, fmt.Errorf("scan unanswered proxy pool: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PoolEditors lists the organization's active people who may change its proxy
// pools (effectiveHolderSQL), never a service account.
func (r *ProxyPoolRepository) PoolEditors(ctx context.Context, tenantID shared.ID) ([]shared.ID, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT u.id
		FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND u.kind = 'person' AND `+effectiveHolderSQL("$2")+`
		ORDER BY u.id
		LIMIT $3`, tenantID.String(), permission.SensorEgressWrite.String(), maxPoolEditors)
	if err != nil {
		return nil, fmt.Errorf("list people who may change proxy pools: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan person: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
