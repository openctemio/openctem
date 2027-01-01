package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// GroupNames maps the given team ids that are teams of the tenant to their
// names; any other id is absent.
func (r *ScopeActorRepository) GroupNames(ctx context.Context, tenantID shared.ID, groupIDs []string) (map[string]string, error) {
	out := map[string]string{}
	ids := make([]string, 0, len(groupIDs))
	for _, id := range groupIDs {
		if _, err := shared.IDFromString(id); err == nil && len(ids) < maxActorNames {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT id::text, name FROM groups WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
		tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("name teams: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("name teams: %w", err)
		}
		out[id] = name
	}
	return out, rows.Err()
}
