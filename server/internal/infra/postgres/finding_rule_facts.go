package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// NewestIDs returns the ids of up to limit findings that match the filter,
// the newest first. The filter carries the tenant and what the caller may see.
func (r *FindingRepository) NewestIDs(ctx context.Context, filter vulnerability.FindingFilter, limit int) ([]shared.ID, error) {
	if filter.TenantID == nil {
		return nil, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	where, args := r.buildWhereClause(filter)
	args = append(args, limit)
	rows, err := r.db.QueryContext(ctx, fmt.Sprintf(
		`SELECT findings.id FROM findings WHERE %s ORDER BY findings.created_at DESC, findings.id DESC LIMIT $%d`, where, len(args)), args...)
	if err != nil {
		return nil, fmt.Errorf("newest findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []shared.ID
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("newest findings: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("newest findings: %w", err)
	}
	return ids, nil
}

// RuleFacts returns what an assignment rule compares of the findings with
// these ids, in the order of ids; a finding that is gone is left out. The ids
// are the caller's own list (NewestIDs).
// Security: Requires tenantID to prevent cross-tenant data access.
func (r *FindingRepository) RuleFacts(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]vulnerability.RuleFacts, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	list := make([]string, len(ids))
	for i, id := range ids {
		list[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id, f.severity, f.source, COALESCE(f.finding_type, ''), COALESCE(f.file_path, ''),
		       COALESCE(f.tool_name, ''), COALESCE(f.message, ''),
		       COALESCE(a.asset_type, ''), COALESCE(a.sub_type, ''), a.tags
		  FROM unnest($2::uuid[]) WITH ORDINALITY AS w(id, n)
		  JOIN findings f ON f.id = w.id AND f.tenant_id = $1
		  LEFT JOIN assets a ON a.id = f.asset_id AND a.tenant_id = f.tenant_id AND a.deleted_at IS NULL
		 ORDER BY w.n`, tenantID.String(), pq.Array(list))
	if err != nil {
		return nil, fmt.Errorf("rule facts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]vulnerability.RuleFacts, 0, len(ids))
	for rows.Next() {
		var f vulnerability.RuleFacts
		if err := rows.Scan(&f.ID, &f.Severity, &f.Source, &f.FindingType, &f.FilePath,
			&f.ToolName, &f.Message, &f.AssetType, &f.AssetSubType, pq.Array(&f.AssetTags)); err != nil {
			return nil, fmt.Errorf("rule facts: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rule facts: %w", err)
	}
	return out, nil
}
