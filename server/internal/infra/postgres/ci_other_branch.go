package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// idTexts writes ids for a uuid[] parameter, in their order.
func idTexts(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// OtherBranchScans returns, per repository of the tenant, the newest run on a
// real branch that is not the default one, with what that run scanned: the
// sources its reports were filed under (ToolLabel.Sources), without what
// failed. What a tool could also do is not claimed. One query for the page.
func (r *CIRunRepository) OtherBranchScans(ctx context.Context, tenantID shared.ID, repositoryIDs []shared.ID) (map[shared.ID]cirun.OtherBranchScan, error) {
	out := map[shared.ID]cirun.OtherBranchScan{}
	if len(repositoryIDs) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.id, l.branch, l.created_at, COALESCE(d.name, ''),
			ARRAY(SELECT DISTINCT cap.c FROM jsonb_array_elements(l.tools) AS tl(t)
				CROSS JOIN LATERAL jsonb_array_elements_text(COALESCE(tl.t->'sources', '[]')) AS src(s)
				CROSS JOIN LATERAL (SELECT CASE src.s WHEN 'secret' THEN 'secrets' ELSE src.s END) AS cap(c)
				WHERE cap.c IN `+repositoryCapabilities+` AND cap.c <> ALL(l.failed_capabilities) ORDER BY cap.c)
		FROM assets a
		LEFT JOIN repository_branches d ON d.repository_id = a.id AND d.id = `+defaultBranchIDSQL("a.id")+`
		CROSS JOIN LATERAL (SELECT cr.branch, cr.created_at, cr.tools, cr.failed_capabilities FROM ci_runs cr
			WHERE cr.tenant_id = a.tenant_id AND cr.repository_asset_id = a.id AND `+branchReportSQL("cr")+`
				AND NOT cr.is_default_branch AND cr.branch IS DISTINCT FROM d.name
			ORDER BY cr.created_at DESC LIMIT 1) l
		WHERE a.tenant_id = $1 AND a.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(idTexts(repositoryIDs)))
	if err != nil {
		return nil, fmt.Errorf("read the last scans of other branches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var o cirun.OtherBranchScan
		var caps []string
		if err := rows.Scan(&id, &o.Branch, &o.At, &o.DefaultBranch, pq.Array(&caps)); err != nil {
			return nil, fmt.Errorf("read the last scans of other branches: %w", err)
		}
		for _, c := range caps {
			o.Capabilities = append(o.Capabilities, cirun.Capability(c))
		}
		if rid, err := shared.IDFromString(id); err == nil {
			out[rid] = o
		}
	}
	return out, rows.Err()
}

// LastBranchVerdicts returns, per pipeline of the tenant, its newest gate
// result on any branch or request (never a fork's). One query for the page.
func (r *CIRunRepository) LastBranchVerdicts(ctx context.Context, tenantID shared.ID, pipelineIDs []shared.ID) (map[shared.ID]cirun.BranchVerdict, error) {
	out := map[shared.ID]cirun.BranchVerdict{}
	if len(pipelineIDs) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.id, l.verdict, COALESCE(l.branch, ''), l.request, l.created_at
		FROM ci_pipelines p
		CROSS JOIN LATERAL (SELECT cr.verdict, cr.branch, cr.created_at,
				COALESCE(cr.pull_request, '') <> '' OR cr.event = 'merge_request_event' AS request
			FROM ci_runs cr
			WHERE cr.tenant_id = p.tenant_id AND cr.pipeline_id = p.id AND NOT cr.fork AND cr.verdict IS NOT NULL
			ORDER BY cr.created_at DESC LIMIT 1) l
		WHERE p.tenant_id = $1 AND p.id = ANY($2::uuid[])`, tenantID.String(), pq.Array(idTexts(pipelineIDs)))
	if err != nil {
		return nil, fmt.Errorf("read the last results of pipelines: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var v cirun.BranchVerdict
		if err := rows.Scan(&id, &v.Verdict, &v.Branch, &v.Request, &v.At); err != nil {
			return nil, fmt.Errorf("read the last results of pipelines: %w", err)
		}
		if pid, err := shared.IDFromString(id); err == nil {
			out[pid] = v
		}
	}
	return out, rows.Err()
}
