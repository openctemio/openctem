package postgres

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// maxBranchScanRuns bounds how many of a repository's newest runs are read
// to find each branch's last one. A branch without a run among them has no
// comparison, never a wrong one.
const maxBranchScanRuns = 5000

// BranchScans returns the last run that reported on each branch of the
// tenant's repository, by the branch its findings are recorded on
// (cirun.Run.ReportBranch). names are the branches the caller shows: only of
// them it asks whether something other than CI scanned them.
func (r *CIRunRepository) BranchScans(ctx context.Context, tenantID, repositoryID shared.ID, names []string) (map[string]*cirun.BranchScan, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH recent AS (
			SELECT id, provider, event, ref, branch, pull_request, fork, created_at FROM ci_runs
			WHERE tenant_id = $1 AND repository_asset_id = $2 AND reports_count > 0
			ORDER BY created_at DESC LIMIT $3
		), last AS (
			SELECT DISTINCT ON (branch, pull_request, fork, event, ref) * FROM recent
			ORDER BY branch, pull_request, fork, event, ref, created_at DESC
		)
		SELECT l.provider, l.event, l.ref, l.branch, l.pull_request, l.fork, r.tools, r.status <> 'evaluated',
			COALESCE(r.scan_failures, 0) > 0 OR r.carried_scan_failures > 0 OR COALESCE(cardinality(r.failed_capabilities), 0) > 0
				OR COALESCE(cardinality(r.carried_failed_capabilities), 0) > 0
				OR COALESCE((r.policy_snapshot->>'uploads_not_applied')::int, 0) > 0
				OR EXISTS (SELECT 1 FROM ingest_jobs j WHERE j.tenant_id = $1 AND j.kind = 'ci_results'
					AND j.source_ref = l.id::text AND j.status = 'dead')
		FROM last l JOIN ci_runs r ON r.tenant_id = $1 AND r.id = l.id
		ORDER BY l.created_at DESC`, tenantID.String(), repositoryID.String(), maxBranchScanRuns)
	if err != nil {
		return nil, fmt.Errorf("read the last runs of the branches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]*cirun.BranchScan{}
	for rows.Next() {
		var (
			run     cirun.Run
			tools   []byte
			missing bool
			running bool
		)
		if err := rows.Scan(&run.Provider, &run.Event, &run.Ref, &run.Branch, &run.PullRequest, &run.Fork, &tools, &running, &missing); err != nil {
			return nil, fmt.Errorf("read the last runs of the branches: %w", err)
		}
		name := run.ReportBranch()
		if name == "" || out[name] != nil {
			continue
		}
		var labels []cirun.ToolLabel
		if len(tools) > 0 {
			if err := json.Unmarshal(tools, &labels); err != nil {
				return nil, fmt.Errorf("read the tools of a run: %w", err)
			}
		}
		scan := &cirun.BranchScan{ResultsMissing: missing, NotJudged: running, ChangeOnly: run.Fork || run.PullRequest != "" || name != run.Branch && run.Branch != ""}
		for _, l := range labels {
			scan.Tools = append(scan.Tools, l.Name)
		}
		out[name] = scan
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the last runs of the branches: %w", err)
	}
	return out, r.addScannedOutsideCI(ctx, tenantID, repositoryID, names, out)
}

// addScannedOutsideCI adds the named branches that were scanned, but by no CI run
// read above, so that nobody reads "never scanned" about them. The rule is
// branchScannedSQL.
func (r *CIRunRepository) addScannedOutsideCI(ctx context.Context, tenantID, repositoryID shared.ID, names []string, out map[string]*cirun.BranchScan) error {
	var ask []string
	for _, name := range names {
		if out[name] == nil {
			ask = append(ask, name)
		}
	}
	if len(ask) == 0 {
		return nil
	}
	rows, err := r.db.QueryContext(ctx, `SELECT b.name FROM repository_branches b JOIN assets a ON a.id = b.repository_id
		WHERE a.tenant_id = $1 AND b.repository_id = $2 AND b.name = ANY($3) AND (`+branchScanTraceSQL("b", "a.tenant_id")+`
			OR b.name IN (SELECT cr.branch FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.repository_asset_id = $2
				AND cr.branch = ANY($3) AND `+branchReportSQL("cr")+`))`,
		tenantID.String(), repositoryID.String(), pq.Array(ask))
	if err != nil {
		return fmt.Errorf("read the branches scanned outside CI: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("read the branches scanned outside CI: %w", err)
		}
		out[name] = &cirun.BranchScan{ToolsUnknown: true}
	}
	return rows.Err()
}
