package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The last scan of a branch is read, not stored
// (docs/specs/repository-page-true-values.md): a CI run writes nothing on the
// branch, so a stored state would be missing for every branch only CI scans.

// branchRunBranchSQL is the stored ci_runs.branch of the runs that record on
// repository branch b: the name itself, the source branch of a merge
// request's scope, empty for a tag.
const branchRunBranchSQL = `CASE
	WHEN starts_with(b.name, 'merge-requests/source/') THEN substr(b.name, length('merge-requests/source/') + 1)
	WHEN starts_with(b.name, 'tag:') THEN ''
	ELSE b.name END`

// branchRunScopeSQL keeps, among those runs, the ones cirun.Run.ReportBranch
// puts on b: a merge request's run never counts for its source branch, and
// a fork's run for no branch of the repository. TestBranchLastScan_Scope
// compares the two.
var branchRunScopeSQL = `NOT r.fork AND CASE
	WHEN starts_with(b.name, 'merge-requests/source/') THEN r.pull_request = '' AND r.event = '` + cirun.GitLabMergeRequestSource + `'
	WHEN starts_with(b.name, 'tag:') THEN r.pull_request = '' AND r.ref = 'refs/tags/' || substr(b.name, 5)
	WHEN r.pull_request <> '' THEN b.name IN ('pull/' || r.pull_request, 'merge-requests/' || r.pull_request)
	ELSE r.event <> '` + cirun.GitLabMergeRequestSource + `' OR starts_with(b.name, 'merge-requests/') END`

// branchLastScanJoin joins ls(at, status) to repository_branches b: the
// newest of the last CI run with a report, the last full code scan and the
// stored scan; without any, the last report that saw a finding on the branch.
// at is NULL when nothing is known.
var branchLastScanJoin = `
	JOIN assets ba ON ba.id = b.repository_id
	LEFT JOIN LATERAL (
		SELECT COALESCE(r.evaluated_at, r.created_at) AS at,
			CASE
				WHEN r.status = 'running' AND r.created_at > NOW() - INTERVAL '` + fmt.Sprint(int(cirun.RunningWindow.Seconds())) + ` seconds' THEN 'scanning'
				WHEN r.verdict = 'fail' THEN 'failed'
				WHEN r.verdict = 'pass' AND r.verdict_detail->>'would_fail' = 'true' THEN 'warning'
				WHEN r.verdict = 'pass' THEN 'passed'
				ELSE 'scanned'
			END AS status
		FROM ci_runs r
		WHERE r.tenant_id = ba.tenant_id AND r.repository_asset_id = b.repository_id
		  AND r.branch = ` + branchRunBranchSQL + ` AND r.reports_count > 0 AND ` + branchRunScopeSQL + `
		ORDER BY r.created_at DESC LIMIT 1
	) run ON true
	CROSS JOIN LATERAL (SELECT GREATEST(run.at, b.last_scanned_at, b.last_full_scan_at) AS at) known
	CROSS JOIN LATERAL (
		SELECT COALESCE(known.at, (
				SELECT MAX(o.last_seen_at) FROM finding_branch_occurrences o
				WHERE o.tenant_id = ba.tenant_id AND o.branch_id = b.id)) AS at,
			CASE
				WHEN run.at = known.at THEN run.status
				WHEN b.last_scanned_at = known.at AND b.scan_status <> 'not_scanned' THEN b.scan_status
				ELSE 'scanned'
			END AS status
	) ls`

// branchScanStatusSQL is a branch's scan state with branchLastScanJoin.
const branchScanStatusSQL = `CASE WHEN ls.at IS NULL THEN 'not_scanned' ELSE ls.status END`

// branchLastScanFrom is repository_branches with its scan state as it is
// read: ls_at and ls_status.
var branchLastScanFrom = `(SELECT b.*, ls.at AS ls_at, ` + branchScanStatusSQL + ` AS ls_status
	FROM repository_branches b` + branchLastScanJoin + `) branches`

// AttachLastScan reads the last scan of the branches and attaches it.
func (r *BranchRepository) AttachLastScan(ctx context.Context, branches ...*branch.Branch) error {
	if len(branches) == 0 {
		return nil
	}
	ids := make([]string, len(branches))
	byID := make(map[string]*branch.Branch, len(branches))
	for i, b := range branches {
		ids[i] = b.ID().String()
		byID[ids[i]] = b
	}
	rows, err := r.db.QueryContext(ctx, `SELECT b.id, ls.at, `+branchScanStatusSQL+`
		FROM repository_branches b`+branchLastScanJoin+`
		WHERE b.id = ANY($1::uuid[])`, pq.Array(ids))
	if err != nil {
		return fmt.Errorf("read the last scan of branches: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id, status string
			at         sql.NullTime
		)
		if err := rows.Scan(&id, &at, &status); err != nil {
			return fmt.Errorf("read the last scan of branches: %w", err)
		}
		if b := byID[id]; b != nil && at.Valid {
			b.SetLastScan(&branch.LastScan{At: at.Time, Status: branch.ParseScanStatus(status)})
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read the last scan of branches: %w", err)
	}
	return nil
}

// OlderCommit reports whether sha is known to be older than the branch's
// stored commit: the newest pipeline of sha started before the newest one of
// the stored commit. A job that finishes late, or is run again, then leaves
// the last commit alone. Without runs of both in the last 30 days the order
// is not known (false).
func (r *BranchRepository) OlderCommit(ctx context.Context, branchID shared.ID, sha string) (bool, error) {
	var older sql.NullBool
	err := r.db.QueryRowContext(ctx, `
		WITH pipelines AS (
			SELECT r.commit_sha, MIN(r.created_at) AS started
			FROM repository_branches b
			JOIN assets a ON a.id = b.repository_id
			JOIN ci_runs r ON r.tenant_id = a.tenant_id AND r.repository_asset_id = b.repository_id
			WHERE b.id = $1 AND r.branch = `+branchRunBranchSQL+` AND r.created_at > NOW() - INTERVAL '30 days'
			  AND r.commit_sha IN ($2, b.last_commit_sha) AND `+branchRunScopeSQL+`
			GROUP BY r.commit_sha, r.pipeline_id, CASE WHEN r.external_run_id = '' THEN r.id::text ELSE r.external_run_id END
		)
		SELECT MAX(started) FILTER (WHERE commit_sha = $2) < MAX(started) FILTER (WHERE commit_sha <> $2) FROM pipelines`,
		branchID.String(), sha).Scan(&older)
	if err != nil {
		return false, fmt.Errorf("compare the order of two commits: %w", err)
	}
	return older.Bool, nil
}
