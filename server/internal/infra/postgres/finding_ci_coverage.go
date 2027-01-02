package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CI runs that close findings (docs/architecture/branch-only-findings.md,
// "CI runs that close findings"): a judged, OIDC-verified CI run on the
// default or a protected branch, every report an explicitly full scan that
// dropped nothing. The "scan profile" of a CI sighting is its pipeline: the
// workflow of one repository that ran the tool.

// ciToolNameSQL is a tool name in the form a CI run stores its tools
// (cirun.SanitizeTools: lower case, only a-z 0-9 . _ -, at most 64
// characters). A finding keeps its tool's name as the report wrote it
// ("Semgrep OSS"); the run has "semgreposs". Both sides of a comparison go
// through it, so a run closes the findings of the tool it ran whatever the
// report's spelling. TestCIToolNameSQL_MatchesSanitizeTools keeps it equal
// to the Go form.
// A name with nothing left matches nothing (ciToolMatchSQL).
func ciToolNameSQL(expr string) string {
	return `left(regexp_replace(lower(` + expr + `), '[^a-z0-9._-]+', '', 'g'), 64)`
}

// ciToolMatchSQL is true when finding f is of the run's tool $3.
var ciToolMatchSQL = ciToolNameSQL("COALESCE(f.last_seen_tool, f.tool_name)") + ` = ` + ciToolNameSQL("$3::text") +
	` AND ` + ciToolNameSQL("$3::text") + ` <> ''`

// notSightedByRunSQL is true when the run did not record the fingerprint. The
// other runs of its pipeline are asked only for what is left (ciJudgedCTE).
const notSightedByRunSQL = `NOT EXISTS (SELECT 1 FROM ci_run_findings crs
	WHERE crs.run_id = $4 AND crs.tenant_id = $1 AND crs.fingerprint = %s)`

// AutoFixBranchOccurrencesNotInRun marks the open occurrences on branchID of
// the tool's findings of the given sources (what the run's reports of the
// tool scanned) that no run of its pipeline reported as auto_fixed and returns
// their findings. An occurrence last reported with other rules, or by more
// jobs than ran now, stays open (ciJudgedCTE). No sources selects nothing. Tenant-scoped; nothing while a
// re-key is running.
func (r *FindingRepository) AutoFixBranchOccurrencesNotInRun(ctx context.Context, tenantID, branchID shared.ID, toolName string, sources []string, runID shared.ID) ([]shared.ID, error) {
	if toolName == "" || len(sources) == 0 || runID.IsZero() || autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	runs, err := r.pipelineRuns(ctx, tenantID, runID)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.WriteRows(ctx, `
		WITH gone AS MATERIALIZED (
			SELECT o.id, o.finding_id, f.source, f.fingerprint
			FROM finding_branch_occurrences o
			JOIN findings f ON f.id = o.finding_id
			WHERE o.tenant_id = $1
				AND f.tenant_id = $1
				AND o.branch_id = $2
				AND o.status = 'open'
				AND NOT `+keptOpenSQL("f")+`
				AND `+ciToolMatchSQL+`
				AND f.source = ANY($5::text[])
				AND `+fmt.Sprintf(notSightedByRunSQL, "f.fingerprint")+`
		), `+ciJudgedCTE("gone", "$6::uuid[]")+`, fixed AS (
			UPDATE finding_branch_occurrences o
			SET status = 'auto_fixed', resolved_at = NOW(), resolved_reason = 'not_seen_in_scan', updated_at = NOW()
			FROM judged j
			WHERE o.id = j.id AND j.kept = '' AND o.status = 'open'
			RETURNING o.finding_id
		)
		SELECT finding_id::text, '' FROM fixed
		UNION ALL
		SELECT g.finding_id::text, j.kept FROM judged j JOIN gone g ON g.id = j.id WHERE j.kept NOT IN ('', '`+keptWaiting+`')`, tenantID.String(), branchID.String(), toolName, runID.String(), pq.Array(sources), pq.Array(runs))
	if err != nil {
		return nil, fmt.Errorf("auto-fix branch occurrences not in run: %w", err)
	}
	return r.sweptOccurrences(ctx, tenantID, branchID, rows)
}

// CIRunCoverageStaleFindings returns the open findings of the tool on the
// default branch the run scanned that no run of its pipeline reported and whose last
// sighting was a judged CI run of the same pipeline (nothing saw them after
// it) that this pipeline repeated (ciJudgedCTE), how many open default-branch findings of the tool the repository has
// (for the blinding guard), and how many otherwise stale findings stay open
// because a protected branch still has them. Never a secret, never a source
// a person owns. Tenant-scoped.
func (r *FindingRepository) CIRunCoverageStaleFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CIRunCoverageQuery) (stale []shared.ID, open, keptOnBranch int, err error) {
	if q.ToolName == "" || len(q.Sources) == 0 || q.RunID.IsZero() || q.PipelineID.IsZero() || q.RepositoryID.IsZero() {
		return nil, 0, 0, nil
	}
	runs, err := r.pipelineRuns(ctx, tenantID, q.RunID)
	if err != nil {
		return nil, 0, 0, err
	}
	rows, err := r.db.QueryContext(ctx, `
		WITH open_findings AS (
			SELECT f.id, f.tenant_id, f.branch_id, f.fingerprint, f.source, `+ciToolMatchSQL+` AS saw_last,
				`+ownLastSeenSQL("f", ciToolMatchSQL, "$3::text")+` AS last_seen_at
			FROM findings f
			-- A run proves the branch it scanned, not another one that is
			-- marked default too.
			JOIN repository_branches rb ON rb.id = f.branch_id AND rb.is_default = true
				AND rb.name = (SELECT cr.branch FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = $4)
			WHERE f.tenant_id = $1
				AND f.asset_id = $2
				AND `+oneDefaultBranchSQL("$2::uuid")+`
				AND `+toolSeesSQL("f", ciToolMatchSQL, "$3::text")+`
				AND f.source = ANY($6::text[])
				AND `+autoCloseableSQL("f")+`
				AND f.source NOT IN `+coverageProtectedSources+`
				AND NOT `+secretFindingSQL("f")+`
		), candidates AS MATERIALIZED (
			SELECT o.id, o.tenant_id, o.branch_id, o.fingerprint, o.source, COUNT(*) OVER () AS open_total,
				(`+fmt.Sprintf(notSightedByRunSQL, "o.fingerprint")+`
				AND EXISTS (
					SELECT 1 FROM (
						SELECT cr.pipeline_id, cr.evaluated_at
						FROM ci_run_findings lf
						JOIN ci_runs cr ON cr.id = lf.run_id AND cr.tenant_id = lf.tenant_id
						WHERE lf.tenant_id = $1 AND lf.fingerprint = o.fingerprint AND cr.id <> $4
							-- Of a finding another tool saw last: the last run
							-- that had this tool too.
							AND (o.saw_last OR `+ciRunToolSQL("cr")+` <> '{}')
						-- The last one judged: runs of one branch can cross.
						ORDER BY COALESCE(cr.evaluated_at, cr.created_at) DESC
						LIMIT 1
					) last_run
					WHERE last_run.pipeline_id = $5
						AND last_run.evaluated_at IS NOT NULL
						AND o.last_seen_at <= last_run.evaluated_at
				)) AS stale
			FROM open_findings o
		), `+ciJudgedCTE("(SELECT id, source, fingerprint FROM candidates WHERE stale)", "$7::uuid[]")+`, decided AS (
			SELECT c.id, c.tenant_id, c.branch_id, c.open_total, COALESCE(j.kept = '', false) AS stale
			FROM candidates c LEFT JOIN judged j ON j.id = c.id
		)
		SELECT c.id::text, c.open_total, c.stale,
			c.stale AND `+openOnOtherCountingBranchSQL("c")+` AS kept
		FROM decided c`,
		tenantID.String(), q.RepositoryID.String(), q.ToolName, q.RunID.String(), q.PipelineID.String(), pq.Array(q.Sources), pq.Array(runs))
	if err != nil {
		return nil, 0, 0, fmt.Errorf("ci run coverage stale findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			idStr         string
			isStale, kept bool
		)
		if err := rows.Scan(&idStr, &open, &isStale, &kept); err != nil {
			return nil, 0, 0, fmt.Errorf("scan ci run coverage candidate: %w", err)
		}
		switch {
		case kept:
			keptOnBranch++
		case isStale:
			if id, err := shared.IDFromString(idStr); err == nil {
				stale = append(stale, id)
			}
		}
	}
	return stale, open, keptOnBranch, rows.Err()
}
