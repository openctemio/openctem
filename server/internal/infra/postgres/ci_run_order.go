package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Which CI run is newer (docs/architecture/branch-only-findings.md, "Which
// run is newer"): the pipeline number the code host signed, never the
// runner's clock and never who uploads last.

// pipelineNumberSQL is the place of ci_runs row alias: the pipeline number of
// a provider whose numbers grow with every new pipeline, NULL otherwise. A
// pipeline or a job run again keeps its number.
func pipelineNumberSQL(alias string) string {
	return fmt.Sprintf(`(CASE WHEN %[1]s.provider IN ('%[2]s', '%[3]s') AND %[1]s.external_run_id ~ '^[0-9]{1,18}$'
		THEN %[1]s.external_run_id::bigint END)`, alias, cirun.ProviderGitHub, cirun.ProviderGitLab)
}

// comparableRunsSQL is true when the numbers of two runs can be compared: the
// same code host and repository.
func comparableRunsSQL(a, b string) string {
	return fmt.Sprintf(`%[1]s.tenant_id = %[2]s.tenant_id AND %[1]s.repository_asset_id = %[2]s.repository_asset_id
		AND %[1]s.issuer = %[2]s.issuer AND %[1]s.repository = %[2]s.repository`, a, b)
}

// plainBranchRunSQL is true for a run of a branch of the repository itself.
func plainBranchRunSQL(alias string) string {
	return fmt.Sprintf(`(NOT %[1]s.fork AND %[1]s.pull_request = '' AND %[1]s.branch <> '' AND %[1]s.event <> '%[2]s')`,
		alias, cirun.GitLabMergeRequestSource)
}

// newerRunsSQL is the FROM and WHERE of the runs n that are newer than run (an
// expression giving its id) of tenant $1: a pipeline with a higher number on
// the same branch, for another commit, that reported something. The same
// commit scanned again is never older. joins are further joins on n.
func newerRunsSQL(run, joins string) string {
	return ` FROM ci_runs r JOIN ci_runs n ON ` + comparableRunsSQL("n", "r") + `
			AND n.branch = r.branch AND n.commit_sha <> r.commit_sha AND n.reports_count > 0
			AND ` + pipelineNumberSQL("n") + ` > ` + pipelineNumberSQL("r") + `
			` + joins + `
		WHERE r.tenant_id = $1 AND r.id = ` + run + `
			AND ` + plainBranchRunSQL("r") + ` AND ` + plainBranchRunSQL("n")
}

// runToolsJoin opens what run n declares: t is a tool, s one of its sources.
const runToolsJoin = `CROSS JOIN LATERAL jsonb_array_elements(n.tools) t
			CROSS JOIN LATERAL jsonb_array_elements_text(COALESCE(t->'sources', '[]'::jsonb)) s`

// newerScansCTE is newer(tool, source): what newer runs than run scanned
// completely and were judged on. What such a run did not report is not in
// the newer commit.
func newerScansCTE(run string) string {
	return `newer AS MATERIALIZED (
		SELECT DISTINCT t->>'name' AS tool, s AS source` + newerRunsSQL(run, runToolsJoin) + `
			AND n.evaluated_at IS NOT NULL AND n.coverage_gaps = 0
			AND COALESCE(n.scan_failures, 0) = 0 AND cardinality(n.failed_capabilities) = 0
	)`
}

// scannedNewerSQL is true when a newer run scanned completely with the tool
// and the source of findings row alias (needs newerScansCTE).
func scannedNewerSQL(alias string) string {
	return `EXISTS (SELECT 1 FROM newer WHERE newer.source = ` + alias + `.source
		AND newer.tool = ` + ciToolNameSQL("COALESCE("+alias+".last_seen_tool, "+alias+".tool_name)") + `)`
}

// closedByOlderRunSQL is true when the finding (row findings) was last closed
// by a CI run that run $5 follows: an earlier pipeline of the same branch, any
// run of another branch, which says nothing about this one, or another run of
// the same pipeline, which scanned the same commit.
var closedByOlderRunSQL = `EXISTS (
	SELECT 1 FROM ci_runs r JOIN ci_runs c ON ` + comparableRunsSQL("c", "r") + `
	WHERE r.tenant_id = $1 AND r.id = $5 AND ` + plainBranchRunSQL("r") + `
		AND c.id = (SELECT CASE WHEN fa.changes->>'ci_run_id' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
				THEN (fa.changes->>'ci_run_id')::uuid END FROM finding_activities fa
			WHERE fa.tenant_id = findings.tenant_id AND fa.finding_id = findings.id AND fa.changes->>'new_status' = 'resolved'
			ORDER BY fa.created_at DESC LIMIT 1)
		AND (c.branch <> r.branch OR ` + pipelineNumberSQL("c") + ` < ` + pipelineNumberSQL("r") + `
			OR c.id <> r.id AND ` + samePipelineSQL("c", "r") + `))`

// autoReopenForRunQuery is autoReopenQuery for a report of CI run $5: what a
// newer run no longer reported stays closed, and what an older run closed
// reopens whatever the runner's clock says. In every other case the time
// decides as for any report.
var autoReopenForRunQuery = autoReopenSQL(newerScansCTE("$5")+", ",
	`NOT `+scannedNewerSQL("findings")+` AND (`+seenAfterClosedSQL+` OR `+closedByOlderRunSQL+`)`)

// reasonSeenInOlderCommit is the timeline reason of a finding an older run
// reported and that stays closed.
const reasonSeenInOlderCommit = "seen_in_older_commit"

// seenInOlderCommitQuery writes one timeline line per run on the closed
// findings an older run reported.
var seenInOlderCommitQuery = `
	WITH ` + newerScansCTE("$3") + `
	INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
	SELECT findings.tenant_id, findings.id, 'metadata_updated', 'scanner', 'system: scan of an older commit',
		jsonb_build_object('reason', '` + reasonSeenInOlderCommit + `', 'ci_run_id', $3::uuid::text), 'auto',
		'Seen again in an older commit. Not reopened.'
	FROM findings
	WHERE findings.tenant_id = $1 AND findings.fingerprint = ANY($2) AND findings.status IN ` + regressionReopenFromSQL + `
		AND ` + scannedNewerSQL("findings") + `
		AND NOT EXISTS (SELECT 1 FROM finding_activities fa WHERE fa.tenant_id = findings.tenant_id AND fa.finding_id = findings.id
			AND fa.changes->>'ci_run_id' = $3::uuid::text AND fa.changes->>'reason' = '` + reasonSeenInOlderCommit + `')`

// AutoReopenForCIRun is AutoReopenByFingerprintsBatch for a report of a CI
// run: the order of the runs decides before the time does. A finding an older
// run reports stays closed (see NoteSeenInOlderCommit).
func (r *FindingRepository) AutoReopenForCIRun(ctx context.Context, tenantID, runID shared.ID, fingerprints []string, observedAt time.Time) (map[string]vulnerability.ReopenedFinding, error) {
	result := make(map[string]vulnerability.ReopenedFinding)
	if len(fingerprints) == 0 {
		return result, nil
	}
	err := retryWriteConflict(ctx, func() error {
		clear(result)
		return r.autoReopenTx(ctx, autoReopenForRunQuery, tenantID, fingerprints, observedAt, result, runID.String())
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// NoteSeenInOlderCommit writes a line in the timeline of the findings that
// stay closed because the run reporting them is an older one.
func (r *FindingRepository) NoteSeenInOlderCommit(ctx context.Context, tenantID, runID shared.ID, fingerprints []string) error {
	if len(fingerprints) == 0 {
		return nil
	}
	if _, err := r.db.ExecContext(ctx, seenInOlderCommitQuery, tenantID.String(), pq.Array(fingerprints), runID.String()); err != nil {
		return fmt.Errorf("note findings seen in an older commit: %w", err)
	}
	return nil
}

// CIRunPlace returns when a run started and whether a newer run of its branch
// reported already, at all and with the tool. An unknown run is an error.
func (r *FindingRepository) CIRunPlace(ctx context.Context, tenantID, runID shared.ID, tool string) (ingestreport.CIRunPlace, error) {
	var p ingestreport.CIRunPlace
	err := r.db.QueryRowContext(ctx, `SELECT cr.created_at,
			EXISTS (SELECT 1`+newerRunsSQL("cr.id", "")+`),
			EXISTS (SELECT 1`+newerRunsSQL("cr.id", runToolsJoin)+` AND t->>'name' = `+ciToolNameSQL("$3::text")+`)
		FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = $2`,
		tenantID.String(), runID.String(), tool).Scan(&p.StartedAt, &p.Older, &p.OlderForTool)
	if errors.Is(err, sql.ErrNoRows) {
		return p, cirun.ErrRunNotFound
	}
	if err != nil {
		return p, fmt.Errorf("read the place of a ci run: %w", err)
	}
	return p, nil
}

// SourcesOfNewerRuns returns, of the sources a run scanned with the tool,
// those a newer run of the branch scanned with it already: the run closes
// nothing there, it does not know what came since.
func (r *FindingRepository) SourcesOfNewerRuns(ctx context.Context, tenantID, runID shared.ID, tool string, sources []string) ([]string, error) {
	var out []string
	err := r.db.QueryRowContext(ctx, `SELECT COALESCE(array_agg(DISTINCT s), '{}')`+newerRunsSQL("$2", runToolsJoin)+`
			AND t->>'name' = `+ciToolNameSQL("$3::text")+` AND s = ANY($4::text[])`,
		tenantID.String(), runID.String(), tool, pq.Array(sources)).Scan(pq.Array(&out))
	if err != nil {
		return nil, fmt.Errorf("look for newer ci runs: %w", err)
	}
	return out, nil
}
