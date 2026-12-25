package postgres

import (
	"context"
	"fmt"
	"slices"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Several jobs of one pipeline can run the same tool, each over its own part
// (docs/architecture/branch-only-findings.md, "Several jobs with the same
// tool"). Each is a CI run of its own, so one of them alone does not show
// that a finding is gone.

// samePipelineSQL is true for two runs of one pipeline: the same code host,
// repository, workflow, branch, pipeline number and commit, in any attempt.
func samePipelineSQL(a, b string) string {
	return fmt.Sprintf(`%[1]s.tenant_id = %[2]s.tenant_id AND %[1]s.pipeline_id = %[2]s.pipeline_id
		AND %[1]s.external_run_id = %[2]s.external_run_id AND %[1]s.commit_sha = %[2]s.commit_sha AND %[1]s.branch = %[2]s.branch
		AND %[2]s.external_run_id <> '' AND %[1]s.repository_asset_id = %[2]s.repository_asset_id
		AND %[1]s.issuer = %[2]s.issuer AND %[1]s.repository = %[2]s.repository`, a, b)
}

// pipelineRuns returns the runs of the run's pipeline, itself included.
func (r *FindingRepository) pipelineRuns(ctx context.Context, tenantID, runID shared.ID) ([]string, error) {
	var ids []string
	err := r.db.QueryRowContext(ctx, `SELECT COALESCE(array_agg(s.id::text), '{}') FROM ci_runs r JOIN ci_runs s ON `+samePipelineSQL("s", "r")+`
		WHERE r.tenant_id = $1 AND r.id = $2`, tenantID.String(), runID.String()).Scan(pq.Array(&ids))
	if err != nil {
		return nil, fmt.Errorf("read the runs of a pipeline: %w", err)
	}
	if !slices.Contains(ids, runID.String()) {
		ids = append(ids, runID.String())
	}
	return ids, nil
}

const (
	// keptFewerScans: the pipeline has fewer runs of the tool than the one
	// that last reported the finding (also the timeline reason).
	keptFewerScans = "fewer_scans"
	// keptWaiting: the same, but the pipeline's other jobs may still come.
	// Nothing is written.
	keptWaiting = "waiting"
)

// failedRunSQL is true when a scan of the run failed.
func failedRunSQL(alias string) string {
	return `(COALESCE(` + alias + `.scan_failures, 0) > 0 OR cardinality(` + alias + `.failed_capabilities) > 0)`
}

// ranSQL is true when the tool block declares the source.
func ranSQL(tool, source string) string {
	return `COALESCE(` + tool + `->'sources' ? ` + source + `, false)`
}

// failedCapabilitySQL is true when a failed run may have been one of the
// source: it names the source's capability, one nobody knows, or none.
func failedCapabilitySQL(failed, source string) string {
	return fmt.Sprintf(`(cardinality(%[1]s) = 0 OR NOT %[1]s <@ ARRAY['%[3]s', '%[4]s', '%[5]s', '%[6]s']::text[]
		OR CASE %[2]s WHEN '%[7]s' THEN '%[5]s' WHEN '%[8]s' THEN '%[4]s' WHEN '%[9]s' THEN '%[4]s' ELSE %[2]s END = ANY(%[1]s))`,
		failed, source, cirun.CapabilitySAST, cirun.CapabilitySCA, cirun.CapabilitySecrets, cirun.CapabilityIaC,
		vulnerability.FindingSourceSecret, vulnerability.FindingSourceContainer, vulnerability.FindingSourceSCATool)
}

// ciJudgedCTE judges the rows of the relation from (id, source, fingerprint),
// which run $4 did not report, that no other run of its pipeline (runs, a
// uuid[] expression) reported either: CTE judged with id and kept, why the
// finding stays open or an empty text.
//
// When the pipeline that last reported it had one run of the tool, the rules
// of run $4 decide (rulesKeptSQL). When it had several, this pipeline needs
// as many clean runs with the same rules, or one clean shared run where that
// one had none. Runs are counted within one attempt, the one with the most.
// Everything is worked out once per last sighting, not once per finding.
func ciJudgedCTE(from, runs string) string {
	return ciRecentRunsCTE + `, mine AS MATERIALIZED (
			SELECT cr.id, cr.run_attempt, cr.aggregate, ` + ciRunToolSQL("cr") + ` AS tool, cr.evaluated_at IS NULL AS open,
				` + failedRunSQL("cr") + ` AS failed, cr.failed_capabilities, cr.coverage_gaps > 0 AS gaps
			FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = ANY(` + runs + `)
		), seen AS MATERIALIZED (
			SELECT h.id, h.source, h.last_id,
				-- A run that left out a part is counted only where no whole one reported it.
				CASE WHEN EXISTS (SELECT 1 FROM ci_runs p WHERE p.tenant_id = $1 AND p.id = h.here_id AND p.coverage_gaps > 0)
					THEN COALESCE((SELECT s.id FROM ci_runs p JOIN ci_runs s ON ` + samePipelineSQL("s", "p") + ` AND s.coverage_gaps = 0
						JOIN ci_run_findings lf ON lf.run_id = s.id AND lf.tenant_id = $1 AND lf.fingerprint = h.fingerprint
						WHERE p.tenant_id = $1 AND p.id = h.here_id LIMIT 1), h.here_id)
					ELSE h.here_id END AS count_id
			FROM (
				SELECT l.id, l.source, l.fingerprint, l.last_id,
					CASE WHEN l.last_id IS NULL OR EXISTS (SELECT 1 FROM ci_runs p WHERE p.tenant_id = $1 AND p.id = l.last_id AND p.branch = ` + ciCurrentBranchSQL + `)
						THEN l.last_id
						ELSE COALESCE(` + ciRecentSightingSQL("l.fingerprint", "recent.id", " AND recent.branch = "+ciCurrentBranchSQL) + `,
							` + ciLastSightingSQL("l.fingerprint", "seen.id", " AND cr.branch = "+ciCurrentBranchSQL) + `, l.last_id) END AS here_id
				FROM (
					SELECT g.id, g.source, g.fingerprint, COALESCE(` + ciRecentSightingSQL("g.fingerprint", "recent.id", "") + `, ` + ciLastSightingSQL("g.fingerprint", "seen.id", "") + `) AS last_id
					FROM ` + from + ` g
					-- Only the other runs are asked: from leaves out what run $4 reported.
					WHERE cardinality(` + runs + `) = 1 OR NOT EXISTS (SELECT 1 FROM ci_run_findings crs
						WHERE crs.run_id = ANY(array_remove(` + runs + `, $4::uuid)) AND crs.tenant_id = $1 AND crs.fingerprint = g.fingerprint OFFSET 0)
					OFFSET 0
				) l OFFSET 0
			) h
		), blocks AS MATERIALIZED (
			SELECT b.source, b.last_id, b.count_id, b.prev, ` + rulesKeptSQL("b.source", "b.prev", "b.cur") + ` AS kept
			FROM (SELECT d.source, d.last_id, d.count_id, ` + ciCurrentToolSQL + ` AS cur,
					(SELECT ` + ciRunToolSQL("p") + ` FROM ci_runs p WHERE p.tenant_id = $1 AND p.id = d.last_id) AS prev
				FROM (SELECT DISTINCT source, last_id, count_id FROM seen) d OFFSET 0) b
		), decided_blocks AS MATERIALIZED (
			SELECT b.source, b.last_id, b.count_id,
				CASE WHEN COALESCE(needed.total, 0) <= 1 THEN b.kept
					WHEN reached.same >= needed.same OR (reached.shared AND NOT needed.shared) THEN ''
					WHEN NOT EXISTS (SELECT 1 FROM ci_runs p JOIN ci_runs n ON n.tenant_id = p.tenant_id AND n.pipeline_id = p.pipeline_id
							AND n.branch = p.branch AND n.external_run_id <> p.external_run_id AND n.created_at > p.created_at
						WHERE p.tenant_id = $1 AND p.id = b.count_id AND n.evaluated_at IS NOT NULL
							AND n.external_run_id <> (SELECT cr.external_run_id FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = $4)
							AND ` + ranSQL(ciRunToolSQL("n"), "b.source") + `) THEN '` + keptWaiting + `'
					WHEN reached.any_same = 0 AND b.kept <> '' THEN b.kept
					ELSE '` + keptFewerScans + `' END AS kept
			FROM blocks b
			CROSS JOIN LATERAL (
				SELECT max(a.total) AS total, GREATEST(max(a.same), 1) AS same, COALESCE(bool_or(a.shared), false) AS shared FROM (
					SELECT count(*) AS total, count(*) FILTER (WHERE ` + rulesKeptSQL("b.source", "b.prev", "s.tool") + ` = '') AS same, bool_or(s.aggregate) AS shared
					FROM (SELECT s.id, s.run_attempt, s.aggregate, s.coverage_gaps, ` + ciRunToolSQL("s") + ` AS tool
						FROM ci_runs p JOIN ci_runs s ON ` + samePipelineSQL("s", "p") + `
						WHERE p.tenant_id = $1 AND p.id = b.count_id OFFSET 0) s
					WHERE ` + ranSQL("s.tool", "b.source") + ` AND (s.coverage_gaps = 0 OR s.id = b.count_id)
					GROUP BY s.run_attempt) a
			) needed
			CROSS JOIN LATERAL (
				SELECT COALESCE(max(a.same) FILTER (WHERE needed.same = 1 OR NOT a.blocked), 0) AS same,
					COALESCE(bool_or(a.shared) FILTER (WHERE needed.same = 1 OR NOT a.blocked), false) AS shared, COALESCE(sum(a.same), 0) AS any_same
				FROM (
					SELECT count(*) FILTER (WHERE m.counts) AS same, bool_or(m.counts AND m.aggregate) AS shared,
						bool_or(CASE WHEN m.open THEN ` + ranSQL("m.tool", "b.source") + `
							ELSE m.failed AND ` + failedCapabilitySQL("m.failed_capabilities", "b.source") + ` END) AS blocked
					FROM (SELECT mine.*, NOT mine.open AND NOT mine.failed AND NOT mine.gaps AND ` + ranSQL("mine.tool", "b.source") + `
							AND ` + rulesKeptSQL("b.source", "b.prev", "mine.tool") + ` = '' AS counts FROM mine) m
					GROUP BY m.run_attempt) a
			) reached
		), judged AS MATERIALIZED (
			SELECT s.id, b.kept FROM seen s JOIN decided_blocks b ON b.source = s.source
				AND b.last_id IS NOT DISTINCT FROM s.last_id AND b.count_id IS NOT DISTINCT FROM s.count_id
		)`
}

// ciCurrentBranchSQL is the branch of run $4.
const ciCurrentBranchSQL = `(SELECT cr.branch FROM ci_runs cr WHERE cr.tenant_id = $1 AND cr.id = $4)`
