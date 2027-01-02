package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Default-branch (repository) auto-resolve, decided per scan command: the
// queries behind ingest.Service.evaluateRepoCoverage (research 18 F3).
//
// A repository finding closes only when a later run of each tool that still
// sees it (finding_several_tools.go), under the SAME scan profile, bound to a
// command that completed cleanly, covered its asset, ran the same rules
// (rulesKeptSQL) and the same checks (sameChecksSQL) and did not report it. A
// finding the tool last saw under another profile (a different config, a
// wider ruleset) or by a report not tied to a command (a
// v1 or CI upload) is never a candidate.

// RepoCoverageStaleFindings returns the open default-branch findings of the
// query's tool on its assets that the run did not report and whose last
// sighting by that tool was a report under the same scan profile, plus
// how many open default-branch findings of that tool those assets have (for
// the blinding guard), and how many otherwise stale findings it keeps open
// because a protected branch still has them (keptOnBranch).
//
// A leaked secret is never a candidate: removing it from the branch does not
// revoke it, so its absence closes nothing (MarkRepoCoverageSecretsNotObserved
// marks it instead).
//
// A finding the default branch fixed that is still open on another branch
// that counts (default or protected, branch-findings-across-branches in
// docs/architecture/branch-only-findings.md) is not a candidate: the release
// line still ships it. A feature branch never keeps one open.
func (r *FindingRepository) RepoCoverageStaleFindings(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) (stale []shared.ID, open, keptOnBranch int, err error) {
	return r.repoCoverageStale(ctx, tenantID, q, false)
}

// MarkRepoCoverageSecretsNotObserved marks the open secret findings of the
// query that a full default-branch scan no longer reported as stale
// (observation_state; the status stays) and writes a timeline entry. Same
// candidate rules as RepoCoverageStaleFindings, for secrets only. It never
// resolves: the credential is still valid until it is rotated.
func (r *FindingRepository) MarkRepoCoverageSecretsNotObserved(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery) ([]shared.ID, error) {
	ids, _, _, err := r.repoCoverageStale(ctx, tenantID, q, true)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	if ids, err = r.withoutWhatOtherToolsSee(ctx, tenantID, q.ToolName, ids); err != nil {
		return nil, err
	}
	return r.markSecretsNotObserved(ctx, tenantID, ids, "A full scan of the default branch no longer reported it; a secret stays exposed until it is rotated", "system: default-branch scan", true)
}

func (r *FindingRepository) repoCoverageStale(ctx context.Context, tenantID shared.ID, q ingestreport.CoverageQuery, secrets bool) ([]shared.ID, int, int, error) {
	if len(q.AssetIDs) == 0 || q.ToolName == "" || len(q.SeenScanIDs) == 0 {
		return nil, 0, 0, nil
	}
	assets := make([]string, len(q.AssetIDs))
	for i, a := range q.AssetIDs {
		assets[i] = a.String()
	}
	receipt, err := r.commandAbsenceReceipt(ctx, tenantID, q)
	if err != nil {
		return nil, 0, 0, err
	}
	rows, err := r.db.QueryContext(ctx, `
		WITH open_findings AS (
			SELECT f.id, f.tenant_id, `+ownReportSQL("f")+` AS scan_id, f.branch_id, f.source
			FROM findings f
			-- A scan proves the branch it scanned, not another one that is
			-- marked default too.
			JOIN repository_branches rb ON rb.id = f.branch_id AND rb.is_default = true
				AND ($8 = '' OR rb.name = $8)
			WHERE f.tenant_id = $1
				AND f.asset_id = ANY($2)
				AND f.asset_id = ANY(`+withOneDefaultSQL(`SELECT DISTINCT unnest($2::uuid[])`)+`)
				-- Findings this tool still sees, judged by its own last report.
				AND `+toolSeesSQL("f", "COALESCE(f.last_seen_tool, f.tool_name) = $3", "$3::text")+`
				AND `+autoCloseableSQL("f")+`
				AND f.source NOT IN `+coverageProtectedSources+`
				AND `+secretFindingSQL("f")+` = $6
		), candidates AS (
		SELECT o.id, o.tenant_id, o.branch_id, o.scan_id, o.source, COUNT(*) OVER () AS open_total,
			(
				NOT (COALESCE(o.scan_id, '') = ANY($4))
				-- Reported by this run: an action row on its receipt.
				AND NOT `+receiptSeenSQL("o", "$7")+`
				AND EXISTS (
					SELECT 1
					FROM ingest_reports ir
					JOIN commands pc ON pc.id = ir.command_id AND pc.tenant_id = ir.tenant_id
					LEFT JOIN scans ps ON ps.tenant_id = ir.tenant_id AND ps.id::text = pc.payload->>'scan_id'
					WHERE ir.tenant_id = o.tenant_id
						AND ir.report_id::text = o.scan_id
						AND ir.tool_name = $3
						AND COALESCE(ps.profile_id::text, '') = $5
				)
			) AS stale
		FROM open_findings o
		), tools AS MATERIALIZED (
			-- Every report of the run is of one tool; any of them may have run
			-- the rules of the last sighting.
			SELECT d.scan_id, d.source, NOT EXISTS (
				SELECT 1 FROM unnest($4::text[]) cur(report_id)
				CROSS JOIN LATERAL (SELECT `+reportToolSQL("d.scan_id")+` AS prev, `+reportToolSQL("cur.report_id")+` AS cur) x
				WHERE `+rulesKeptSQL("d.source", "x.prev", "x.cur")+` = ''
			) OR `+sameChecksSQL("d.scan_id", "$9")+` <> '' AS changed
			FROM (SELECT DISTINCT scan_id::text AS scan_id, source::text AS source FROM candidates WHERE stale) d
		), judged AS (
			SELECT c.id, c.tenant_id, c.branch_id, c.open_total, c.stale AND NOT COALESCE(t.changed, false) AS stale
			FROM candidates c LEFT JOIN tools t ON t.scan_id = c.scan_id AND t.source = c.source
		)
		SELECT c.id::text, c.open_total, c.stale,
			c.stale AND `+openOnOtherCountingBranchSQL("c")+` AS kept
		FROM judged c`,
		tenantID.String(), pq.Array(assets), q.ToolName, pq.Array(q.SeenScanIDs), q.ProfileID, secrets, receipt.String(), q.Branch, q.CommandID.String())
	if err != nil {
		return nil, 0, 0, fmt.Errorf("repository coverage stale findings: %w", err)
	}
	defer rows.Close()
	var (
		stale []shared.ID
		open  int
		kept  int
	)
	for rows.Next() {
		var (
			idStr   string
			isStale bool
			isKept  bool
		)
		if err := rows.Scan(&idStr, &open, &isStale, &isKept); err != nil {
			return nil, 0, 0, fmt.Errorf("scan repository coverage candidate: %w", err)
		}
		if isKept {
			kept++
			continue
		}
		if !isStale {
			continue
		}
		if id, err := shared.IDFromString(idStr); err == nil {
			stale = append(stale, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("iterate repository coverage candidates: %w", err)
	}
	return stale, open, kept, nil
}

// resolveRepoCoverageStaleSQL is the statement of ResolveRepoCoverageStale.
var resolveRepoCoverageStaleSQL = `
	UPDATE findings f
	SET status = 'resolved',
		resolution = 'auto_fixed',
		closure_reason = 'fixed', verification = 'covered_scan',
		resolved_at = NOW(),
		updated_at = NOW()
	FROM repository_branches rb
	WHERE f.tenant_id = $1
		AND f.id = ANY($2)
		AND f.branch_id = rb.id
		AND rb.is_default = true
		AND rb.repository_id = ANY(` + withOneDefaultSQL(`SELECT DISTINCT dfb.repository_id FROM findings df
			JOIN repository_branches dfb ON dfb.id = df.branch_id WHERE df.tenant_id = $1 AND df.id = ANY($2)`) + `)
		AND ` + autoCloseableSQL("f") + `
		AND f.source NOT IN ` + coverageProtectedSources + `
		AND NOT ` + secretFindingSQL("f") + `
		AND NOT ` + openOnOtherCountingBranchSQL("f") + `
		AND NOT ` + severalToolsSeeSQL("f") + `
	RETURNING f.id::text`

// ResolveRepoCoverageStale closes the given default-branch findings as
// verified by a scan, re-checking branch, status and source in the UPDATE so
// a finding someone triaged since the candidates were read is left alone, and
// that no other counting branch still has it open (a protected branch sighted
// it since).
func (r *FindingRepository) ResolveRepoCoverageStale(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	// A re-fingerprint run is re-keying this tenant (RFC-043 D11).
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = id.String()
	}
	resolved, err := r.db.queryIDsWithTransition(ctx, findingTransition{ActivityType: "auto_resolved", Source: "auto", Reason: "not_found_in_full_scan", ActorType: "scanner",
		ActorName: "system: default-branch scan", Message: "A full scan of the default branch no longer reported it"}, resolveRepoCoverageStaleSQL, tenantID.String(), pq.Array(idStrs))
	if err != nil {
		return nil, fmt.Errorf("resolve repository coverage-stale findings: %w", err)
	}
	return resolved, nil
}
