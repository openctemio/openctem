package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Findings across the branches that count (docs/architecture/
// branch-only-findings.md, "Fixed on the default branch, still on a
// protected branch"). A branch counts when it is the repository's default
// branch or a protected one (protection comes from the code host or an
// administrator, never from the branch name: anyone who can push can create
// "release/x"). The canonical finding resolves only when no counting branch
// still has it open.

// openOnOtherCountingBranchSQL is true when the finding row alias (with id,
// tenant_id and branch_id columns) has an open occurrence on a counting
// branch other than its own. A feature branch never counts. The organization
// is compared in a form no index serves: the rows read are those of the
// finding, never every one of the organization, also before the tables have
// statistics.
func openOnOtherCountingBranchSQL(alias string) string {
	return `EXISTS (SELECT 1 FROM finding_branch_occurrences cbo
			JOIN repository_branches cbb ON cbb.id = cbo.branch_id
			WHERE cbo.finding_id = ` + alias + `.id
				AND (cbo.tenant_id = ` + alias + `.tenant_id) IS TRUE
				AND cbo.status = 'open'
				AND cbo.branch_id IS DISTINCT FROM ` + alias + `.branch_id
				AND (cbb.is_default OR cbb.is_protected))`
}

// AutoFixStaleBranchOccurrences is AutoResolveStaleBranchOccurrences that
// returns the findings whose occurrence on the branch it marked auto_fixed.
// An occurrence last reported with other rules or by a job with other checks stays
// open (rulesKeptSQL, sameChecksSQL).
func (r *FindingRepository) AutoFixStaleBranchOccurrences(ctx context.Context, tenantID, branchID shared.ID, toolName, scanID string) ([]shared.ID, error) {
	// Guard: with an empty scan id the `last_seen_scan_id IS DISTINCT FROM $4`
	// test matches occurrences last seen under any non-empty scan (and the ones
	// this very scan just upserted as NULL via NULLIF), mass-resolving them.
	// Resolve nothing without a scan identity.
	if scanID == "" {
		return nil, nil
	}
	// A re-fingerprint run is re-keying this tenant (RFC-043 D11): a finding
	// whose old key this scan did not produce must not be closed as fixed.
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	// WriteRows: an API key's upload carries a label.
	rows, err := r.db.WriteRows(ctx, `
		WITH gone AS MATERIALIZED (
			SELECT o.id, o.finding_id, f.source, o.last_seen_scan_id
			FROM finding_branch_occurrences o
			JOIN findings f ON f.id = o.finding_id
			WHERE o.tenant_id = $1
			  AND f.tenant_id = $1
			  AND o.branch_id = $2
			  AND o.status = 'open'
			  AND NOT `+keptOpenSQL("f")+`
			  AND COALESCE(f.last_seen_tool, f.tool_name) = $3
			  AND o.last_seen_scan_id IS DISTINCT FROM $4
		), reports AS MATERIALIZED (
			SELECT d.scan_id, d.source, COALESCE(NULLIF(`+rulesKeptSQL("d.source", "d.prev", "d.cur")+`, ''),
				-- An upload has no job to compare; a scan job must repeat the checks.
				CASE WHEN d.run IS NOT NULL THEN `+sameChecksSQL("d.scan_id", "d.run")+` END, '') AS kept
			FROM (
				SELECT g.scan_id, g.source, `+reportToolSQL("g.scan_id")+` AS prev, `+reportToolSQL("$4")+` AS cur,
					(SELECT rr.command_id::text FROM ingest_reports rr WHERE rr.tenant_id = $1 AND rr.report_id::text = $4 ORDER BY rr.received_at DESC LIMIT 1) AS run
				FROM (SELECT DISTINCT last_seen_scan_id::text AS scan_id, source FROM gone) g
				OFFSET 0
			) d
		), judged AS MATERIALIZED (
			SELECT g.id, g.finding_id, p.kept
			FROM gone g JOIN reports p ON p.scan_id IS NOT DISTINCT FROM g.last_seen_scan_id AND p.source = g.source
		), fixed AS (
			UPDATE finding_branch_occurrences o
			SET status = 'auto_fixed', resolved_at = NOW(), resolved_reason = 'not_seen_in_scan', updated_at = NOW()
			FROM judged j
			WHERE o.id = j.id AND j.kept = ''
			  AND o.status = 'open' AND o.last_seen_scan_id IS DISTINCT FROM $4
			RETURNING o.finding_id
		)
		SELECT finding_id::text, '' FROM fixed
		UNION ALL
		SELECT finding_id::text, kept FROM judged WHERE kept <> ''`, tenantID.String(), branchID.String(), toolName, scanID)
	if err != nil {
		return nil, fmt.Errorf("failed to auto-resolve stale branch occurrences: %w", err)
	}
	return r.sweptOccurrences(ctx, tenantID, branchID, rows)
}

// resolveFixedOnEveryCountingBranchSQL is the statement of
// ResolveFixedOnEveryCountingBranch. The organization is compared as in
// openOnOtherCountingBranchSQL.
var resolveFixedOnEveryCountingBranchSQL = `
	UPDATE findings f
	SET status = 'resolved',
		resolution = 'auto_fixed',
		closure_reason = 'fixed', verification = 'covered_scan',
		resolved_at = NOW(),
		updated_at = NOW()
	FROM repository_branches sb
	WHERE f.tenant_id = $1
		AND f.id = ANY($2)
		AND sb.id = $3
		AND sb.repository_id = f.asset_id
		AND sb.is_protected AND NOT sb.is_default
		-- A mark that only a CI token gave closes nothing: the next scan of
		-- the default branch does.
		AND sb.protected_source IS DISTINCT FROM 'claim'
		AND sb.repository_id = ANY(` + withOneDefaultSQL(`SELECT dsb.repository_id FROM repository_branches dsb WHERE dsb.id = $3`) + `)
		AND EXISTS (SELECT 1 FROM finding_branch_occurrences so
			WHERE so.finding_id = f.id AND (so.tenant_id = f.tenant_id) IS TRUE
				AND so.branch_id = sb.id AND so.status = 'auto_fixed')
		AND EXISTS (SELECT 1 FROM finding_branch_occurrences dfo
			JOIN repository_branches dfb ON dfb.id = dfo.branch_id
			WHERE dfo.finding_id = f.id AND (dfo.tenant_id = f.tenant_id) IS TRUE
				AND dfb.is_default AND dfo.status = 'auto_fixed')
		AND NOT EXISTS (SELECT 1 FROM finding_branch_occurrences oo
			JOIN repository_branches ob ON ob.id = oo.branch_id
			WHERE oo.finding_id = f.id AND (oo.tenant_id = f.tenant_id) IS TRUE
				AND oo.status = 'open' AND (ob.is_default OR ob.is_protected))
		AND NOT ` + severalToolsSeeSQL("f") + `
		AND ` + autoCloseableSQL("f") + `
		AND f.source NOT IN ` + coverageProtectedSources + `
		AND NOT ` + secretFindingSQL("f") + `
	RETURNING f.id::text`

// ResolveFixedOnEveryCountingBranch resolves, among findingIDs (whose
// occurrence on branchID a full scan of that branch just marked fixed), the
// findings no counting branch has open any more. It acts only when branchID
// is a protected branch that is not the default (the default branch closes
// through ResolveRepoCoverageStale), and only on findings that:
//   - are fixed on that branch (occurrence auto_fixed);
//   - are fixed on the default branch (its occurrence auto_fixed): the
//     default branch's own full scan stopped reporting them;
//   - have no open occurrence on any counting branch;
//   - at most one tool still sees (finding_several_tools.go);
//   - pass the guards of ResolveRepoCoverageStale (status, source, never a
//     secret, re-key pause).
//
// Tenant-scoped: the branch must belong to the finding's repository.
func (r *FindingRepository) ResolveFixedOnEveryCountingBranch(ctx context.Context, tenantID, branchID shared.ID, findingIDs []shared.ID) ([]shared.ID, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	idStrs := make([]string, len(findingIDs))
	for i, id := range findingIDs {
		idStrs[i] = id.String()
	}
	resolved, err := r.db.queryIDsWithTransition(ctx, findingTransition{ActivityType: fileCloseActivity, Source: fileCloseSource, Reason: "fixed_on_every_protected_branch", ActorType: fileCloseActorType,
		ActorName: "system: protected-branch scan", Message: "Fixed on the default branch and on every protected branch"}, resolveFixedOnEveryCountingBranchSQL, tenantID.String(), pq.Array(idStrs), branchID.String())
	if err != nil {
		return nil, fmt.Errorf("resolve findings fixed on every counting branch: %w", err)
	}
	return resolved, nil
}

// CountingBranchFixedFingerprints returns the fingerprints, among the given
// ones, whose finding a scan closed as fixed (resolution auto_fixed, verified
// by a covered scan) and that counts as exposure (not branch-only). A
// sighting on a counting branch reopens these as a regression of that
// branch; a finding a person closed stays closed.
func (r *FindingRepository) CountingBranchFixedFingerprints(ctx context.Context, tenantID shared.ID, fingerprints []string) (map[string]bool, error) {
	out := make(map[string]bool)
	if len(fingerprints) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT fingerprint
		FROM findings
		WHERE tenant_id = $1
			AND fingerprint = ANY($2)
			AND status = 'resolved'
			AND resolution = 'auto_fixed'
			AND verification = 'covered_scan'
			AND NOT branch_only`,
		tenantID.String(), pq.Array(fingerprints))
	if err != nil {
		return nil, fmt.Errorf("failed to find scan-fixed findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err != nil {
			return nil, fmt.Errorf("failed to scan scan-fixed finding: %w", err)
		}
		out[fp] = true
	}
	return out, rows.Err()
}
