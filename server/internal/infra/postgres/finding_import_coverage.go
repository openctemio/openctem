package postgres

// Full-coverage uploads (docs/rfcs/RFC-122-ingest-receipts.md §5): an
// upload that declares full coverage of an explicit scope (assets + the
// file's tool) closes the open findings of that scope it did not report.
// The candidates are the same as a covered scan's: not a human source, not
// a leaked secret (its absence does not revoke it), not a branch occurrence,
// that the tool still sees (finding_several_tools.go). Every statement is scoped by tenant_id.

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// sawLast3 is true when tool $3 saw the finding last.
const sawLast3 = "COALESCE(f.last_seen_tool, f.tool_name) = $3"

// importCoverageScope is the WHERE clause of a full-coverage upload's scope
// ($1 tenant, $2 assets, $3 tool, $4 the upload's receipt id): what it may
// close.
var importCoverageScope = importOpenScope + `
	AND ` + autoCloseableSQL("f")

// importOpenScope is that scope with the findings a person keeps open, which
// count as untouched.
var importOpenScope = `
	f.tenant_id = $1
	AND f.asset_id = ANY($2::uuid[])
	AND ` + toolSeesSQL("f", sawLast3, "$3::text") + `
	AND f.branch_id IS NULL
	AND f.status IN ` + stillOpenSQL + `
	AND f.source NOT IN ` + coverageProtectedSources

// importNotReportedSQL is true for a finding of the scope the upload did not
// report: no action row on the upload's receipt ($4), the same rule as a
// covered scan (finding_absence_receipt.go). scan_id is not proof of absence:
// a concurrent upload of the same tool overwrites it with its own receipt id.
// A finding whose scan_id is this receipt still counts as reported.
var importNotReportedSQL = `COALESCE(f.scan_id, '') <> $4 AND NOT ` + receiptSeenSQL("f", "$4")

// importCloseableSQL is true for a finding an upload may close by absence:
// not critical and not in the known-exploited list (those need a person's
// verification), and whose latest sighting (the newest action row of any
// receipt, the 90 days the actions are kept; of a finding another tool saw
// last, this tool's latest sighting) came from an upload. A finding
// last sighted by a platform sensor or a scan is never overruled by a file.
// Never NULL: a finding without a type or without a sighting left is not
// closeable, and the reads scan the result into a bool. The secret guard is
// repeated here for the type.
var importCloseableSQL = `COALESCE(NOT ` + secretFindingSQL("f") + `
	AND f.severity <> 'critical' AND NOT COALESCE(f.is_in_kev, false)
	AND CASE WHEN ` + sawLast3 + ` THEN (SELECT ir.source_kind FROM finding_ingest_actions fia
		JOIN ingest_receipts ir ON ir.id = fia.receipt_id AND ir.tenant_id = fia.tenant_id
		WHERE fia.finding_id = f.id AND fia.tenant_id = f.tenant_id
		ORDER BY fia.created_at DESC LIMIT 1)
	ELSE (SELECT us.channel FROM finding_sightings us
		WHERE us.finding_id = f.id AND us.tenant_id = f.tenant_id AND us.tool = $3
		ORDER BY us.last_seen_at DESC LIMIT 1) END = 'upload', false)`

// ImportCoverageCandidates returns the open findings of the scope the upload
// (receiptID) did not report, and how many open findings the scope has (the
// blinding guard). The receipt must be complete (AbsenceReceiptByID).
func (r *FindingRepository) ImportCoverageCandidates(ctx context.Context, tenantID shared.ID, assets []shared.ID, tool string,
	receiptID shared.ID) (stale []shared.ID, open int, err error) {
	if len(assets) == 0 || tool == "" {
		return nil, 0, nil
	}
	if _, err := r.AbsenceReceiptByID(ctx, tenantID, receiptID); err != nil {
		return nil, 0, err
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id::text, COUNT(*) OVER (),
			`+importNotReportedSQL+` AND NOT `+secretFindingSQL("f")+` AND `+importCloseableSQL+`
		FROM findings f
		WHERE `+importCoverageScope,
		tenantID.String(), pq.Array(importScopeIDs(assets)), tool, receiptID.String())
	if err != nil {
		return nil, 0, fmt.Errorf("import coverage candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var isStale bool
		if err := rows.Scan(&id, &open, &isStale); err != nil {
			return nil, 0, fmt.Errorf("scan import coverage candidate: %w", err)
		}
		if isStale {
			if fid, err := shared.IDFromString(id); err == nil {
				stale = append(stale, fid)
			}
		}
	}
	return stale, open, rows.Err()
}

// ResolveImportCoverage closes the given findings as no longer reported by a
// full-coverage upload; the UPDATE re-checks the scope, so a finding someone
// triaged meanwhile, or that the upload reported after all, stays.
func (r *FindingRepository) ResolveImportCoverage(ctx context.Context, tenantID shared.ID, assets, ids []shared.ID, tool string,
	receiptID shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	if autoResolvePaused(ctx, r.db, tenantID.String()) {
		return nil, nil
	}
	return r.db.queryIDsWithTransition(ctx, findingTransition{ActivityType: "auto_resolved", Source: "auto",
		Reason: "not_in_full_coverage_import", ActorType: "scanner", ActorName: "system: full-coverage import",
		Message: "An upload that declared full coverage of its assets for this tool no longer reported it"}, `
		UPDATE findings f
		SET status = 'resolved', resolution = 'auto_fixed', closure_reason = 'fixed', verification = 'covered_scan',
			resolved_at = NOW(), updated_at = NOW()
		WHERE `+importCoverageScope+`
			AND `+importNotReportedSQL+`
			AND NOT `+secretFindingSQL("f")+`
			AND `+importCloseableSQL+`
			AND NOT `+severalToolsSeeSQL("f")+`
			AND f.id = ANY($5::uuid[])
		RETURNING f.id::text`,
		tenantID.String(), pq.Array(importScopeIDs(assets)), tool, receiptID.String(), pq.Array(importScopeIDs(ids)))
}

// ImportCoverageUntouched counts the open findings of the scope the upload
// neither reported nor closed (run after ResolveImportCoverage).
func (r *FindingRepository) ImportCoverageUntouched(ctx context.Context, tenantID shared.ID, assets []shared.ID, tool string,
	receiptID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM findings f WHERE `+importOpenScope+`
		AND `+importNotReportedSQL,
		tenantID.String(), pq.Array(importScopeIDs(assets)), tool, receiptID.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("import coverage untouched: %w", err)
	}
	return n, nil
}

// CountTenantAssets returns how many of ids are live assets of the tenant.
func (r *FindingRepository) CountTenantAssets(ctx context.Context, tenantID shared.ID, ids []shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT count(DISTINCT id) FROM assets WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND deleted_at IS NULL`,
		tenantID.String(), pq.Array(importScopeIDs(ids))).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count tenant assets: %w", err)
	}
	return n, nil
}

func importScopeIDs(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}
