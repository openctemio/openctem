package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// One default branch per repository
// (docs/architecture/branch-only-findings.md, "Which branch is the default").
//
// A repository row says "main" when nobody named a default branch, and a
// request for a full code scan used to store that as a branch marked
// default, also next to the real one. Every read of "the" default branch
// goes through defaultBranchIDSQL, so all of them agree.

// assumedDefaultSQL is true when branch row alias is marked default only
// because of that column default: called main, no source, never reported on,
// and the repository has no clone address (nobody described it). CASE keeps
// the lookups for the few rows that pass the cheap tests.
//
// Each lookup asks for the first row in the order of an index and names the
// repository's own organization. Asked only whether a row exists, the
// planner expects to meet one early and reads the table from its start, over
// the rows of every organization. The range on branch_id is that order: with
// an equality the ORDER BY is dropped.
func assumedDefaultSQL(alias string) string {
	return fmt.Sprintf(`(CASE WHEN %[1]s.default_source IS NULL AND %[1]s.name = 'main'
			AND %[1]s.last_commit_sha IS NULL AND %[1]s.last_scanned_at IS NULL AND %[1]s.last_full_scan_at IS NULL
		THEN NOT EXISTS (SELECT 1 FROM asset_repositories adr WHERE adr.asset_id = %[1]s.repository_id AND COALESCE(adr.clone_url, '') <> '')
			AND NOT EXISTS (SELECT 1 FROM (SELECT 1 FROM finding_branch_occurrences ado
				WHERE ado.tenant_id = %[2]s AND ado.branch_id = %[1]s.id
				ORDER BY ado.status LIMIT 1) AS seen)
			AND NOT EXISTS (SELECT 1 FROM (SELECT 1 FROM findings adf
				WHERE adf.tenant_id = %[2]s AND adf.branch_id >= %[1]s.id AND adf.branch_id <= %[1]s.id
				ORDER BY adf.branch_id LIMIT 1) AS found)
			AND NOT EXISTS (SELECT 1 FROM (SELECT 1 FROM ci_runs adc
				WHERE adc.tenant_id = %[2]s AND adc.repository_asset_id = %[1]s.repository_id
					AND adc.branch = 'main' AND adc.is_default_branch AND adc.reports_count > 0
				ORDER BY adc.created_at DESC LIMIT 1) AS ran)
		ELSE false END)`, alias, "(SELECT ada.tenant_id FROM assets ada WHERE ada.id = "+alias+".repository_id)")
}

// defaultBranchIDSQL is the id of the default branch of the repository whose
// id the expression repo gives, NULL when it is not known. Among several
// rows marked default: one whose source is known, then one that was reported
// on, then the oldest.
func defaultBranchIDSQL(repo string) string {
	return `(SELECT dbp.id FROM repository_branches dbp
		WHERE dbp.repository_id = ` + repo + ` AND dbp.is_default AND NOT ` + assumedDefaultSQL("dbp") + `
		ORDER BY dbp.default_source IS NULL,
			dbp.last_commit_sha IS NULL AND dbp.last_scanned_at IS NULL AND dbp.last_full_scan_at IS NULL,
			dbp.created_at, dbp.id
		LIMIT 1)`
}

// oneDefaultBranchSQL is true when the repository whose id the expression repo
// gives has exactly one default branch. While it has none that is known, or
// several, no scan closes a finding of it: absence on one branch would be
// read as fixed on the default branch.
func oneDefaultBranchSQL(repo string) string {
	return `((SELECT count(*) FROM repository_branches odb
		WHERE odb.repository_id = ` + repo + ` AND odb.is_default AND NOT ` + assumedDefaultSQL("odb") + `) = 1)`
}

// withOneDefaultSQL is the array of the repositories among repos (a query
// that names each id once) that have exactly one default branch. It does not
// depend on the finding the statement looks at, so the database asks once per
// repository; asked per finding it reads a table for each of them. OFFSET 0
// keeps the planner from asking for repositories that are not in repos.
func withOneDefaultSQL(repos string) string {
	return `ARRAY(SELECT wod.id FROM (` + repos + ` OFFSET 0) AS wod(id) WHERE ` + oneDefaultBranchSQL("wod.id") + `)`
}

// DefaultBranchNames returns the names of the repository's branches marked
// default, without one nobody named: none means not known, and a repository
// should have one.
func (r *BranchRepository) DefaultBranchNames(ctx context.Context, repositoryID shared.ID) ([]string, error) {
	return defaultBranchNames(ctx, r.db, repositoryID)
}

func defaultBranchNames(ctx context.Context, db *DB, repositoryID shared.ID) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT b.name FROM repository_branches b
		WHERE b.repository_id = $1 AND b.is_default AND NOT `+assumedDefaultSQL("b")+`
		ORDER BY b.name LIMIT 10`, repositoryID.String())
	if err != nil {
		return nil, fmt.Errorf("read the default branches of a repository: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("scan a default branch: %w", err)
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// branchReportSQL is true when CI run alias reported results of the branch it
// names: not of a pull or merge request, nor of a fork. A tag's run names no
// branch, so a comparison with a branch's name leaves it out.
func branchReportSQL(alias string) string {
	return fmt.Sprintf(`(%[1]s.reports_count > 0 AND NOT %[1]s.fork AND COALESCE(%[1]s.pull_request, '') = ''
		AND COALESCE(%[1]s.branch, '') <> '' AND %[1]s.event <> '`+cirun.GitLabMergeRequestSource+`')`, alias)
}

// branchScannedSQL is true when branch row alias of the tenant was ever
// scanned, told by what only a scan leaves. Its last commit does not count:
// the code host names one for every branch it lists.
func branchScannedSQL(alias, tenant string) string {
	return fmt.Sprintf(`(%[3]s
		OR EXISTS (SELECT 1 FROM ci_runs bsr WHERE bsr.tenant_id = %[2]s AND bsr.repository_asset_id = %[1]s.repository_id
			AND bsr.branch = %[1]s.name AND `+branchReportSQL("bsr")+`))`, alias, tenant, branchScanTraceSQL(alias, tenant))
}

// branchScanTraceSQL is the part of branchScannedSQL that is read from the
// branch and its findings. A list reads the CI runs once for all its branches
// instead of once per branch. A finding's branch is always one of its own
// asset; naming the asset keeps the lookup from reading every finding of the
// organization.
func branchScanTraceSQL(alias, tenant string) string {
	return fmt.Sprintf(`(%[1]s.last_scanned_at IS NOT NULL OR %[1]s.last_full_scan_at IS NOT NULL
		OR EXISTS (SELECT 1 FROM finding_branch_occurrences bso WHERE bso.tenant_id = %[2]s AND bso.branch_id = %[1]s.id)
		OR EXISTS (SELECT 1 FROM findings bsf WHERE bsf.tenant_id = %[2]s AND bsf.asset_id = %[1]s.repository_id AND bsf.branch_id = %[1]s.id))`, alias, tenant)
}

// BranchScanned tells whether the tenant's branch was ever scanned.
func (r *BranchRepository) BranchScanned(ctx context.Context, tenantID, branchID shared.ID) (bool, error) {
	var scanned bool
	err := r.db.QueryRowContext(ctx, `SELECT `+branchScannedSQL("b", "a.tenant_id")+` FROM repository_branches b
		JOIN assets a ON a.id = b.repository_id WHERE b.id = $1 AND a.tenant_id = $2`, branchID.String(), tenantID.String()).Scan(&scanned)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return scanned, err
}

// LastScannedBranch returns the branch, other than except, whose pipeline
// run reported last, and when; "" without one. Requests, forks and tags are
// left out.
func (r *BranchRepository) LastScannedBranch(ctx context.Context, tenantID, repositoryID shared.ID, except string) (string, time.Time, error) {
	var name string
	var at time.Time
	err := r.db.QueryRowContext(ctx, `SELECT cr.branch, cr.created_at FROM ci_runs cr
		WHERE cr.tenant_id = $1 AND cr.repository_asset_id = $2 AND cr.branch <> $3 AND `+branchReportSQL("cr")+`
		ORDER BY cr.created_at DESC LIMIT 1`, tenantID.String(), repositoryID.String(), except).Scan(&name, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, nil
	}
	return name, at, err
}

// ReposWithoutOneDefaultBranch returns, of the given repositories of the
// tenant, those whose default branch is not known or marked more than once.
func (r *FindingRepository) ReposWithoutOneDefaultBranch(ctx context.Context, tenantID shared.ID, repositoryIDs []shared.ID) ([]shared.ID, error) {
	ids := make([]string, len(repositoryIDs))
	for i, id := range repositoryIDs {
		ids[i] = id.String()
	}
	rows, err := r.db.QueryContext(ctx, `SELECT a.id::text FROM assets a
		WHERE a.tenant_id = $1 AND a.id = ANY($2) AND NOT `+oneDefaultBranchSQL("a.id"), tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("look for repositories without one default branch: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("scan a repository without one default branch: %w", err)
		}
		if id, err := shared.IDFromString(s); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// ClearAssumedDefault takes the default mark off a branch that carries it
// only because nobody named a default branch (assumedDefaultSQL). The branch
// row stays, no finding is touched, and a default somebody or something
// named is never cleared. The change is written to the repository's history.
// cleared is false when there was none, also for the second of two callers.
func (r *BranchRepository) ClearAssumedDefault(ctx context.Context, repositoryID shared.ID) (bool, error) {
	// The usual case, without a transaction: there is none.
	var found bool
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM repository_branches b
		WHERE b.repository_id = $1 AND b.is_default AND `+assumedDefaultSQL("b")+`)`, repositoryID.String()).Scan(&found); err != nil {
		return false, fmt.Errorf("look for an assumed default branch: %w", err)
	}
	if !found {
		return false, nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDefaultBranch(ctx, tx, repositoryID); err != nil {
		return false, err
	}
	cleared, err := clearAssumedDefault(ctx, tx, repositoryID)
	if err != nil || !cleared {
		return false, err
	}
	return true, tx.Commit()
}

// clearAssumedDefault is ClearAssumedDefault inside a transaction that holds
// the repository's default branch lock.
func clearAssumedDefault(ctx context.Context, tx *sql.Tx, repositoryID shared.ID) (bool, error) {
	//nolint:gosec // G202: assumedDefaultSQL is a fixed SQL fragment
	res, err := tx.ExecContext(ctx, `UPDATE repository_branches b SET is_default = false, updated_at = NOW()
		WHERE b.repository_id = $1 AND b.is_default AND `+assumedDefaultSQL("b"), repositoryID.String())
	if err != nil {
		return false, fmt.Errorf("clear an assumed default branch: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	var now string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT b.name FROM repository_branches b WHERE b.id = `+
		defaultBranchIDSQL("$1::uuid")+`), '')`, repositoryID.String()).Scan(&now); err != nil {
		return false, fmt.Errorf("read the default branch: %w", err)
	}
	return true, recordDefaultBranchChange(ctx, tx, repositoryID, branch.AssumedDefaultName, now, asset.SourceKindScan, "ci")
}

// recordDefaultBranchChange writes a changed default branch to the
// repository's history. was and now may be empty (not known).
func recordDefaultBranchChange(ctx context.Context, tx *sql.Tx, repositoryID shared.ID, was, now string, kind asset.SourceKind, source string) error {
	var tenant string
	if err := tx.QueryRowContext(ctx, `SELECT a.tenant_id::text FROM assets a WHERE a.id = $1`, repositoryID.String()).Scan(&tenant); err != nil {
		return fmt.Errorf("read the repository of a default branch: %w", err)
	}
	tenantID, err := shared.IDFromString(tenant)
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	return recordChangeEvent(ctx, tx, asset.ChangeEvent{ID: shared.NewID(), TenantID: tenantID, AssetID: repositoryID,
		At: at, Attribute: "default_branch", Old: was, New: now,
		SourceKind: kind, SourceName: source, Reason: asset.ChangeReasonNewerObservation}, at)
}
