package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// branchSortColumns is the allowlist of user-selectable ORDER BY columns for
// branch listing. Keys are the values accepted from the `sort` query param;
// values are the literal, trusted column names. Anything not in this map falls
// back to the default sort — this prevents ORDER BY SQL injection.
var branchSortColumns = map[string]string{
	"name":            "name",
	"branch_type":     "branch_type",
	"is_default":      "is_default",
	"is_protected":    "is_protected",
	"last_commit_at":  "last_commit_at",
	"last_scanned_at": "ls_at", // as it is read (branchLastScanFrom)
	"scan_status":     "ls_status",
	"findings_total":  "findings_total",
	"created_at":      "created_at",
	"updated_at":      "updated_at",
}

// BranchRepository implements branch.Repository using PostgreSQL.
type BranchRepository struct {
	db *DB
}

// NewBranchRepository creates a new BranchRepository.
func NewBranchRepository(db *DB) *BranchRepository {
	return &BranchRepository{db: db}
}

// Create persists a new branch.
func (r *BranchRepository) Create(ctx context.Context, b *branch.Branch) error {
	query := `
		INSERT INTO repository_branches (
			id, repository_id, name, branch_type, is_default, is_protected,
			last_commit_sha, last_commit_message, last_commit_author, last_commit_author_avatar, last_commit_at,
			scan_on_push, scan_on_pr, last_scan_id, last_scanned_at, scan_status, quality_gate_status,
			findings_total, findings_critical, findings_high, findings_medium, findings_low,
			keep_when_inactive, retention_days, created_at, updated_at, default_source, protected_source
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
	`

	_, err := r.db.ExecContext(ctx, query,
		b.ID().String(),
		b.RepositoryID().String(),
		b.Name(),
		b.Type().String(),
		b.IsDefault(),
		b.IsProtected(),
		nullString(b.LastCommitSHA()),
		nullString(b.LastCommitMessage()),
		nullString(b.LastCommitAuthor()),
		nullString(b.LastCommitAuthorAvatar()),
		nullTime(b.LastCommitAt()),
		b.ScanOnPush(),
		b.ScanOnPR(),
		nullIDPtr(b.LastScanID()),
		nullTime(b.LastScannedAt()),
		b.ScanStatus().String(),
		b.QualityGateStatus().String(),
		b.FindingsTotal(),
		b.FindingsCritical(),
		b.FindingsHigh(),
		b.FindingsMedium(),
		b.FindingsLow(),
		b.KeepWhenInactive(),
		nullIntPtr(b.RetentionDays()),
		b.CreatedAt(),
		b.UpdatedAt(),
		defaultSourceValue(b),
		nullString(string(b.ProtectedSource())),
	)

	if err != nil {
		if isUniqueViolation(err) {
			return branch.AlreadyExistsError(b.Name())
		}
		return fmt.Errorf("failed to create branch: %w", err)
	}

	return nil
}

// GetByID retrieves a branch by ID.
func (r *BranchRepository) GetByID(ctx context.Context, id shared.ID) (*branch.Branch, error) {
	query := r.selectQuery() + " WHERE id = $1"
	row := r.db.QueryRowContext(ctx, query, id.String())
	return r.scanBranch(row)
}

// GetByName retrieves a branch by repository ID and name.
func (r *BranchRepository) GetByName(ctx context.Context, repositoryID shared.ID, name string) (*branch.Branch, error) {
	query := r.selectQuery() + " WHERE repository_id = $1 AND name = $2"
	row := r.db.QueryRowContext(ctx, query, repositoryID.String(), name)
	return r.scanBranch(row)
}

// Update updates an existing branch.
func (r *BranchRepository) Update(ctx context.Context, b *branch.Branch) error {
	query := `
		UPDATE repository_branches SET
			name = $2, branch_type = $3, is_default = $4, is_protected = $5,
			last_commit_sha = $6, last_commit_message = $7, last_commit_author = $8,
			last_commit_author_avatar = $9, last_commit_at = $10,
			scan_on_push = $11, scan_on_pr = $12, last_scan_id = $13, last_scanned_at = $14,
			scan_status = $15, quality_gate_status = $16,
			findings_total = $17, findings_critical = $18, findings_high = $19,
			findings_medium = $20, findings_low = $21,
			keep_when_inactive = $22, retention_days = $23, updated_at = $24, default_source = $25, protected_source = $26
		WHERE id = $1
	`

	result, err := r.db.ExecContext(ctx, query,
		b.ID().String(),
		b.Name(),
		b.Type().String(),
		b.IsDefault(),
		b.IsProtected(),
		nullString(b.LastCommitSHA()),
		nullString(b.LastCommitMessage()),
		nullString(b.LastCommitAuthor()),
		nullString(b.LastCommitAuthorAvatar()),
		nullTime(b.LastCommitAt()),
		b.ScanOnPush(),
		b.ScanOnPR(),
		nullIDPtr(b.LastScanID()),
		nullTime(b.LastScannedAt()),
		b.ScanStatus().String(),
		b.QualityGateStatus().String(),
		b.FindingsTotal(),
		b.FindingsCritical(),
		b.FindingsHigh(),
		b.FindingsMedium(),
		b.FindingsLow(),
		b.KeepWhenInactive(),
		nullIntPtr(b.RetentionDays()),
		b.UpdatedAt(),
		defaultSourceValue(b),
		nullString(string(b.ProtectedSource())),
	)

	if err != nil {
		return fmt.Errorf("failed to update branch: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return branch.NotFoundError(b.Name())
	}

	return nil
}

// Delete removes a branch.
func (r *BranchRepository) Delete(ctx context.Context, id shared.ID) error {
	query := `DELETE FROM repository_branches WHERE id = $1`

	result, err := r.db.ExecContext(ctx, query, id.String())
	if err != nil {
		return fmt.Errorf("failed to delete branch: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return branch.ErrNotFound
	}

	return nil
}

// List returns branches matching the filter.
func (r *BranchRepository) List(ctx context.Context, filter branch.Filter, opts branch.ListOptions, page pagination.Pagination) (pagination.Result[*branch.Branch], error) {
	orderColumn, sorted := branchSortColumns[opts.SortBy]
	from := "repository_branches"
	if filter.ScanStatus != nil {
		from = branchLastScanFrom
	}
	countQuery := `SELECT COUNT(*) FROM ` + from
	if strings.HasPrefix(orderColumn, "ls_") {
		from = branchLastScanFrom
	}
	baseQuery := branchSelect + from

	whereClause, args := r.buildWhereClause(filter)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Apply sorting. SECURITY: opts.SortBy originates from the user-supplied
	// `sort` query param and is interpolated into ORDER BY, so it MUST be
	// validated against a fixed column allowlist (no raw interpolation) to
	// prevent ORDER BY SQL injection.
	// The name, unique in a repository, settles ties so that pages are stable.
	orderBy := defaultSortOrder + ", name"
	if sorted {
		direction := sortOrderASC
		if opts.SortOrder == sortOrderDescLower {
			direction = sortOrderDESC
		}
		orderBy = fmt.Sprintf("%s %s NULLS LAST, name", orderColumn, direction)
	}
	baseQuery += " ORDER BY " + orderBy
	baseQuery += fmt.Sprintf(" LIMIT %d OFFSET %d", page.Limit(), page.Offset())

	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return pagination.Result[*branch.Branch]{}, fmt.Errorf("failed to count branches: %w", err)
	}

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return pagination.Result[*branch.Branch]{}, fmt.Errorf("failed to query branches: %w", err)
	}
	defer rows.Close()

	var branches []*branch.Branch
	for rows.Next() {
		b, err := r.scanBranchFromRows(rows)
		if err != nil {
			return pagination.Result[*branch.Branch]{}, err
		}
		branches = append(branches, b)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*branch.Branch]{}, fmt.Errorf("failed to iterate branches: %w", err)
	}

	// Release the connection before the next read.
	if err := rows.Close(); err != nil {
		return pagination.Result[*branch.Branch]{}, fmt.Errorf("failed to read branches: %w", err)
	}
	if err := r.AttachLastScan(ctx, branches...); err != nil {
		return pagination.Result[*branch.Branch]{}, err
	}

	return pagination.NewResult(branches, total, page), nil
}

// ListByRepository returns all branches for a repository.
func (r *BranchRepository) ListByRepository(ctx context.Context, repositoryID shared.ID) ([]*branch.Branch, error) {
	query := r.selectQuery() + " WHERE repository_id = $1 ORDER BY is_default DESC, name ASC"

	rows, err := r.db.QueryContext(ctx, query, repositoryID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to query branches: %w", err)
	}
	defer rows.Close()

	var branches []*branch.Branch
	for rows.Next() {
		b, err := r.scanBranchFromRows(rows)
		if err != nil {
			return nil, err
		}
		branches = append(branches, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read branches: %w", err)
	}

	return branches, nil
}

// GetDefaultBranch returns the repository's default branch, not found when it
// is not known (defaultBranchIDSQL).
func (r *BranchRepository) GetDefaultBranch(ctx context.Context, repositoryID shared.ID) (*branch.Branch, error) {
	query := r.selectQuery() + " WHERE id = " + defaultBranchIDSQL("$1::uuid")
	row := r.db.QueryRowContext(ctx, query, repositoryID.String())
	return r.scanBranch(row)
}

// dropClaimSQL takes a protected mark that only a CI token gave off a branch
// that stops being the default: after a rename nothing is reported on the old
// branch any more, so no later token would take it off, and what was open
// there would hold findings open for good. A living branch gets it back with
// its next run.
const dropClaimSQL = `is_protected = is_protected AND protected_source IS DISTINCT FROM 'claim',
	protected_source = NULLIF(protected_source, 'claim')`

// SetProtectedByClaim records what the signed token of a CI run says about a
// branch's protection. It marks a branch that is not the default and that no
// person said something about, and it takes off only a mark a token gave.
func (r *BranchRepository) SetProtectedByClaim(ctx context.Context, repositoryID shared.ID, name string, protected bool) (bool, error) {
	q := `UPDATE repository_branches SET is_protected = true, protected_source = 'claim', updated_at = NOW()
		WHERE repository_id = $1 AND name = $2 AND NOT is_default AND NOT is_protected
			AND protected_source IS DISTINCT FROM 'admin'`
	if !protected {
		q = `UPDATE repository_branches SET is_protected = false, protected_source = NULL, updated_at = NOW()
			WHERE repository_id = $1 AND name = $2 AND is_protected AND protected_source = 'claim'`
	}
	res, err := r.db.ExecContext(ctx, q, repositoryID.String(), name)
	if err != nil {
		return false, fmt.Errorf("record a branch's protection: %w", err)
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// SetDefaultBranch sets a branch as the default for a repository. A move is
// written to the repository's history.
func (r *BranchRepository) SetDefaultBranch(ctx context.Context, repositoryID shared.ID, branchID shared.ID, source branch.DefaultSource) error {
	if !source.Valid() {
		return fmt.Errorf("%w: unknown default branch source %q", shared.ErrValidation, source)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDefaultBranch(ctx, tx, repositoryID); err != nil {
		return err
	}

	locked, err := lockDefaultCandidates(ctx, tx, repositoryID, branchID)
	if err != nil {
		return err
	}
	was, now := "", ""
	for _, l := range locked {
		if l.id == branchID.String() {
			now = l.name
		}
		if l.isDefault && (was == "" || l.id == branchID.String()) {
			was = l.name
		}
	}

	// Unset current default
	_, err = tx.ExecContext(ctx,
		`UPDATE repository_branches SET is_default = false, default_source = NULL, `+dropClaimSQL+` WHERE repository_id = $1 AND is_default = true`,
		repositoryID.String(),
	)
	if err != nil {
		return fmt.Errorf("failed to unset default branch: %w", err)
	}

	// Set new default
	result, err := tx.ExecContext(ctx,
		`UPDATE repository_branches SET is_default = true, default_source = $3, updated_at = NOW() WHERE id = $1 AND repository_id = $2`,
		branchID.String(), repositoryID.String(), string(source),
	)
	if err != nil {
		return fmt.Errorf("failed to set default branch: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return branch.ErrNotFound
	}

	if was != now {
		kind, name := asset.SourceKindManual, "person"
		if source != branch.DefaultSourceAdmin {
			kind, name = asset.SourceKindIntegration, sourceCodeHost
		}
		if err := recordDefaultBranchChange(ctx, tx, repositoryID, was, now, kind, name); err != nil {
			return err
		}
	}

	return tx.Commit()
}

// lockDefaultBranch serializes the writers of one repository's default
// branch until the transaction ends: a repository without a default has no
// default row to lock.
func lockDefaultBranch(ctx context.Context, tx *sql.Tx, repositoryID shared.ID) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('repository_default_branch:' || $1, 0))`,
		repositoryID.String()); err != nil {
		return fmt.Errorf("lock default branch: %w", err)
	}
	return nil
}

// SetDefaultBranchIfNone makes branchID the repository's default branch in
// one step, only when the repository has none. An assumed one is taken off
// first (default_branch.go). set is false when it has one.
func (r *BranchRepository) SetDefaultBranchIfNone(ctx context.Context, repositoryID, branchID shared.ID, source branch.DefaultSource) (bool, error) {
	if !source.Valid() {
		return false, fmt.Errorf("%w: unknown default branch source %q", shared.ErrValidation, source)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDefaultBranch(ctx, tx, repositoryID); err != nil {
		return false, err
	}
	if _, err := clearAssumedDefault(ctx, tx, repositoryID); err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE repository_branches SET is_default = true, default_source = $3, updated_at = NOW()
		WHERE id = $1 AND repository_id = $2
		  AND NOT EXISTS (SELECT 1 FROM repository_branches d WHERE d.repository_id = $2 AND d.is_default)`,
		branchID.String(), repositoryID.String(), string(source))
	if err != nil {
		return false, fmt.Errorf("set first default branch: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("set first default branch: %w", err)
	}
	return n > 0, tx.Commit()
}

// Count returns the number of branches matching the filter.
func (r *BranchRepository) Count(ctx context.Context, filter branch.Filter) (int64, error) {
	from := "repository_branches"
	if filter.ScanStatus != nil {
		from = branchLastScanFrom
	}
	query := `SELECT COUNT(*) FROM ` + from

	whereClause, args := r.buildWhereClause(filter)
	if whereClause != "" {
		query += " WHERE " + whereClause
	}

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count branches: %w", err)
	}

	return count, nil
}

// ExistsByName checks if a branch exists by repository ID and name.
func (r *BranchRepository) ExistsByName(ctx context.Context, repositoryID shared.ID, name string) (bool, error) {
	query := `SELECT EXISTS(SELECT 1 FROM repository_branches WHERE repository_id = $1 AND name = $2)`

	var exists bool
	err := r.db.QueryRowContext(ctx, query, repositoryID.String(), name).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("failed to check branch existence: %w", err)
	}

	return exists, nil
}

// Helper methods

// branchSelect reads every stored column; the source of the rows follows.
const branchSelect = `
		SELECT id, repository_id, name, branch_type, is_default, is_protected,
			last_commit_sha, last_commit_message, last_commit_author, last_commit_author_avatar, last_commit_at,
			scan_on_push, scan_on_pr, last_scan_id, last_scanned_at, scan_status, quality_gate_status,
			findings_total, findings_critical, findings_high, findings_medium, findings_low,
			keep_when_inactive, retention_days, created_at, updated_at, default_source, protected_source
		FROM `

func (r *BranchRepository) selectQuery() string {
	return branchSelect + "repository_branches"
}

func (r *BranchRepository) scanBranch(row *sql.Row) (*branch.Branch, error) {
	b, err := r.doScan(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, branch.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan branch: %w", err)
	}
	return b, nil
}

func (r *BranchRepository) scanBranchFromRows(rows *sql.Rows) (*branch.Branch, error) {
	return r.doScan(rows.Scan)
}

func (r *BranchRepository) doScan(scan func(dest ...any) error) (*branch.Branch, error) {
	var (
		idStr                  string
		repositoryIDStr        string
		name                   string
		branchType             string
		isDefault              bool
		isProtected            bool
		lastCommitSHA          sql.NullString
		lastCommitMessage      sql.NullString
		lastCommitAuthor       sql.NullString
		lastCommitAuthorAvatar sql.NullString
		lastCommitAt           sql.NullTime
		scanOnPush             bool
		scanOnPR               bool
		lastScanID             sql.NullString
		lastScannedAt          sql.NullTime
		scanStatus             string
		qualityGateStatus      string
		findingsTotal          int
		findingsCritical       int
		findingsHigh           int
		findingsMedium         int
		findingsLow            int
		keepWhenInactive       bool
		retentionDays          sql.NullInt32
		createdAt              time.Time
		updatedAt              time.Time
		defaultSource          sql.NullString
		protectedSource        sql.NullString
	)

	err := scan(
		&idStr, &repositoryIDStr, &name, &branchType, &isDefault, &isProtected,
		&lastCommitSHA, &lastCommitMessage, &lastCommitAuthor, &lastCommitAuthorAvatar, &lastCommitAt,
		&scanOnPush, &scanOnPR, &lastScanID, &lastScannedAt, &scanStatus, &qualityGateStatus,
		&findingsTotal, &findingsCritical, &findingsHigh, &findingsMedium, &findingsLow,
		&keepWhenInactive, &retentionDays, &createdAt, &updatedAt, &defaultSource, &protectedSource,
	)
	if err != nil {
		return nil, err
	}

	parsedID, err := shared.IDFromString(idStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id: %w", err)
	}

	parsedRepositoryID, err := shared.IDFromString(repositoryIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse repository_id: %w", err)
	}

	var parsedLastScanID *shared.ID
	if lastScanID.Valid {
		id, err := shared.IDFromString(lastScanID.String)
		if err == nil {
			parsedLastScanID = &id
		}
	}

	var lastCommit *time.Time
	if lastCommitAt.Valid {
		lastCommit = &lastCommitAt.Time
	}

	var lastScanned *time.Time
	if lastScannedAt.Valid {
		lastScanned = &lastScannedAt.Time
	}

	var retention *int
	if retentionDays.Valid {
		r := int(retentionDays.Int32)
		retention = &r
	}

	b := branch.Reconstitute(
		parsedID,
		parsedRepositoryID,
		name,
		branch.ParseType(branchType),
		isDefault,
		isProtected,
		nullStringValue(lastCommitSHA),
		nullStringValue(lastCommitMessage),
		nullStringValue(lastCommitAuthor),
		nullStringValue(lastCommitAuthorAvatar),
		lastCommit,
		scanOnPush,
		scanOnPR,
		parsedLastScanID,
		lastScanned,
		branch.ParseScanStatus(scanStatus),
		branch.ParseQualityGateStatus(qualityGateStatus),
		findingsTotal,
		findingsCritical,
		findingsHigh,
		findingsMedium,
		findingsLow,
		keepWhenInactive,
		retention,
		createdAt,
		updatedAt,
	)
	if isDefault && defaultSource.Valid {
		b.SetDefaultSource(branch.DefaultSource(defaultSource.String))
	}
	b.SetProtectedSource(branch.ProtectedSource(protectedSource.String))
	return b, nil
}

// defaultSourceValue is the stored default_source of a branch: NULL unless
// it is the default and its source is known.
func defaultSourceValue(b *branch.Branch) any {
	if !b.IsDefault() || !b.DefaultSource().Valid() {
		return nil
	}
	return string(b.DefaultSource())
}

type lockedBranch struct {
	id, name, source string
	isDefault        bool
}

// lockDefaultCandidates locks and returns the repository's default branch
// row and branchID's row (when it belongs to the repository).
func lockDefaultCandidates(ctx context.Context, tx *sql.Tx, repositoryID, branchID shared.ID) ([]lockedBranch, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, is_default, COALESCE(default_source, '') FROM repository_branches
		WHERE repository_id = $1 AND (is_default OR id = $2) ORDER BY id FOR UPDATE`, repositoryID.String(), branchID.String())
	if err != nil {
		return nil, fmt.Errorf("lock default branch: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []lockedBranch
	for rows.Next() {
		var l lockedBranch
		if err := rows.Scan(&l.id, &l.name, &l.isDefault, &l.source); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// RecordHostDefault keeps the default branch the code host names, whatever
// the default in use is.
func (r *BranchRepository) RecordHostDefault(ctx context.Context, repositoryID shared.ID, name string) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE asset_repositories SET host_default_branch = $2
		WHERE asset_id = $1 AND host_default_branch IS DISTINCT FROM $2`, repositoryID.String(), name); err != nil {
		return fmt.Errorf("record the code host's default branch: %w", err)
	}
	return nil
}

// ReplaceDefaultBranch makes branchID the repository's default branch with
// the given source unless an administrator chose the current default. The
// current default row is locked first, so an administrator's choice made
// concurrently is never overwritten. The mark moves in one write, no other
// branch keeps it, no finding is changed, and the move is written to the
// repository's history. replaced is false when the default is an
// administrator's, or when branchID already is the one default (whose source
// becomes the code host's when nobody or only a report had named it).
func (r *BranchRepository) ReplaceDefaultBranch(ctx context.Context, repositoryID, branchID shared.ID, source branch.DefaultSource) (bool, error) {
	if !source.Valid() || source == branch.DefaultSourceAdmin {
		return false, fmt.Errorf("%w: default branch source %q cannot replace", shared.ErrValidation, source)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockDefaultBranch(ctx, tx, repositoryID); err != nil {
		return false, err
	}
	// Lock the repository's current default (if any) and the new branch, in
	// one statement so two writers lock in one order.
	locked, err := lockDefaultCandidates(ctx, tx, repositoryID, branchID)
	if err != nil {
		return false, err
	}
	found, marked, was, now, guessed := false, 0, "", "", false
	for _, l := range locked {
		if l.id == branchID.String() {
			found, now = true, l.name
		}
		if !l.isDefault {
			continue
		}
		if !branch.DefaultSource(l.source).Replaceable() {
			return false, nil
		}
		marked++
		if l.id != branchID.String() {
			was = l.name
		} else {
			guessed = !branch.DefaultSource(l.source).FromHost()
		}
	}
	if !found {
		return false, branch.ErrNotFound
	}
	if marked == 1 && was == "" {
		if !guessed || !source.FromHost() {
			return false, nil
		}
		// The same branch, now named by the code host: without this it would
		// stay a default nobody named. No default changed, so nothing goes to
		// the history.
		if _, err := tx.ExecContext(ctx, `UPDATE repository_branches SET default_source = $3, updated_at = NOW()
			WHERE id = $1 AND repository_id = $2`, branchID.String(), repositoryID.String(), string(source)); err != nil {
			return false, fmt.Errorf("record who named the default branch: %w", err)
		}
		return false, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repository_branches SET is_default = false, default_source = NULL, `+dropClaimSQL+`
		WHERE repository_id = $1 AND is_default`, repositoryID.String()); err != nil {
		return false, fmt.Errorf("unset default branch: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repository_branches SET is_default = true, default_source = $3, updated_at = NOW()
		WHERE id = $1 AND repository_id = $2`, branchID.String(), repositoryID.String(), string(source)); err != nil {
		return false, fmt.Errorf("set default branch: %w", err)
	}
	kind, name := asset.SourceKindIntegration, sourceCodeHost
	if source == branch.DefaultSourceInferred {
		kind, name = asset.SourceKindScan, "ci"
	}
	if err := recordDefaultBranchChange(ctx, tx, repositoryID, was, now, kind, name); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (r *BranchRepository) buildWhereClause(filter branch.Filter) (string, []any) {
	var conditions []string
	var args []any

	if filter.RepositoryID != nil {
		args = append(args, filter.RepositoryID.String())
		conditions = append(conditions, fmt.Sprintf("repository_id = $%d", len(args)))
	}

	if filter.Name != "" {
		args = append(args, wrapLikePattern(filter.Name))
		conditions = append(conditions, fmt.Sprintf("name ILIKE $%d", len(args)))
	}

	if filter.ExactName != "" {
		args = append(args, filter.ExactName)
		conditions = append(conditions, fmt.Sprintf("name = $%d", len(args)))
	}

	if filter.CanBeDefault {
		args = append(args, pq.Array(branch.NotABranch))
		conditions = append(conditions, fmt.Sprintf("NOT EXISTS (SELECT 1 FROM unnest($%d::text[]) p WHERE starts_with(name, p))", len(args)))
	}

	if len(filter.Types) > 0 {
		placeholders := make([]string, len(filter.Types))
		for i, t := range filter.Types {
			args = append(args, t.String())
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("branch_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	if filter.IsDefault != nil {
		args = append(args, *filter.IsDefault)
		conditions = append(conditions, fmt.Sprintf("is_default = $%d", len(args)))
	}

	if filter.ScanStatus != nil {
		// The state as it is read (branchLastScanFrom), never the stored column.
		args = append(args, filter.ScanStatus.String())
		conditions = append(conditions, fmt.Sprintf("ls_status = $%d", len(args)))
	}

	return strings.Join(conditions, " AND "), args
}

// Helper functions

func nullIntPtr(v *int) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

// branchPresenceCTE is the open findings present on the branches named $2
// and $3 of repository $1 in tenant $4: an open occurrence on the branch, or,
// for a finding with no occurrence at all (rows from before occurrences),
// findings.branch_id. It is the rule the branch counters use (migration
// branch_counts_from_occurrences), so the compare, the counters and the
// findings list filtered on a branch agree.
func branchPresenceCTE() string {
	return `
		WITH br AS (
			SELECT rb.id, rb.name
			FROM repository_branches rb
			JOIN assets a ON a.id = rb.repository_id
			WHERE rb.repository_id = $1 AND a.tenant_id = $4 AND rb.name IN ($2, $3)
		),
		on_branch AS (
			SELECT br.name AS branch, f.id, f.title, f.severity, f.file_path, f.source
			FROM br
			JOIN finding_branch_occurrences o ON o.branch_id = br.id AND o.tenant_id = $4 AND o.status = 'open'
			JOIN findings f ON f.id = o.finding_id AND f.tenant_id = $4
			WHERE ` + vulnerability.OpenStatusSQL("f.status") + `
			UNION ALL
			SELECT br.name, f.id, f.title, f.severity, f.file_path, f.source
			FROM br
			JOIN findings f ON f.branch_id = br.id AND f.tenant_id = $4
			WHERE ` + vulnerability.OpenStatusSQL("f.status") + `
			  AND NOT EXISTS (SELECT 1 FROM finding_branch_occurrences x WHERE x.finding_id = f.id)
		),
		base AS (SELECT * FROM on_branch WHERE branch = $2),
		cmp AS (SELECT * FROM on_branch WHERE branch = $3)`
}

// CompareBranches compares the open findings present on two branches of a
// repository: new (on compare, not on base), resolved (on base, not on
// compare) and common, with the new ones by severity and the 50 most severe.
func (r *BranchRepository) CompareBranches(ctx context.Context, tenantID, repositoryID shared.ID, baseBranch, compareBranch string) (*branch.BranchComparison, error) {
	query := branchPresenceCTE() + `
		SELECT
			(SELECT COUNT(*) FROM cmp WHERE cmp.id NOT IN (SELECT id FROM base)),
			(SELECT COUNT(*) FROM base WHERE base.id NOT IN (SELECT id FROM cmp)),
			(SELECT COUNT(*) FROM cmp WHERE cmp.id IN (SELECT id FROM base)),
			(SELECT COALESCE(jsonb_object_agg(s.severity, s.n), '{}'::jsonb)::text FROM (
				SELECT cmp.severity, COUNT(*) AS n FROM cmp
				WHERE cmp.id NOT IN (SELECT id FROM base) GROUP BY cmp.severity) s)
	`

	result := &branch.BranchComparison{
		BaseBranch:    baseBranch,
		CompareBranch: compareBranch,
		NewBySeverity: make(map[string]int),
	}
	args := []any{repositoryID.String(), baseBranch, compareBranch, tenantID.String()}

	var bySeverity string
	if err := r.db.QueryRowContext(ctx, query, args...).Scan(
		&result.NewFindings,
		&result.ResolvedFindings,
		&result.CommonFindings,
		&bySeverity,
	); err != nil {
		return nil, fmt.Errorf("compare branches: %w", err)
	}
	if err := json.Unmarshal([]byte(bySeverity), &result.NewBySeverity); err != nil {
		return nil, fmt.Errorf("compare branches: new by severity: %w", err)
	}

	detailQuery := branchPresenceCTE() + `
		SELECT cmp.id, cmp.title, cmp.severity, COALESCE(cmp.file_path, ''), cmp.source
		FROM cmp
		WHERE cmp.id NOT IN (SELECT id FROM base)
		ORDER BY CASE cmp.severity
			WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4
		END, cmp.id
		LIMIT 50
	`
	rows, err := r.db.QueryContext(ctx, detailQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("compare branches: new findings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result.NewItems = make([]branch.ComparisonFinding, 0)
	for rows.Next() {
		var f branch.ComparisonFinding
		if err := rows.Scan(&f.ID, shown(&f.Title), &f.Severity, &f.FilePath, &f.Source); err != nil {
			return nil, fmt.Errorf("compare branches: scan new finding: %w", err)
		}
		result.NewItems = append(result.NewItems, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("compare branches: new findings: %w", err)
	}
	return result, nil
}
