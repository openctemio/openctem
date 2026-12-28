package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// ScopeExclusionRepository implements scope.ExclusionRepository using PostgreSQL.
type ScopeExclusionRepository struct {
	db *DB
}

// NewScopeExclusionRepository creates a new ScopeExclusionRepository.
func NewScopeExclusionRepository(db *DB) *ScopeExclusionRepository {
	return &ScopeExclusionRepository{db: db}
}

const scopeExclusionSelectQuery = `
	SELECT id, tenant_id, exclusion_type, pattern, reason, COALESCE(status, 'active') AS status, expires_at,
	       approved_by, approved_at, created_by, created_at, updated_at,
	       rejected_by, rejected_at, origin,
	       path_prefix, methods, testing, testing_until, testing_changed_by, testing_changed_at, kind, row_version
	FROM scope_exclusions
`

func (r *ScopeExclusionRepository) scanExclusion(row interface{ Scan(...any) error }) (*scope.Exclusion, error) {
	var (
		id            string
		tenantID      string
		exclusionType string
		pattern       string
		reason        string
		status        string
		expiresAt     sql.NullTime
		approvedBy    sql.NullString
		approvedAt    sql.NullTime
		createdBy     sql.NullString
		createdAt     sql.NullTime
		updatedAt     sql.NullTime
		rejectedBy    sql.NullString
		rejectedAt    sql.NullTime
		pathPrefix    sql.NullString
		methods       pq.StringArray
		testing       string
		testingUntil  sql.NullTime
		testingBy     sql.NullString
		testingAt     sql.NullTime
		origin        string
		kind          string
		rowVersion    int64
	)

	err := scanNullAsZero(row,
		&id, &tenantID, &exclusionType, &pattern, &reason, &status, &expiresAt,
		&approvedBy, &approvedAt, &createdBy, &createdAt, &updatedAt,
		&rejectedBy, &rejectedAt, &origin,
		&pathPrefix, &methods, &testing, &testingUntil, &testingBy, &testingAt, &kind, &rowVersion,
	)
	if err != nil {
		return nil, err
	}

	eid, _ := shared.IDFromString(id)
	tntID, _ := shared.IDFromString(tenantID)

	var expAt *time.Time
	if expiresAt.Valid {
		expAt = &expiresAt.Time
	}

	var appAt *time.Time
	if approvedAt.Valid {
		appAt = &approvedAt.Time
	}

	e := scope.ReconstituteExclusion(
		eid,
		tntID,
		scope.ExclusionType(exclusionType),
		pattern,
		reason,
		scope.Status(status),
		expAt,
		approvedBy.String,
		appAt,
		createdBy.String,
		createdAt.Time,
		updatedAt.Time,
	)
	if rejectedBy.Valid || rejectedAt.Valid {
		var rejAt *time.Time
		if rejectedAt.Valid {
			rejAt = &rejectedAt.Time
		}
		e.SetRejection(rejectedBy.String, rejAt)
	}
	if pathPrefix.Valid {
		web := &scope.WebRule{PathPrefix: pathPrefix.String, Methods: []string(methods),
			Testing: scope.Testing(testing), TestingChangedBy: testingBy.String}
		if testingUntil.Valid {
			t := testingUntil.Time
			web.TestingUntil = &t
		}
		if testingAt.Valid {
			t := testingAt.Time
			web.TestingChangedAt = &t
		}
		e.SetWeb(web)
	}
	e.SetOrigin(scope.Origin(origin))
	e.SetKind(scope.ExclusionKind(kind))
	e.MarkStored(rowVersion)
	return e, nil
}

// SetTesting records a path exclusion's testing mode, who set it and when.
// Tenant-scoped; only a `path` exclusion has one.
func (r *ScopeExclusionRepository) SetTesting(ctx context.Context, tenantID, id shared.ID, rule *scope.WebRule) error {
	res, err := r.db.ExecContext(ctx, `UPDATE scope_exclusions
		SET testing = $3, testing_until = $4, testing_changed_by = $5, testing_changed_at = $6, updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2 AND exclusion_type = 'path'`,
		tenantID.String(), id.String(), string(rule.Testing), nullTime(rule.TestingUntil),
		nullString(rule.TestingChangedBy), nullTime(rule.TestingChangedAt))
	if err != nil {
		return fmt.Errorf("failed to set exclusion testing: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return scope.ErrExclusionNotFound
	}
	return nil
}

// Create persists a new scope exclusion.
func (r *ScopeExclusionRepository) Create(ctx context.Context, exclusion *scope.Exclusion) error {
	return insertScopeExclusion(ctx, r.db, exclusion)
}

// insertScopeExclusion writes one scope exclusion through exec (the pool or
// a transaction: the provider addresses move writes exclusions and entries
// in one transaction).
func insertScopeExclusion(ctx context.Context, exec sqlExecer, exclusion *scope.Exclusion) error {
	query := `
		INSERT INTO scope_exclusions (
			id, tenant_id, exclusion_type, pattern, reason, status, expires_at,
			approved_by, approved_at, created_by, created_at, updated_at,
			rejected_by, rejected_at, origin, path_prefix, methods, kind
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
	`
	var pathPrefix sql.NullString
	methods := []string{}
	if web := exclusion.Web(); web != nil {
		pathPrefix = sql.NullString{String: web.PathPrefix, Valid: true}
		if web.Methods != nil {
			methods = web.Methods
		}
	}

	_, err := exec.ExecContext(ctx, query,
		exclusion.ID().String(),
		exclusion.TenantID().String(),
		exclusion.ExclusionType().String(),
		exclusion.Pattern(),
		exclusion.Reason(),
		exclusion.Status().String(),
		nullTime(exclusion.ExpiresAt()),
		nullString(exclusion.ApprovedBy()),
		nullTime(exclusion.ApprovedAt()),
		nullString(exclusion.CreatedBy()),
		exclusion.CreatedAt(),
		exclusion.UpdatedAt(),
		nullString(exclusion.RejectedBy()),
		nullTime(exclusion.RejectedAt()),
		string(exclusion.Origin()),
		pathPrefix,
		pq.Array(methods),
		exclusion.Kind().String(),
	)

	if err != nil {
		if isUniqueViolation(err) {
			return scope.ErrExclusionAlreadyExists
		}
		return fmt.Errorf("failed to create scope exclusion: %w", err)
	}

	exclusion.MarkStored(scope.NewRowVersion)
	return nil
}

// GetByID retrieves a scope exclusion by its tenant ID and ID.
func (r *ScopeExclusionRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*scope.Exclusion, error) {
	query := scopeExclusionSelectQuery + " WHERE tenant_id = $1 AND id = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())

	exclusion, err := r.scanExclusion(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, scope.ErrExclusionNotFound
		}
		return nil, fmt.Errorf("failed to get scope exclusion: %w", err)
	}

	return exclusion, nil
}

// Update updates an existing scope exclusion.
func (r *ScopeExclusionRepository) Update(ctx context.Context, exclusion *scope.Exclusion) error {
	query := `
		UPDATE scope_exclusions SET
			reason = $2,
			status = $3,
			expires_at = $4,
			approved_by = $5,
			approved_at = $6,
			updated_at = $7,
			rejected_by = $9,
			rejected_at = $10,
			kind = $11,
			row_version = row_version + 1
		WHERE id = $1 AND tenant_id = $8 AND row_version = $12
		RETURNING row_version
	`

	var version int64
	err := r.db.QueryRowContext(ctx, query,
		exclusion.ID().String(),
		exclusion.Reason(),
		exclusion.Status().String(),
		nullTime(exclusion.ExpiresAt()),
		nullString(exclusion.ApprovedBy()),
		nullTime(exclusion.ApprovedAt()),
		exclusion.UpdatedAt(),
		exclusion.TenantID().String(),
		nullString(exclusion.RejectedBy()),
		nullTime(exclusion.RejectedAt()),
		exclusion.Kind().String(),
		exclusion.RowVersion(),
	).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return r.changedOrGone(ctx, exclusion)
	}
	if err != nil {
		return fmt.Errorf("failed to update scope exclusion: %w", err)
	}
	exclusion.MarkStored(version)
	return nil
}

// Delete removes a scope exclusion by its tenant ID and ID.
func (r *ScopeExclusionRepository) Delete(ctx context.Context, exclusion *scope.Exclusion) error {
	query := "DELETE FROM scope_exclusions WHERE tenant_id = $1 AND id = $2 AND row_version = $3"
	result, err := r.db.ExecContext(ctx, query, exclusion.TenantID().String(), exclusion.ID().String(), exclusion.RowVersion())
	if err != nil {
		return fmt.Errorf("failed to delete scope exclusion: %w", err)
	}

	rows, rowErr := result.RowsAffected()
	if rowErr != nil {
		return fmt.Errorf("rows affected: %w", rowErr)
	}
	if rows == 0 {
		return r.changedOrGone(ctx, exclusion)
	}

	return nil
}

// exclusionCoversSQL is "the exclusion covers the asset with this host,
// address and lower-case name" (placeholders for exclusionSearchArgs), so a
// search for an asset finds the entry that excludes it.
func exclusionCoversSQL(host, ip, name string) string {
	return `(exclusion_type NOT IN ('finding_type', 'scanner', 'path') AND ` +
		assetlist.ScopePatternMatchSQL("exclusion_type", "pattern", host+"::text", ip+"::inet", name+"::text") + `)`
}

// exclusionSearchArgs are the host, the address (nil when the host is a name)
// and the lower-case name of the asset a search text names. They are read here
// and not in SQL: the planner folds a cast of a constant to an address before
// the check that guards it.
func exclusionSearchArgs(search string) []any {
	host := asset.HostOf(search)
	var ip any
	if addr, err := netip.ParseAddr(host); err == nil {
		ip = addr.WithZone("").String()
	}
	return []any{host, ip, strings.ToLower(strings.TrimSpace(search))}
}

// exclusionOrder is the ORDER BY of each scope.ExclusionSort; the id makes
// paging stable.
var exclusionOrder = map[scope.ExclusionSort]string{
	"":                             "created_at DESC, id",
	scope.ExclusionSortNewest:      "created_at DESC, id",
	scope.ExclusionSortOldest:      "created_at, id",
	scope.ExclusionSortEndsFirst:   "expires_at NULLS LAST, id",
	scope.ExclusionSortEndsLast:    "expires_at DESC NULLS LAST, id",
	scope.ExclusionSortPattern:     "lower(pattern), id",
	scope.ExclusionSortPatternDesc: "lower(pattern) DESC, id",
}

// exclusionListConditions adds the filters by reason, end and id.
func exclusionListConditions(filter scope.ExclusionFilter, conditions []string, args []any) ([]string, []any) {
	if len(filter.Kinds) > 0 {
		kinds := make([]string, len(filter.Kinds))
		for i, k := range filter.Kinds {
			kinds[i] = string(k)
		}
		args = append(args, pq.StringArray(kinds))
		conditions = append(conditions, fmt.Sprintf("kind = ANY($%d)", len(args)))
	}
	if filter.EndsBy != nil {
		args = append(args, *filter.EndsBy)
		conditions = append(conditions, fmt.Sprintf("expires_at > now() AND expires_at <= $%d", len(args)))
	}
	if filter.IDs != nil {
		args = append(args, pq.StringArray(filter.IDs))
		conditions = append(conditions, fmt.Sprintf("id = ANY($%d::uuid[])", len(args)))
	}
	return conditions, args
}

// List retrieves scope exclusions with filtering and pagination.
func (r *ScopeExclusionRepository) List(ctx context.Context, filter scope.ExclusionFilter, page pagination.Pagination) (pagination.Result[*scope.Exclusion], error) {
	var conditions []string
	var args []any
	argNum := 1

	if filter.TenantID != nil {
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", argNum))
		args = append(args, *filter.TenantID)
		argNum++
	}

	if len(filter.ExclusionTypes) > 0 {
		types := make([]string, len(filter.ExclusionTypes))
		for i, t := range filter.ExclusionTypes {
			types[i] = t.String()
		}
		conditions = append(conditions, fmt.Sprintf("exclusion_type = ANY($%d)", argNum))
		args = append(args, pq.StringArray(types))
		argNum++
	}

	if len(filter.Statuses) > 0 {
		statuses := make([]string, len(filter.Statuses))
		for i, s := range filter.Statuses {
			statuses[i] = s.String()
		}
		conditions = append(conditions, fmt.Sprintf("status = ANY($%d)", argNum))
		args = append(args, pq.StringArray(statuses))
		argNum++
	}

	if filter.IsApproved != nil {
		if *filter.IsApproved {
			conditions = append(conditions, "approved_by IS NOT NULL")
		} else {
			conditions = append(conditions, "approved_by IS NULL")
		}
	}

	if filter.Search != nil && *filter.Search != "" {
		conditions = append(conditions, fmt.Sprintf("(pattern ILIKE $%d OR reason ILIKE $%d OR %s)", argNum, argNum,
			exclusionCoversSQL(fmt.Sprintf("$%d", argNum+1), fmt.Sprintf("$%d", argNum+2), fmt.Sprintf("$%d", argNum+3))))
		args = append(args, wrapLikePattern(*filter.Search))
		args = append(args, exclusionSearchArgs(*filter.Search)...)
	}
	conditions, args = exclusionListConditions(filter, conditions, args)
	argNum = len(args) + 1

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = " WHERE " + strings.Join(conditions, " AND ")
	}

	// Count total
	countQuery := "SELECT COUNT(*) FROM scope_exclusions" + whereClause //nolint:gosec // G202: fixed conditions with numbered placeholders
	var total int64
	if err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total); err != nil {
		return pagination.Result[*scope.Exclusion]{}, fmt.Errorf("failed to count scope exclusions: %w", err)
	}

	// Query with pagination
	query := scopeExclusionSelectQuery + whereClause + " ORDER BY " + exclusionOrder[filter.Sort] +
		fmt.Sprintf(" LIMIT $%d OFFSET $%d", argNum, argNum+1)
	args = append(args, page.Limit(), page.Offset())

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return pagination.Result[*scope.Exclusion]{}, fmt.Errorf("failed to list scope exclusions: %w", err)
	}
	defer rows.Close()

	var exclusions []*scope.Exclusion
	for rows.Next() {
		exclusion, err := r.scanExclusion(rows)
		if err != nil {
			return pagination.Result[*scope.Exclusion]{}, fmt.Errorf("failed to scan scope exclusion: %w", err)
		}
		exclusions = append(exclusions, exclusion)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*scope.Exclusion]{}, fmt.Errorf("iterate scope exclusions: %w", err)
	}

	return pagination.NewResult(exclusions, total, page), nil
}

// ListActive retrieves the scope exclusions in effect for a tenant: approved,
// active and unexpired. Pending and rejected exclusions are never returned —
// this is the single read every exclusion consumer (scan target filtering,
// scope checks, coverage) goes through.
func (r *ScopeExclusionRepository) ListActive(ctx context.Context, tenantID shared.ID) ([]*scope.Exclusion, error) {
	query := scopeExclusionSelectQuery + `
		WHERE tenant_id = $1
		-- an exclusion whose status was lost keeps protecting its target
		AND COALESCE(status, 'active') = 'active'
		AND approved_at IS NOT NULL
		AND (expires_at IS NULL OR expires_at > NOW())
		ORDER BY created_at DESC`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to list active scope exclusions: %w", err)
	}
	defer rows.Close()

	var exclusions []*scope.Exclusion
	for rows.Next() {
		exclusion, err := r.scanExclusion(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan scope exclusion: %w", err)
		}
		exclusions = append(exclusions, exclusion)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate active scope exclusions: %w", err)
	}

	return exclusions, nil
}

// Count returns the total number of scope exclusions matching the filter.
func (r *ScopeExclusionRepository) Count(ctx context.Context, filter scope.ExclusionFilter) (int64, error) {
	var conditions []string
	var args []any

	if filter.TenantID != nil {
		args = append(args, *filter.TenantID)
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", len(args)))
	}

	if len(filter.Statuses) > 0 {
		statuses := make([]string, len(filter.Statuses))
		for i, s := range filter.Statuses {
			statuses[i] = s.String()
		}
		args = append(args, pq.StringArray(statuses))
		conditions = append(conditions, fmt.Sprintf("status = ANY($%d)", len(args)))
	}
	conditions, args = exclusionListConditions(filter, conditions, args)

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = " WHERE " + strings.Join(conditions, " AND ")
	}

	query := "SELECT COUNT(*) FROM scope_exclusions" + whereClause
	var count int64
	if err := r.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("failed to count scope exclusions: %w", err)
	}

	return count, nil
}

// CountByStatus counts the tenant's exclusions per stored status
// (scope.ExclusionRepository).
func (r *ScopeExclusionRepository) CountByStatus(ctx context.Context, filter scope.ExclusionFilter) (map[scope.Status]int64, error) {
	if filter.TenantID == nil {
		return nil, fmt.Errorf("%w: tenant required", shared.ErrValidation)
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT COALESCE(status, 'active'), COUNT(*) FROM scope_exclusions WHERE tenant_id = $1 GROUP BY 1`, *filter.TenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to count scope exclusions by status: %w", err)
	}
	return scanStatusCounts(rows)
}

// ExpireOld marks expired exclusions as expired.
func (r *ScopeExclusionRepository) ExpireOld(ctx context.Context) error {
	query := `
		UPDATE scope_exclusions
		SET status = 'expired', updated_at = NOW()
		WHERE status = 'active'
		AND expires_at IS NOT NULL
		AND expires_at < NOW()
	`
	_, err := r.db.ExecContext(ctx, query)
	if err != nil {
		return fmt.Errorf("failed to expire old exclusions: %w", err)
	}
	return nil
}

// FindByPattern returns the tenant's exclusion with this type and pattern
// (an active exclusion past its expiry reads as expired), or nil.
func (r *ScopeExclusionRepository) FindByPattern(ctx context.Context, tenantID shared.ID, exclusionType scope.ExclusionType, pattern string) (*scope.Existing, error) {
	query := `SELECT id, CASE WHEN status = 'active' AND expires_at IS NOT NULL AND expires_at <= NOW() THEN 'expired' ELSE status END, NULL
		FROM scope_exclusions
		WHERE tenant_id = $1 AND exclusion_type = $2 AND pattern = $3`
	return findExisting(r.db.QueryRowContext(ctx, query, tenantID.String(), exclusionType.String(), pattern))
}

func (r *ScopeExclusionRepository) changedOrGone(ctx context.Context, e *scope.Exclusion) error {
	return changedOrGone(ctx, r.db, `SELECT EXISTS (SELECT 1 FROM scope_exclusions WHERE tenant_id = $1 AND id = $2)`,
		e.TenantID(), e.ID(), scope.ErrExclusionNotFound)
}

// changedOrGone tells a scope row somebody else changed from one that is not
// there. exists asks for the row by organization and id.
func changedOrGone(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, exists string, tenantID, id shared.ID, gone error) error {
	var there bool
	if err := q.QueryRowContext(ctx, exists, tenantID.String(), id.String()).Scan(&there); err != nil {
		return fmt.Errorf("read scope row: %w", err)
	}
	if !there {
		return gone
	}
	return scope.ErrEntryChanged
}
