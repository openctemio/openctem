package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// IntegrationRepository implements integration.Repository using PostgreSQL.
type IntegrationRepository struct {
	db *DB
}

// NewIntegrationRepository creates a new IntegrationRepository.
func NewIntegrationRepository(db *DB) *IntegrationRepository {
	return &IntegrationRepository{db: db}
}

// Ensure IntegrationRepository implements integration.Repository
var _ integration.Repository = (*IntegrationRepository)(nil)

// Create creates a new integration.
func (r *IntegrationRepository) Create(ctx context.Context, i *integration.Integration) error {
	return r.createWithExecutor(ctx, r.db, i)
}

// CreateInTx creates a new integration within an existing transaction.
func (r *IntegrationRepository) CreateInTx(ctx context.Context, tx *sql.Tx, i *integration.Integration) error {
	return r.createWithExecutor(ctx, tx, i)
}

func (r *IntegrationRepository) createWithExecutor(ctx context.Context, exec executor, i *integration.Integration) error {
	config, err := json.Marshal(i.Config())
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	metadata, err := json.Marshal(i.Metadata())
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	stats, err := json.Marshal(i.Stats())
	if err != nil {
		return fmt.Errorf("marshal stats: %w", err)
	}

	query := `
		INSERT INTO integrations (
			id, tenant_id, name, description, category, provider,
			status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $22, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $23
		)
	`

	var createdBy *string
	if i.CreatedBy() != nil {
		s := i.CreatedBy().String()
		createdBy = &s
	}

	_, err = exec.ExecContext(ctx, query,
		i.ID().String(),
		i.TenantID().String(),
		i.Name(),
		i.Description(),
		i.Category().String(),
		i.Provider().String(),
		i.Status().String(),
		i.StatusMessage(),
		i.AuthType().String(),
		i.BaseURL(),
		i.CredentialsEncrypted(),
		i.LastSyncAt(),
		i.NextSyncAt(),
		i.SyncIntervalMinutes(),
		i.SyncError(),
		config,
		metadata,
		stats,
		i.CreatedAt(),
		i.UpdatedAt(),
		createdBy,
		i.StatusCode(),
		i.ScopeHeldAt(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return integration.ErrIntegrationNameExists
		}
		return fmt.Errorf("create integration: %w", err)
	}

	return nil
}

// GetByID retrieves an integration by ID.
func (r *IntegrationRepository) GetByID(ctx context.Context, id integration.ID) (*integration.Integration, error) {
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE id = $1
	`

	row := r.db.QueryRowContext(ctx, query, id.String())
	return r.scanIntegration(row)
}

// GetByTenantAndName retrieves an integration by tenant ID and name.
func (r *IntegrationRepository) GetByTenantAndName(ctx context.Context, tenantID integration.ID, name string) (*integration.Integration, error) {
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE tenant_id = $1 AND name = $2
	`

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), name)
	return r.scanIntegration(row)
}

// GetByTenantAndID fetches an integration scoped to a tenant. Returns
// ErrIntegrationNotFound if it does not exist or belongs to another tenant —
// the tenant predicate is enforced in SQL, so there is no fetch-then-check
// window for a caller to forget.
func (r *IntegrationRepository) GetByTenantAndID(ctx context.Context, tenantID integration.ID, id integration.ID) (*integration.Integration, error) {
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE tenant_id = $1 AND id = $2
	`

	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())
	return r.scanIntegration(row)
}

// Update updates an existing integration.
func (r *IntegrationRepository) Update(ctx context.Context, i *integration.Integration) error {
	config, err := json.Marshal(i.Config())
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	metadata, err := json.Marshal(i.Metadata())
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}

	stats, err := json.Marshal(i.Stats())
	if err != nil {
		return fmt.Errorf("marshal stats: %w", err)
	}

	query := `
		UPDATE integrations SET
			name = $2,
			description = $3,
			status = $4,
			status_message = $5,
			base_url = $6,
			credentials_encrypted = $7,
			last_sync_at = $8,
			next_sync_at = $9,
			sync_interval_minutes = $10,
			sync_error = $11,
			config = $12,
			metadata = $13,
			stats = $14,
			updated_at = $15,
			status_code = $17
		WHERE id = $1 AND tenant_id = $16
	`

	result, err := r.db.ExecContext(ctx, query,
		i.ID().String(),
		i.Name(),
		i.Description(),
		i.Status().String(),
		i.StatusMessage(),
		i.BaseURL(),
		i.CredentialsEncrypted(),
		i.LastSyncAt(),
		i.NextSyncAt(),
		i.SyncIntervalMinutes(),
		i.SyncError(),
		config,
		metadata,
		stats,
		i.UpdatedAt(),
		i.TenantID().String(),
		i.StatusCode(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return integration.ErrIntegrationNameExists
		}
		return fmt.Errorf("update integration: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return integration.ErrIntegrationNotFound
	}

	return nil
}

// Delete deletes an integration of the tenant by ID; another tenant's
// integration is not found.
//
// An integration that owns tracker issue links (ticket_links, any state) is
// not deleted: the links would go with it (the foreign key cascades) and with
// them every issue key, last status and tracker assignee; the caller gets an
// *integration.TicketLinksError instead.
//
// The row is locked first (FOR UPDATE), then the links are counted, then the
// row is deleted, in one transaction. A new link takes a key-share lock on
// the integration row through its foreign key, so it waits for the lock and,
// once the delete commits, fails; a link committed before the lock is
// counted. One statement alone would not do: its snapshot cannot see a link
// committed while it runs, and the cascade would remove that link.
func (r *IntegrationRepository) Delete(ctx context.Context, tenantID, id integration.ID) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var locked string
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM integrations WHERE id = $1 AND tenant_id = $2 FOR UPDATE`,
		id.String(), tenantID.String()).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return integration.ErrIntegrationNotFound
	}
	if err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	var links int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*)::int FROM ticket_links WHERE tenant_id = $2 AND integration_id = $1`,
		id.String(), tenantID.String()).Scan(&links); err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	if links > 0 {
		return &integration.TicketLinksError{Links: links}
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM integrations WHERE id = $1 AND tenant_id = $2`,
		id.String(), tenantID.String()); err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("delete integration: %w", err)
	}
	return nil
}

// List lists integrations with filtering and pagination.
func (r *IntegrationRepository) List(ctx context.Context, filter integration.Filter) (integration.ListResult, error) {
	result := integration.ListResult{
		Data:    make([]*integration.Integration, 0),
		Page:    filter.Page,
		PerPage: filter.PerPage,
	}

	if filter.Page < 1 {
		filter.Page = 1
	}
	if filter.PerPage < 1 {
		filter.PerPage = 20
	}

	// Build query
	conditions := make([]string, 0)
	args := make([]any, 0)
	argIdx := 1

	if filter.TenantID != nil {
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", argIdx))
		args = append(args, filter.TenantID.String())
		argIdx++
	}

	if filter.Category != nil {
		conditions = append(conditions, fmt.Sprintf("category = $%d", argIdx))
		args = append(args, filter.Category.String())
		argIdx++
	}

	if filter.Provider != nil {
		conditions = append(conditions, fmt.Sprintf("provider = $%d", argIdx))
		args = append(args, filter.Provider.String())
		argIdx++
	}

	if filter.Status != nil {
		conditions = append(conditions, fmt.Sprintf("status = $%d", argIdx))
		args = append(args, filter.Status.String())
		argIdx++
	}

	if filter.Search != "" {
		conditions = append(conditions, fmt.Sprintf("(name ILIKE $%d OR description ILIKE $%d)", argIdx, argIdx))
		args = append(args, wrapLikePattern(filter.Search))
		// argIdx not incremented — no further conditions
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	// Get total count
	countQuery := "SELECT COUNT(*) FROM integrations " + whereClause
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&result.Total)
	if err != nil {
		return result, fmt.Errorf("count integrations: %w", err)
	}

	// Calculate pagination
	result.TotalPages = int((result.Total + int64(filter.PerPage) - 1) / int64(filter.PerPage))

	// Build order clause
	orderBy := sortFieldCreatedAt + " " + sortOrderDESC
	if filter.SortBy != "" {
		validSortFields := map[string]bool{
			sortFieldName:      true,
			"category":         true,
			"provider":         true,
			"status":           true,
			sortFieldCreatedAt: true,
			"updated_at":       true,
		}
		if validSortFields[filter.SortBy] {
			order := sortOrderASC
			if filter.SortOrder == sortOrderDescLower {
				order = sortOrderDESC
			}
			orderBy = filter.SortBy + " " + order
		}
	}

	// Get data with pagination
	offset := (filter.Page - 1) * filter.PerPage
	args = append(args, filter.PerPage, offset)

	query := fmt.Sprintf(`
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		%s
		ORDER BY %s
		LIMIT $%d OFFSET $%d
	`, whereClause, orderBy, argIdx, argIdx+1)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return result, fmt.Errorf("list integrations: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		intg, err := r.scanIntegrationRow(rows)
		if err != nil {
			return result, err
		}
		result.Data = append(result.Data, intg)
	}

	if err := rows.Err(); err != nil {
		return result, fmt.Errorf("iterate rows: %w", err)
	}

	return result, nil
}

// Count returns the total number of integrations matching the filter.
func (r *IntegrationRepository) Count(ctx context.Context, filter integration.Filter) (int64, error) {
	conditions := make([]string, 0)
	args := make([]any, 0)
	argIdx := 1

	if filter.TenantID != nil {
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", argIdx))
		args = append(args, filter.TenantID.String())
		argIdx++
	}

	if filter.Category != nil {
		conditions = append(conditions, fmt.Sprintf("category = $%d", argIdx))
		args = append(args, filter.Category.String())
		argIdx++
	}

	if filter.Provider != nil {
		conditions = append(conditions, fmt.Sprintf("provider = $%d", argIdx))
		args = append(args, filter.Provider.String())
		argIdx++
	}

	if filter.Status != nil {
		conditions = append(conditions, fmt.Sprintf("status = $%d", argIdx))
		args = append(args, filter.Status.String())
		// argIdx not incremented — no further conditions
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	query := "SELECT COUNT(*) FROM integrations " + whereClause

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("count integrations: %w", err)
	}

	return count, nil
}

// ListByTenant lists all integrations for a tenant.
func (r *IntegrationRepository) ListByTenant(ctx context.Context, tenantID integration.ID) ([]*integration.Integration, error) {
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE tenant_id = $1
		ORDER BY created_at DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list integrations by tenant: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make([]*integration.Integration, 0)
	for rows.Next() {
		intg, err := r.scanIntegrationRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, intg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}

	return result, nil
}

// ListByCategory lists integrations by category.
func (r *IntegrationRepository) ListByCategory(ctx context.Context, tenantID integration.ID, category integration.Category) ([]*integration.Integration, error) {
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE tenant_id = $1 AND category = $2
		ORDER BY created_at DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), category.String())
	if err != nil {
		return nil, fmt.Errorf("list integrations by category: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make([]*integration.Integration, 0)
	for rows.Next() {
		intg, err := r.scanIntegrationRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, intg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}

	return result, nil
}

// ListByProvider lists integrations by provider.
func (r *IntegrationRepository) ListByProvider(ctx context.Context, tenantID integration.ID, provider integration.Provider) ([]*integration.Integration, error) {
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE tenant_id = $1 AND provider = $2
		ORDER BY created_at DESC
	`

	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), provider.String())
	if err != nil {
		return nil, fmt.Errorf("list integrations by provider: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make([]*integration.Integration, 0)
	for rows.Next() {
		intg, err := r.scanIntegrationRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, intg)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}

	return result, nil
}

// ListDueForSync returns connected integrations of a provider that are due for a
// scheduled sync (next_sync_at is null or in the past), across ALL tenants, up
// to limit, oldest-due first. Cross-tenant by design — the scheduler runs
// per-tenant sync under each integration's own tenant. Kept off the domain
// Repository interface (narrow, scheduler-only).
func (r *IntegrationRepository) ListDueForSync(ctx context.Context, provider integration.Provider, now time.Time, limit int) ([]*integration.Integration, error) {
	if limit <= 0 {
		limit = 50
	}
	query := `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE provider = $1
		  AND status = 'connected'
		  AND sync_interval_minutes > 0
		  AND (next_sync_at IS NULL OR next_sync_at <= $2)
		  AND ` + organizationActiveSQL("integrations.tenant_id") + `
		ORDER BY next_sync_at ASC NULLS FIRST
		LIMIT $3
	`
	rows, err := r.db.QueryContext(ctx, query, provider.String(), now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list integrations due for sync: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := make([]*integration.Integration, 0)
	for rows.Next() {
		intg, err := r.scanIntegrationRow(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, intg)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}
	return result, nil
}

// ListConnectionRetries returns the Jira connections of every organization
// whose next test is due: not usable, but with a time for another test, which
// only a test without an answer sets.
func (r *IntegrationRepository) ListConnectionRetries(ctx context.Context, now time.Time, limit int) ([]*integration.Integration, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, tenant_id, name, description, category, provider,
			   status, status_message, status_code, auth_type, base_url, credentials_encrypted,
			   last_sync_at, next_sync_at, sync_interval_minutes, sync_error,
			   config, metadata, stats, created_at, updated_at, created_by, scope_held_at
		FROM integrations
		WHERE provider = 'jira' AND status IN ('pending', 'error') AND next_sync_at <= $1
		  AND `+organizationActiveSQL("integrations.tenant_id")+`
		ORDER BY next_sync_at
		LIMIT $2`, now.UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list connection retries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*integration.Integration
	for rows.Next() {
		i, err := r.scanIntegrationRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list connection retries: %w", err)
	}
	return out, nil
}

// RecordConnectionCheck stores the outcome of a connection test that ran in
// the background, and nothing else of the row. It stores nothing (false) when
// the row no longer holds the claim of this test: a new login was saved (the
// account may be in the config alone) or another replica took the test over.
func (r *IntegrationRepository) RecordConnectionCheck(ctx context.Context, i *integration.Integration, claimed time.Time, retries int) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE integrations SET status = $3, status_code = $4, status_message = $5, sync_error = $6,
			last_sync_at = $7, next_sync_at = $8, updated_at = now(),
			metadata = CASE WHEN $9::int = 0 THEN metadata - 'connection_retries'
				ELSE COALESCE(metadata, '{}'::jsonb) || jsonb_build_object('connection_retries', $9::int) END
		WHERE tenant_id = $1 AND id = $2 AND status IN ('pending', 'error')
		  AND next_sync_at = $12::timestamptz
		  AND COALESCE(credentials_encrypted, '') = $10 AND COALESCE(base_url, '') = $11`,
		i.TenantID().String(), i.ID().String(), i.Status().String(), i.StatusCode(), i.StatusMessage(), i.SyncError(),
		i.LastSyncAt(), i.NextSyncAt(), retries, i.CredentialsEncrypted(), i.BaseURL(), claimed.UTC())
	if err != nil {
		return false, fmt.Errorf("record connection check: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("record connection check: %w", err)
	}
	return n == 1, nil
}

// ClaimSyncDue moves an integration's next_sync_at from expected (the value
// the caller read; nil = NULL) to next, only if it still holds expected.
// It reports whether this caller won: two API replicas reading the same due
// integration both try, exactly one moves it and queues the sync
// (docs/rfcs/RFC-047-tenable-sc-sensor-connector.md §10). Tenant-scoped.
func (r *IntegrationRepository) ClaimSyncDue(ctx context.Context, tenantID, id shared.ID, expected *time.Time, next time.Time) (bool, error) {
	var exp any
	if expected != nil {
		exp = expected.UTC()
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE integrations SET next_sync_at = $4, updated_at = NOW()
		WHERE tenant_id = $1 AND id = $2 AND next_sync_at IS NOT DISTINCT FROM $3::timestamptz`,
		tenantID.String(), id.String(), exp, next.UTC())
	if err != nil {
		return false, fmt.Errorf("claim integration sync: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("claim integration sync: %w", err)
	}
	return n == 1, nil
}

// scanIntegration scans a single row into an Integration.
func (r *IntegrationRepository) scanIntegration(row *sql.Row) (*integration.Integration, error) {
	var (
		id                   string
		tenantID             string
		name                 string
		description          sql.NullString
		category             string
		provider             string
		status               string
		statusMessage        sql.NullString
		statusCode           sql.NullString
		authType             string
		baseURL              sql.NullString
		credentialsEncrypted sql.NullString
		lastSyncAt           sql.NullTime
		nextSyncAt           sql.NullTime
		syncIntervalMinutes  int
		syncError            sql.NullString
		configJSON           []byte
		metadataJSON         []byte
		statsJSON            []byte
		createdAt            time.Time
		updatedAt            time.Time
		createdBy            sql.NullString
		scopeHeldAt          sql.NullTime
	)

	err := scanNullAsZero(row,
		&id, &tenantID, &name, &description, &category, &provider,
		&status, &statusMessage, &statusCode, &authType, &baseURL, &credentialsEncrypted,
		&lastSyncAt, &nextSyncAt, &syncIntervalMinutes, &syncError,
		&configJSON, &metadataJSON, &statsJSON, &createdAt, &updatedAt, &createdBy, &scopeHeldAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, integration.ErrIntegrationNotFound
		}
		return nil, fmt.Errorf("scan integration: %w", err)
	}

	return r.reconstructIntegration(
		id, tenantID, name, description.String, category, provider,
		status, statusMessage.String, statusCode.String, authType, baseURL.String, credentialsEncrypted.String,
		lastSyncAt, nextSyncAt, syncIntervalMinutes, syncError.String,
		configJSON, metadataJSON, statsJSON, createdAt, updatedAt, createdBy, scopeHeldAt,
	)
}

// scanIntegrationRow scans a row from sql.Rows into an Integration.
func (r *IntegrationRepository) scanIntegrationRow(rows *sql.Rows) (*integration.Integration, error) {
	var (
		id                   string
		tenantID             string
		name                 string
		description          sql.NullString
		category             string
		provider             string
		status               string
		statusMessage        sql.NullString
		statusCode           sql.NullString
		authType             string
		baseURL              sql.NullString
		credentialsEncrypted sql.NullString
		lastSyncAt           sql.NullTime
		nextSyncAt           sql.NullTime
		syncIntervalMinutes  int
		syncError            sql.NullString
		configJSON           []byte
		metadataJSON         []byte
		statsJSON            []byte
		createdAt            time.Time
		updatedAt            time.Time
		createdBy            sql.NullString
		scopeHeldAt          sql.NullTime
	)

	err := scanNullAsZero(rows,
		&id, &tenantID, &name, &description, &category, &provider,
		&status, &statusMessage, &statusCode, &authType, &baseURL, &credentialsEncrypted,
		&lastSyncAt, &nextSyncAt, &syncIntervalMinutes, &syncError,
		&configJSON, &metadataJSON, &statsJSON, &createdAt, &updatedAt, &createdBy, &scopeHeldAt,
	)
	if err != nil {
		return nil, fmt.Errorf("scan integration row: %w", err)
	}

	return r.reconstructIntegration(
		id, tenantID, name, description.String, category, provider,
		status, statusMessage.String, statusCode.String, authType, baseURL.String, credentialsEncrypted.String,
		lastSyncAt, nextSyncAt, syncIntervalMinutes, syncError.String,
		configJSON, metadataJSON, statsJSON, createdAt, updatedAt, createdBy, scopeHeldAt,
	)
}

// reconstructIntegration reconstructs an Integration from scanned values.
func (r *IntegrationRepository) reconstructIntegration(
	id, tenantID, name, description, category, provider string,
	status, statusMessage, statusCode, authType, baseURL, credentialsEncrypted string,
	lastSyncAt, nextSyncAt sql.NullTime, syncIntervalMinutes int, syncError string,
	configJSON, metadataJSON, statsJSON []byte,
	createdAt, updatedAt time.Time, createdBy sql.NullString, scopeHeldAt sql.NullTime,
) (*integration.Integration, error) {
	var config map[string]any
	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &config); err != nil {
			return nil, fmt.Errorf("unmarshal config: %w", err)
		}
	}

	var metadata map[string]any
	if len(metadataJSON) > 0 {
		if err := json.Unmarshal(metadataJSON, &metadata); err != nil {
			return nil, fmt.Errorf("unmarshal metadata: %w", err)
		}
	}

	var stats integration.Stats
	if len(statsJSON) > 0 {
		if err := json.Unmarshal(statsJSON, &stats); err != nil {
			return nil, fmt.Errorf("unmarshal stats: %w", err)
		}
	}

	var lastSync *time.Time
	if lastSyncAt.Valid {
		lastSync = &lastSyncAt.Time
	}

	var nextSync *time.Time
	if nextSyncAt.Valid {
		nextSync = &nextSyncAt.Time
	}

	var createdByID *shared.ID
	if createdBy.Valid {
		cid, err := shared.IDFromString(createdBy.String)
		if err == nil {
			createdByID = &cid
		}
	}

	intgID, _ := shared.IDFromString(id)
	intgTenantID, _ := shared.IDFromString(tenantID)

	intg := integration.Reconstruct(
		intgID,
		intgTenantID,
		name,
		description,
		integration.Category(category),
		integration.Provider(provider),
		integration.Status(status),
		statusMessage,
		integration.AuthType(authType),
		baseURL,
		credentialsEncrypted,
		lastSync,
		nextSync,
		syncIntervalMinutes,
		syncError,
		config,
		metadata,
		stats,
		createdAt,
		updatedAt,
		createdByID,
	)
	intg.RestoreStatusCode(statusCode)
	if scopeHeldAt.Valid {
		intg.SetScopeHeldAt(&scopeHeldAt.Time)
	}
	return intg, nil
}

// RecordSync stores what a connector's sync changed and nothing else of the
// row: when it ran, its outcome, the counts and its own state in metadata
// (stateKey). A sync works on the row it read when it started, so it never
// writes the settings or the scope hold, which a person may have changed
// since. A connector turned off or on meanwhile stays as the person left it.
func (r *IntegrationRepository) RecordSync(ctx context.Context, i *integration.Integration, stateKey string) error {
	stats, err := json.Marshal(i.Stats())
	if err != nil {
		return fmt.Errorf("marshal stats: %w", err)
	}
	patch := map[string]any{}
	if v, ok := i.Metadata()[stateKey]; ok {
		patch[stateKey] = v
	}
	state, err := json.Marshal(patch)
	if err != nil {
		return fmt.Errorf("marshal sync state: %w", err)
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE integrations SET
			status = CASE WHEN status = 'disabled' OR $3::text = 'disabled' THEN status ELSE $3::text END,
			status_message = CASE WHEN status = 'disabled' OR $3::text = 'disabled' THEN status_message ELSE $4::text END,
			status_code = CASE WHEN status = 'disabled' OR $3::text = 'disabled' THEN status_code ELSE $5::text END,
			last_sync_at = $6, next_sync_at = $7, sync_error = $8, stats = $9::jsonb,
			metadata = COALESCE(metadata, '{}'::jsonb) || $10::jsonb,
			updated_at = $11
		WHERE tenant_id = $1 AND id = $2`,
		i.TenantID().String(), i.ID().String(), i.Status().String(), i.StatusMessage(), i.StatusCode(),
		i.LastSyncAt(), i.NextSyncAt(), i.SyncError(), string(stats), string(state), i.UpdatedAt())
	if err != nil {
		return fmt.Errorf("record connector sync: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("record connector sync: %w", err)
	}
	if n == 0 {
		return integration.ErrIntegrationNotFound
	}
	return nil
}

// SaveConnectorSettings stores a person's change of a connector and the scope
// hold in one statement, and nothing the sync owns. It stores nothing (false)
// when the settings or the hold are no longer the ones in before: the change
// was decided on settings somebody has replaced since.
func (r *IntegrationRepository) SaveConnectorSettings(ctx context.Context, i *integration.Integration,
	before integration.ConnectorSettings, hold integration.ScopeHoldChange) (*time.Time, bool, error) {
	config, err := json.Marshal(i.Config())
	if err != nil {
		return nil, false, fmt.Errorf("marshal config: %w", err)
	}
	old := []byte("{}")
	if before.Config != nil {
		if old, err = json.Marshal(before.Config); err != nil {
			return nil, false, fmt.Errorf("marshal config: %w", err)
		}
	}
	var held sql.NullTime
	err = r.db.QueryRowContext(ctx, `
		UPDATE integrations SET
			name = $3, description = $4, base_url = $5, credentials_encrypted = $6, config = $7::jsonb, updated_at = $8,
			scope_held_at = CASE $9::text WHEN 'hold' THEN clock_timestamp() WHEN 'release' THEN NULL ELSE scope_held_at END
		WHERE tenant_id = $1 AND id = $2
		  AND COALESCE(config, '{}'::jsonb) = $10::jsonb
		  AND COALESCE(base_url, '') = $11 AND COALESCE(credentials_encrypted, '') = $12
		  AND scope_held_at IS NOT DISTINCT FROM $13::timestamptz
		RETURNING scope_held_at`,
		i.TenantID().String(), i.ID().String(), i.Name(), i.Description(), i.BaseURL(), i.CredentialsEncrypted(),
		string(config), i.UpdatedAt(), string(hold),
		string(old), before.BaseURL, before.CredentialsEncrypted, before.ScopeHeldAt).Scan(&held)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, false, nil
	case isUniqueViolation(err):
		return nil, false, integration.ErrIntegrationNameExists
	case err != nil:
		return nil, false, fmt.Errorf("save connector settings: %w", err)
	}
	if !held.Valid {
		return nil, true, nil
	}
	return &held.Time, true, nil
}

// SaveStatus stores a connector being turned on or off, and nothing else.
func (r *IntegrationRepository) SaveStatus(ctx context.Context, i *integration.Integration) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE integrations SET status = $3, status_message = $4, status_code = $5, updated_at = $6
		WHERE tenant_id = $1 AND id = $2`,
		i.TenantID().String(), i.ID().String(), i.Status().String(), i.StatusMessage(), i.StatusCode(), i.UpdatedAt())
	if err != nil {
		return fmt.Errorf("save integration status: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("save integration status: %w", err)
	}
	if n == 0 {
		return integration.ErrIntegrationNotFound
	}
	return nil
}

// ReleaseScope clears the mark while it still is held; false: it changed.
func (r *IntegrationRepository) ReleaseScope(ctx context.Context, tenantID, id shared.ID, held time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE integrations SET scope_held_at = NULL WHERE tenant_id = $1 AND id = $2 AND scope_held_at = $3`,
		tenantID.String(), id.String(), held)
	if err != nil {
		return false, fmt.Errorf("release connector scope: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ScopeHeld reads whether a connector may add to the scope now.
func (r *IntegrationRepository) ScopeHeld(ctx context.Context, tenantID, id shared.ID) (bool, error) {
	var held bool
	err := r.db.QueryRowContext(ctx,
		`SELECT scope_held_at IS NOT NULL FROM integrations WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String()).Scan(&held)
	if err != nil {
		return true, fmt.Errorf("read connector scope hold: %w", err)
	}
	return held, nil
}
