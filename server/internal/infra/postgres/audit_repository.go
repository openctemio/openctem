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

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// AuditRepository implements audit.Repository using PostgreSQL.
type AuditRepository struct {
	db *DB
}

// NewAuditRepository creates a new AuditRepository.
func NewAuditRepository(db *DB) *AuditRepository {
	return &AuditRepository{db: db}
}

// Create persists a new audit log entry.
// ChainsInDatabase reports that the database chains every audit row it
// stores (trigger audit_log_chain_append, in the inserting transaction), so
// the service does not append chain entries itself.
func (r *AuditRepository) ChainsInDatabase() bool { return true }

func (r *AuditRepository) Create(ctx context.Context, log *audit.AuditLog) error {
	var changesJSON any // Use any to allow nil for JSON column
	var err error
	if log.Changes() != nil {
		changesJSON, err = json.Marshal(log.Changes())
		if err != nil {
			return fmt.Errorf("failed to marshal changes: %w", err)
		}
	}
	// If changesJSON is still nil, that's fine - PostgreSQL will accept NULL for JSON column

	metadataJSON, err := json.Marshal(log.Metadata())
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	query := `
		INSERT INTO audit_logs (
			id, tenant_id, actor_id, actor_email, actor_ip, actor_agent,
			action, resource_type, resource_id, resource_name,
			changes, result, severity, message, metadata,
			request_id, session_id, logged_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
	`

	_, err = r.db.ExecContext(ctx, query,
		log.ID().String(),
		nullableID(log.TenantID()),
		nullableID(log.ActorID()),
		nullString(log.ActorEmail()),
		nullString(log.ActorIP()),
		nullString(log.ActorUserAgent()),
		log.Action().String(),
		log.ResourceType().String(),
		nullString(log.ResourceID()),
		nullString(log.ResourceName()),
		changesJSON,
		log.Result().String(),
		log.Severity().String(),
		nullString(log.Message()),
		metadataJSON,
		nullString(log.RequestID()),
		nullString(log.SessionID()),
		log.Timestamp(),
	)

	if err != nil {
		return fmt.Errorf("failed to create audit log: %w", err)
	}

	return nil
}

// CreateOnce stores an entry a durable job kept. An entry with the same id is
// already there: nothing is written. The actor's account may have been deleted
// meanwhile: the entry keeps its id and address, as every older entry of the
// account does (audit_logs has no foreign key). audit.ErrEntryRefused says that the content cannot be stored.
func (r *AuditRepository) CreateOnce(ctx context.Context, log *audit.AuditLog) error {
	var changes any
	if log.Changes() != nil {
		raw, err := json.Marshal(log.Changes())
		if err != nil {
			return errors.Join(audit.ErrEntryRefused, err)
		}
		changes = raw
	}
	metadata, err := json.Marshal(log.Metadata())
	if err != nil {
		return errors.Join(audit.ErrEntryRefused, err)
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO audit_logs (
			id, tenant_id, actor_id, actor_email, actor_ip, actor_agent,
			action, resource_type, resource_id, resource_name,
			changes, result, severity, message, metadata,
			request_id, session_id, logged_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		ON CONFLICT (id) DO NOTHING`,
		log.ID().String(), nullableID(log.TenantID()), nullableID(log.ActorID()), nullString(log.ActorEmail()),
		nullString(log.ActorIP()), nullString(log.ActorUserAgent()), log.Action().String(), log.ResourceType().String(),
		nullString(log.ResourceID()), nullString(log.ResourceName()), changes, log.Result().String(), log.Severity().String(),
		nullString(log.Message()), metadata, nullString(log.RequestID()), nullString(log.SessionID()), log.Timestamp())
	if err == nil {
		return nil
	}
	// Data exception, constraint, program limit: the content's own fault.
	if class := sqlStateClass(err); class == "22" || class == "23" || class == "54" {
		return errors.Join(audit.ErrEntryRefused, err)
	}
	return fmt.Errorf("failed to create audit log: %w", err)
}

// sqlStateClass is the first two characters of a database error's code.
func sqlStateClass(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && len(pqErr.Code) >= 2 {
		return string(pqErr.Code[:2])
	}
	return ""
}

// auditInsertColumns is the number of parameters per audit row.
const auditInsertColumns = 18

// CreateBatch persists multiple audit log entries, all or none, one statement
// per chunk that fits under the bind-parameter limit.
func (r *AuditRepository) CreateBatch(ctx context.Context, logs []*audit.AuditLog) error {
	if len(logs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin audit batch: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := forEachStatementChunk(len(logs), auditInsertColumns, 0, 0, func(start, end int) error {
		return createAuditChunkTx(ctx, tx, logs[start:end])
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit audit batch: %w", err)
	}
	return nil
}

// createAuditChunkTx inserts one chunk of audit rows.
func createAuditChunkTx(ctx context.Context, tx *sql.Tx, logs []*audit.AuditLog) error {
	// Build batch insert query
	valueStrings := make([]string, 0, len(logs))
	valueArgs := make([]any, 0, len(logs)*18)
	argIndex := 1

	for _, log := range logs {
		var changesJSON any // Use any to allow nil for JSON column
		if log.Changes() != nil {
			var err error
			changesJSON, err = json.Marshal(log.Changes())
			if err != nil {
				return fmt.Errorf("failed to marshal changes: %w", err)
			}
		}

		metadataJSON, err := json.Marshal(log.Metadata())
		if err != nil {
			return fmt.Errorf("failed to marshal metadata: %w", err)
		}

		placeholders := make([]string, 18)
		for i := 0; i < 18; i++ {
			placeholders[i] = fmt.Sprintf("$%d", argIndex+i)
		}
		valueStrings = append(valueStrings, "("+strings.Join(placeholders, ", ")+")")

		valueArgs = append(valueArgs,
			log.ID().String(),
			nullableID(log.TenantID()),
			nullableID(log.ActorID()),
			nullString(log.ActorEmail()),
			nullString(log.ActorIP()),
			nullString(log.ActorUserAgent()),
			log.Action().String(),
			log.ResourceType().String(),
			nullString(log.ResourceID()),
			nullString(log.ResourceName()),
			changesJSON,
			log.Result().String(),
			log.Severity().String(),
			nullString(log.Message()),
			metadataJSON,
			nullString(log.RequestID()),
			nullString(log.SessionID()),
			log.Timestamp(),
		)

		argIndex += 18
	}

	query := `
		INSERT INTO audit_logs (
			id, tenant_id, actor_id, actor_email, actor_ip, actor_agent,
			action, resource_type, resource_id, resource_name,
			changes, result, severity, message, metadata,
			request_id, session_id, logged_at
		)
		VALUES ` + strings.Join(valueStrings, ", ")

	if _, err := tx.ExecContext(ctx, query, valueArgs...); err != nil {
		return fmt.Errorf("failed to batch create audit logs: %w", err)
	}

	return nil
}

// GetByTenantAndID retrieves an audit log by tenant and ID (tenant-scoped).
func (r *AuditRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*audit.AuditLog, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND id = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())
	return r.scanAuditLog(row, audit.AuditLogNotFoundError(id))
}

// GetSystemByID returns a tenant-less audit log by id — the rows on the
// SystemChainTenantID chain. `tenant_id IS NULL` is part of the query, not a
// caller's responsibility, so this can never return a tenant's row.
func (r *AuditRepository) GetSystemByID(ctx context.Context, id shared.ID) (*audit.AuditLog, error) {
	query := r.selectQuery() + " WHERE tenant_id IS NULL AND id = $1"
	row := r.db.QueryRowContext(ctx, query, id.String())
	return r.scanAuditLog(row, audit.AuditLogNotFoundError(id))
}

// auditOrder is the sort order of List. It ends with the id, so that entries
// that tie keep their place from page to page. Only these literals reach the
// query, never a value of the request.
func auditOrder(sortBy, sortOrder string) string {
	ascending := sortOrder == sortOrderAscLower
	switch sortBy {
	case "action":
		// The time runs against the action on purpose: this follows the index
		// (action, logged_at DESC), read forwards or backwards. Another order
		// reads every entry of an action before the first page.
		if ascending {
			return "action ASC, logged_at DESC, id DESC"
		}
		return "action DESC, logged_at ASC, id ASC"
	case "resource_type":
		// The resource comes before the id on purpose: this follows the index
		// (resource_type, resource_id).
		if ascending {
			return "resource_type ASC, resource_id ASC, id ASC"
		}
		return "resource_type DESC, resource_id DESC, id DESC"
	case auditKeySeverity:
		// No index in this order; the newest entry of a severity comes first.
		if ascending {
			return "severity ASC, logged_at DESC, id DESC"
		}
		return "severity DESC, logged_at DESC, id DESC"
	case "result":
		if ascending {
			return "result ASC, id ASC"
		}
		return "result DESC, id DESC"
	case "logged_at":
		if ascending {
			return "logged_at ASC, id ASC"
		}
	}
	return "logged_at DESC, id DESC"
}

// List retrieves audit logs matching the filter with pagination.
func (r *AuditRepository) List(ctx context.Context, filter audit.Filter, page pagination.Pagination) (pagination.Result[*audit.AuditLog], error) {
	pageQuery := `SELECT * FROM audit_logs`
	countQuery := `SELECT COUNT(*) FROM audit_logs`

	whereClause, args := r.buildWhereClause(filter)

	if whereClause != "" {
		pageQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return pagination.Result[*audit.AuditLog]{}, fmt.Errorf("failed to count audit logs: %w", err)
	}
	if total == 0 {
		return pagination.NewResult([]*audit.AuditLog(nil), 0, page), nil
	}

	order := " ORDER BY " + auditOrder(filter.SortBy, filter.SortOrder)
	with := ""
	if filter.SearchTerm != nil && *filter.SearchTerm != "" && total <= fewMatches {
		// MATERIALIZED keeps the search on its index: the database expects a
		// page full of matches soon and else reads the whole log backwards.
		with = "WITH found AS MATERIALIZED (" + pageQuery + ") "
		pageQuery = "SELECT * FROM found"
	}
	pageQuery += order + fmt.Sprintf(" LIMIT %d OFFSET %d", page.Limit(), page.Offset())
	// The names are read for the rows of the page only, not for those before it.
	baseQuery := with + r.selectFrom("("+pageQuery+") audit_logs") + order

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return pagination.Result[*audit.AuditLog]{}, fmt.Errorf("failed to query audit logs: %w", err)
	}
	defer rows.Close()

	var logs []*audit.AuditLog
	for rows.Next() {
		log, err := r.scanAuditLogFromRows(rows)
		if err != nil {
			return pagination.Result[*audit.AuditLog]{}, err
		}
		logs = append(logs, log)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*audit.AuditLog]{}, fmt.Errorf("failed to iterate audit logs: %w", err)
	}

	return pagination.NewResult(logs, total, page), nil
}

var _ audit.ExportRepository = (*AuditRepository)(nil)

// ExportBatch returns up to limit rows of the tenant's audit log, newest
// first, after the cursor. The filter must carry a tenant: an export never
// reads across tenants.
func (r *AuditRepository) ExportBatch(ctx context.Context, filter audit.Filter, after *audit.ExportCursor, limit int) ([]*audit.AuditLog, error) {
	if filter.TenantID == nil || filter.TenantID.IsZero() {
		return nil, fmt.Errorf("%w: tenant required", shared.ErrValidation)
	}
	if limit <= 0 {
		return nil, nil
	}
	whereClause, args := r.buildWhereClause(filter)
	if after != nil {
		whereClause += fmt.Sprintf(" AND (logged_at, id) < ($%d, $%d)", len(args)+1, len(args)+2)
		args = append(args, after.LoggedAt, after.ID)
	}
	query := r.selectQuery() + " WHERE " + whereClause +
		fmt.Sprintf(" ORDER BY logged_at DESC, id DESC LIMIT %d", limit)
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to export audit logs: %w", err)
	}
	defer rows.Close()
	var logs []*audit.AuditLog
	for rows.Next() {
		l, err := r.scanAuditLogFromRows(rows)
		if err != nil {
			return nil, err
		}
		logs = append(logs, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate audit logs: %w", err)
	}
	return logs, nil
}

// HasMoreThan reports whether more than n rows of the tenant match the filter.
func (r *AuditRepository) HasMoreThan(ctx context.Context, filter audit.Filter, n int) (bool, error) {
	if filter.TenantID == nil || filter.TenantID.IsZero() {
		return false, fmt.Errorf("%w: tenant required", shared.ErrValidation)
	}
	whereClause, args := r.buildWhereClause(filter)
	query := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM audit_logs WHERE %s OFFSET %d LIMIT 1)`, whereClause, n)
	var more bool
	if err := r.db.QueryRowContext(ctx, query, args...).Scan(&more); err != nil {
		return false, fmt.Errorf("failed to probe audit export size: %w", err)
	}
	return more, nil
}

// Count returns the count of audit logs matching the filter.
func (r *AuditRepository) Count(ctx context.Context, filter audit.Filter) (int64, error) {
	query := `SELECT COUNT(*) FROM audit_logs`

	whereClause, args := r.buildWhereClause(filter)
	if whereClause != "" {
		query += " WHERE " + whereClause
	}

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count audit logs: %w", err)
	}

	return count, nil
}

// GetLatestByResource retrieves the latest audit log for a resource within a tenant.
// tenantID is required to prevent cross-tenant reads (F-2).
func (r *AuditRepository) GetLatestByResource(ctx context.Context, tenantID shared.ID, resourceType audit.ResourceType, resourceID string) (*audit.AuditLog, error) {
	types := audit.WithHistoricalResourceTypes([]audit.ResourceType{resourceType})
	typeNames := make([]string, len(types))
	for i, t := range types {
		typeNames[i] = t.String()
	}
	query := r.selectQuery() + ` WHERE tenant_id = $1 AND resource_type = ANY($2) AND resource_id = $3 ORDER BY logged_at DESC LIMIT 1`
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), pq.Array(typeNames), resourceID)

	log, err := r.scanAuditLog(row, nil)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return log, nil
}

// ListByActor retrieves audit logs for a specific actor within a tenant.
// tenantID is required to prevent cross-tenant reads. Fails closed: a zero
// tenantID returns an error rather than an unscoped query, so a future caller
// cannot reintroduce the cross-tenant read this method previously allowed (its
// filter carried only actor_id, so buildWhereClause applied no tenant predicate).
func (r *AuditRepository) ListByActor(ctx context.Context, tenantID, actorID shared.ID, page pagination.Pagination) (pagination.Result[*audit.AuditLog], error) {
	if tenantID.IsZero() {
		return pagination.Result[*audit.AuditLog]{}, fmt.Errorf("%w: tenant id required for audit actor lookup", shared.ErrValidation)
	}
	filter := audit.NewFilter().WithTenantID(tenantID).WithActorID(actorID)
	return r.List(ctx, filter, page)
}

// ListByResource retrieves audit logs for a specific resource within a tenant.
// tenantID is required to prevent cross-tenant reads (F-2).
func (r *AuditRepository) ListByResource(ctx context.Context, tenantID shared.ID, resourceType audit.ResourceType, resourceID string, page pagination.Pagination) (pagination.Result[*audit.AuditLog], error) {
	filter := audit.NewFilter().
		WithTenantID(tenantID).
		WithResourceTypes(resourceType).
		WithResourceID(resourceID)
	return r.List(ctx, filter, page)
}

// CountByAction counts occurrences of an action within a time range.
func (r *AuditRepository) CountByAction(ctx context.Context, tenantID *shared.ID, action audit.Action, since time.Time) (int64, error) {
	var query string
	var args []any

	actions := audit.WithHistoricalActions([]audit.Action{action})
	names := make([]string, len(actions))
	for i, a := range actions {
		names[i] = a.String()
	}
	if tenantID != nil {
		query = `SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = ANY($2) AND logged_at >= $3`
		args = []any{tenantID.String(), pq.Array(names), since}
	} else {
		query = `SELECT COUNT(*) FROM audit_logs WHERE action = ANY($1) AND logged_at >= $2`
		args = []any{pq.Array(names), since}
	}

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count by action: %w", err)
	}

	return count, nil
}

// Helper methods

// The SQL side of audit.AuditLog.ForOrganization, for filters.
const (
	// actorIsAdminSQL: the actor is a platform administrator stored without a
	// prefix, by id or, for the idle policy up to v0.38, by plain address.
	actorIsAdminSQL = `(EXISTS (SELECT 1 FROM admin_users pa WHERE pa.id = audit_logs.actor_id)
		OR (audit_logs.action = '` + string(audit.ActionTenantIdlePolicyChanged) + `'
			AND COALESCE(audit_logs.actor_email, '') NOT IN ('', '` + audit.PlatformActor + `', '` + audit.ControlPlaneActor + `')))`

	// supportNameSQL is the name of the administrator a support entry is about,
	// for entries without it from the access the owner gave. The id is checked
	// without a regular expression, which took longer than the lookup.
	supportNameSQL = `CASE WHEN audit_logs.resource_type = '` + string(audit.ResourceTypeSupportGrant) + `' THEN
			COALESCE(NULLIF(audit_logs.metadata->>'` + audit.SupportNameKey + `', ''),
				(SELECT g.admin_name FROM support_grants g WHERE g.tenant_id = audit_logs.tenant_id AND g.id =
					CASE WHEN audit_logs.resource_id LIKE '________-____-____-____-____________'
						AND translate(audit_logs.resource_id, '0123456789abcdef', '') = '----' THEN audit_logs.resource_id::uuid END))
		END`

	// searchSQL finds the words an organization reads in an entry
	// (audit_log_words, idx_audit_logs_words). It is the same for every term, so
	// that neither the result nor the time says whether a term is in the address
	// of a platform administrator. No version writes an entry with the id of one,
	// and that function cannot tell, so a search would leave such an entry out.
	searchSQL = `audit_log_words(message, resource_name, actor_email, action, resource_type, metadata) @@ %s
		AND NOT EXISTS (SELECT 1 FROM admin_users pa WHERE pa.id = audit_logs.actor_id)`

	// fewMatches is how many entries of a search are read and sorted for a page.
	// With more, the newest of them are found faster by going back in time.
	fewMatches = 10000
)

func (r *AuditRepository) selectQuery() string { return r.selectFrom("audit_logs") }

func (r *AuditRepository) selectFrom(source string) string {
	return `
		SELECT id, tenant_id, actor_id,
			COALESCE(NULLIF(actor_email, ''),
				(SELECT u.email FROM users u WHERE u.id = audit_logs.actor_id),
				(SELECT a.email FROM admin_users a WHERE a.id = audit_logs.actor_id)) AS actor_email,
			actor_ip, actor_agent,
			action, resource_type, resource_id, resource_name,
			changes, result, severity, message, metadata,
			request_id, session_id, logged_at,
			` + actorIsAdminSQL + `, ` + supportNameSQL + `
		FROM ` + source + `
	`
}

func (r *AuditRepository) scanAuditLog(row *sql.Row, notFoundErr error) (*audit.AuditLog, error) {
	log, err := r.doScan(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if notFoundErr != nil {
				return nil, notFoundErr
			}
			return nil, err
		}
		return nil, fmt.Errorf("failed to scan audit log: %w", err)
	}
	return log, nil
}

func (r *AuditRepository) scanAuditLogFromRows(rows *sql.Rows) (*audit.AuditLog, error) {
	return r.doScan(rows.Scan)
}

func (r *AuditRepository) doScan(scan func(dest ...any) error) (*audit.AuditLog, error) {
	var (
		idStr          string
		tenantIDStr    sql.NullString
		actorIDStr     sql.NullString
		actorEmail     sql.NullString
		actorIP        sql.NullString
		actorUserAgent sql.NullString
		actionStr      string
		resourceType   string
		resourceID     sql.NullString
		resourceName   sql.NullString
		changesJSON    []byte
		resultStr      string
		severityStr    string
		message        sql.NullString
		metadataJSON   []byte
		requestID      sql.NullString
		sessionID      sql.NullString
		logged_at      time.Time
		actorIsAdmin   bool
		supportName    sql.NullString
	)

	err := scan(
		&idStr, &tenantIDStr, &actorIDStr, &actorEmail, &actorIP, &actorUserAgent,
		&actionStr, &resourceType, &resourceID, &resourceName,
		&changesJSON, &resultStr, &severityStr, &message, &metadataJSON,
		&requestID, &sessionID, &logged_at, &actorIsAdmin, &supportName,
	)
	if err != nil {
		return nil, err
	}

	id, err := shared.IDFromString(idStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id: %w", err)
	}

	var tenantID *shared.ID
	if tenantIDStr.Valid {
		tid, err := shared.IDFromString(tenantIDStr.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse tenant id: %w", err)
		}
		tenantID = &tid
	}

	var actorID *shared.ID
	if actorIDStr.Valid {
		aid, err := shared.IDFromString(actorIDStr.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse actor id: %w", err)
		}
		actorID = &aid
	}

	var changes *audit.Changes
	if len(changesJSON) > 0 {
		changes = &audit.Changes{}
		if err := json.Unmarshal(changesJSON, changes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal changes: %w", err)
		}
	}

	var metadata map[string]any
	if len(metadataJSON) > 0 {
		if err := json.Unmarshal(metadataJSON, &metadata); err != nil {
			return nil, fmt.Errorf("failed to unmarshal metadata: %w", err)
		}
	}

	log := audit.Reconstitute(
		id,
		tenantID,
		actorID,
		nullStringValue(actorEmail),
		nullStringValue(actorIP),
		nullStringValue(actorUserAgent),
		audit.Action(actionStr),
		audit.ResourceType(resourceType),
		nullStringValue(resourceID),
		nullStringValue(resourceName),
		changes,
		audit.Result(resultStr),
		audit.Severity(severityStr),
		nullStringValue(message),
		metadata,
		nullStringValue(requestID),
		nullStringValue(sessionID),
		logged_at,
	)
	if actorIsAdmin {
		log.MarkPlatformActor()
	}
	log.WithSupportName(nullStringValue(supportName))
	return log, nil
}

func (r *AuditRepository) buildWhereClause(filter audit.Filter) (string, []any) {
	var conditions []string
	var args []any
	argIndex := 1

	if filter.TenantID != nil {
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", argIndex))
		args = append(args, filter.TenantID.String())
		argIndex++
	}

	if filter.ActorID != nil {
		conditions = append(conditions, fmt.Sprintf("actor_id = $%d", argIndex))
		args = append(args, filter.ActorID.String())
		argIndex++
		// A platform administrator is not named to the organization, so their
		// id finds nothing: an answer would confirm a guess.
		if filter.TenantID != nil {
			conditions = append(conditions, "NOT "+actorIsAdminSQL)
		}
	}

	// A sensor action or resource type also matches the rows written before
	// the agent → sensor rename (audit.WithHistoricalActions).
	if actions := audit.WithHistoricalActions(filter.Actions); len(actions) > 0 {
		placeholders := make([]string, len(actions))
		for i, action := range actions {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, action.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("action IN (%s)", strings.Join(placeholders, ", ")))
	}

	if types := audit.WithHistoricalResourceTypes(filter.ResourceTypes); len(types) > 0 {
		placeholders := make([]string, len(types))
		for i, rt := range types {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, rt.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("resource_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	if filter.ResourceID != nil {
		conditions = append(conditions, fmt.Sprintf("resource_id = $%d", argIndex))
		args = append(args, *filter.ResourceID)
		argIndex++
	}

	if len(filter.Results) > 0 {
		placeholders := make([]string, len(filter.Results))
		for i, r := range filter.Results {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, r.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("result IN (%s)", strings.Join(placeholders, ", ")))
	}

	if len(filter.Severities) > 0 {
		placeholders := make([]string, len(filter.Severities))
		for i, sev := range filter.Severities {
			placeholders[i] = fmt.Sprintf("$%d", argIndex)
			args = append(args, sev.String())
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf("severity IN (%s)", strings.Join(placeholders, ", ")))
	}

	if filter.RequestID != nil {
		conditions = append(conditions, fmt.Sprintf("request_id = $%d", argIndex))
		args = append(args, *filter.RequestID)
		argIndex++
	}

	if filter.SessionID != nil {
		conditions = append(conditions, fmt.Sprintf("session_id = $%d", argIndex))
		args = append(args, *filter.SessionID)
		argIndex++
	}

	if filter.Since != nil {
		conditions = append(conditions, fmt.Sprintf("logged_at >= $%d", argIndex))
		args = append(args, *filter.Since)
		argIndex++
	}

	if filter.Until != nil {
		conditions = append(conditions, fmt.Sprintf("logged_at <= $%d", argIndex))
		args = append(args, *filter.Until)
		argIndex++
	}

	if filter.SearchTerm != nil && *filter.SearchTerm != "" {
		// A renamed permission finds entries written under either name.
		terms := aiperm.SearchVariants(*filter.SearchTerm)
		queries := make([]string, 0, len(terms))
		for _, term := range terms {
			queries = append(queries, fmt.Sprintf("plainto_tsquery('english', $%d)", argIndex))
			args = append(args, term)
			argIndex++
		}
		conditions = append(conditions, fmt.Sprintf(searchSQL, "("+strings.Join(queries, " || ")+")"))
	}

	if filter.ExcludeSystem {
		conditions = append(conditions, fmt.Sprintf("actor_email != $%d", argIndex))
		args = append(args, "System")
		argIndex++
	}

	if filter.Via != "" {
		if filter.TenantID == nil { // a label belongs to an organization
			conditions = append(conditions, sqlFalse)
		} else {
			// Written as idx_audit_logs_via_label indexes it.
			conditions = append(conditions, "metadata ? 'via_label'",
				"metadata->'via_label'->>'id' = ANY(ARRAY(SELECT v.id::text FROM ("+vialabel.FilterSQL("$1", fmt.Sprintf("$%d", argIndex))+") v))")
			args = append(args, filter.Via)
			// argIndex not incremented: this is the last condition.
		}
	}

	return strings.Join(conditions, " AND "), args
}

// nullableID converts a *shared.ID to sql.NullString.
func nullableID(id *shared.ID) sql.NullString {
	if id == nil || id.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: id.String(), Valid: true}
}

// ────────────────────────────────────────────────────────────────────
// Audit hash-chain (migration 000154)
//
// These three methods back the tamper-evident audit_log_chain side
// table. Callers must ensure the audit_logs row exists before
// AppendChainEntry — the FK on audit_log_chain.audit_log_id enforces
// this at the database level too.
// ────────────────────────────────────────────────────────────────────

// LatestChainHash returns the newest chain hash for the tenant. When the
// tenant has no chain entries it returns the newest retention anchor (the head
// a prune left behind), or "" for a chain that never existed.
func (r *AuditRepository) LatestChainHash(ctx context.Context, tenantID shared.ID) (string, error) {
	const q = `
		SELECT hash
		  FROM audit_log_chain
		 WHERE tenant_id = $1
		 ORDER BY chain_position DESC
		 LIMIT 1
	`
	var hash string
	err := r.db.QueryRowContext(ctx, q, tenantID.String()).Scan(&hash)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return chainAnchorHash(ctx, r.db, tenantID)
		}
		return "", fmt.Errorf("latest chain hash: %w", err)
	}
	return hash, nil
}

// AppendChainEntry inserts a new chain row. ON CONFLICT DO NOTHING so
// accidental retries don't duplicate the entry (the PK is
// audit_log_id).
func (r *AuditRepository) AppendChainEntry(ctx context.Context, e audit.ChainEntry) error {
	const q = `
		INSERT INTO audit_log_chain (audit_log_id, tenant_id, prev_hash, hash)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (audit_log_id) DO NOTHING
	`
	_, err := r.db.ExecContext(ctx, q,
		e.AuditLogID.String(),
		e.TenantID.String(),
		e.PrevHash,
		e.Hash,
	)
	if err != nil {
		return fmt.Errorf("append chain entry: %w", err)
	}
	return nil
}

// AppendNextChainEntry extends a tenant's chain by one entry atomically
// across API replicas: in one transaction it takes a per-tenant advisory
// lock, reads the chain tail, lets build compute the entry from it and
// inserts it. Two writers (in the same process or on different replicas)
// can therefore never both extend the same prev_hash and fork the chain.
func (r *AuditRepository) AppendNextChainEntry(ctx context.Context, tenantID shared.ID, build func(prevHash string) audit.ChainEntry) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin chain append: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtext('audit_log_chain'), hashtext($1))`, tenantID.String()); err != nil {
		return fmt.Errorf("lock chain: %w", err)
	}
	var prev string
	err = tx.QueryRowContext(ctx, `
		SELECT hash FROM audit_log_chain
		 WHERE tenant_id = $1
		 ORDER BY chain_position DESC
		 LIMIT 1`, tenantID.String()).Scan(&prev)
	if errors.Is(err, sql.ErrNoRows) {
		// Every entry was pruned by retention: continue from the anchor.
		prev, err = chainAnchorHash(ctx, tx, tenantID)
	}
	if err != nil {
		return fmt.Errorf("latest chain hash: %w", err)
	}
	e := build(prev)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_log_chain (audit_log_id, tenant_id, prev_hash, hash)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (audit_log_id) DO NOTHING`,
		e.AuditLogID.String(), tenantID.String(), e.PrevHash, e.Hash); err != nil {
		return fmt.Errorf("append chain entry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit chain append: %w", err)
	}
	return nil
}

// ApplyChainRebaseline records a rebaseline, archives the old and new hashes of
// every rewritten entry, and overwrites them — all in one transaction, so a
// failure part-way leaves the chain exactly as it was and nothing archived.
//
// The work is done by audit_chain_rebaseline_apply (migration
// audit_chain_owner_only), which runs as the schema owner: the API role holds
// no UPDATE on audit_log_chain and cannot write the evidence tables. Under the
// chain's advisory lock it checks that the tail is where the rebaseline
// stopped walking, rewrites only entries of rb.TenantID that still hold the
// hashes the rebaseline read, gives a version 2 entry only the hash the
// database computes for its row, and checks that every rewritten entry links.
func (r *AuditRepository) ApplyChainRebaseline(ctx context.Context, rb audit.ChainRebaseline) error {
	var actor sql.NullString
	if rb.ActorID != nil && !rb.ActorID.IsZero() {
		actor = sql.NullString{String: rb.ActorID.String(), Valid: true}
	}
	n := len(rb.Rewrites)
	ids := make([]string, 0, n)
	positions := make([]int64, 0, n)
	oldPrev := make([]string, 0, n)
	oldHash := make([]string, 0, n)
	newPrev := make([]string, 0, n)
	newHash := make([]string, 0, n)
	for _, w := range rb.Rewrites {
		ids = append(ids, w.AuditLogID.String())
		positions = append(positions, w.ChainPosition)
		oldPrev = append(oldPrev, w.OldPrevHash)
		oldHash = append(oldHash, w.OldHash)
		newPrev = append(newPrev, w.NewPrevHash)
		newHash = append(newHash, w.NewHash)
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin rebaseline: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var rewritten int
	err = tx.QueryRowContext(ctx, `
		SELECT audit_chain_rebaseline_apply($1, $2, $3, $4, $5,
			$6::uuid[], $7::bigint[], $8::text[], $9::text[], $10::text[], $11::text[])`,
		rb.ID.String(), rb.TenantID.String(), actor, rb.EntriesTotal, rb.LastChainPosition,
		pq.Array(ids), pq.Array(positions), pq.Array(oldPrev), pq.Array(oldHash),
		pq.Array(newPrev), pq.Array(newHash)).Scan(&rewritten)
	if err != nil {
		if isAuditChainConflict(err) {
			return fmt.Errorf("%w: %s", audit.ErrChainRebaselineConflict, pqMessage(err))
		}
		return fmt.Errorf("rewrite chain entries: %w", err)
	}
	if rewritten != n {
		return fmt.Errorf("%w: %d of %d entries rewritten", audit.ErrChainRebaselineConflict, rewritten, n)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit rebaseline: %w", err)
	}
	return nil
}

// pqMessage is the server message of a PostgreSQL error (no detail, no query).
func pqMessage(err error) string {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return pqErr.Message
	}
	return ""
}

// ListChainEntries returns one keyset page of chain rows (chain_position >
// afterPosition) ordered by position ASC. Callers walk the chain page by page.
func (r *AuditRepository) ListChainEntries(ctx context.Context, tenantID shared.ID, afterPosition int64, limit int) ([]audit.ChainEntry, error) {
	const defaultChainEntriesLimit = 1000
	const maxChainEntriesLimit = 10_000
	if limit <= 0 {
		limit = defaultChainEntriesLimit
	} else if limit > maxChainEntriesLimit {
		limit = maxChainEntriesLimit
	}
	// The audit row is joined only within the chain's own tenant (or the
	// tenant-less rows of the system chain), so nothing is ever read from
	// another tenant's row.
	const q = `
		SELECT c.audit_log_id, c.tenant_id, c.prev_hash, c.hash, c.chain_position, c.created_at,
		       c.hash_version,
		       CASE WHEN c.hash_version = 2 AND l.id IS NOT NULL THEN audit_log_row_payload(l) END,
		       l.id IS NOT NULL, l.action, l.resource_type, l.resource_id, l.result, l.logged_at
		  FROM audit_log_chain c
		  LEFT JOIN audit_logs l
		    ON l.id = c.audit_log_id
		   AND (l.tenant_id = c.tenant_id OR (l.tenant_id IS NULL AND c.tenant_id = $4::uuid))
		 WHERE c.tenant_id = $1
		   AND c.chain_position > $2
		 ORDER BY c.chain_position ASC
		 LIMIT $3
	`
	rows, err := r.db.QueryContext(ctx, q, tenantID.String(), afterPosition, limit, audit.SystemChainTenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list chain entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]audit.ChainEntry, 0, limit)
	for rows.Next() {
		var (
			auditLogID, tid string
			payload         sql.NullString
			e               audit.ChainEntry
			hasSource       bool

			action, resourceType, resourceID, result sql.NullString
			loggedAt                                 sql.NullTime
		)
		if err := rows.Scan(&auditLogID, &tid, &e.PrevHash, &e.Hash, &e.ChainPosition, &e.CreatedAt,
			&e.HashVersion, &payload,
			&hasSource, &action, &resourceType, &resourceID, &result, &loggedAt); err != nil {
			return nil, fmt.Errorf("scan chain entry: %w", err)
		}
		e.RowPayload = payload.String
		if hasSource {
			e.Source = &audit.ChainSource{
				Action:       action.String,
				ResourceType: resourceType.String,
				ResourceID:   resourceID.String,
				Result:       result.String,
				LoggedAt:     loggedAt.Time,
			}
		}
		if id, err := shared.IDFromString(auditLogID); err == nil {
			e.AuditLogID = id
		}
		if id, err := shared.IDFromString(tid); err == nil {
			e.TenantID = id
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
