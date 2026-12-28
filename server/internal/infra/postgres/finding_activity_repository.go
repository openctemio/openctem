package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// maxPageLimit is the maximum allowed page size for activity queries.
// Security: Prevents DoS attacks via large page sizes.
const maxPageLimit = 100

// countActivitiesQuery is the base count query for finding activities.
const countActivitiesQuery = `SELECT COUNT(*) FROM finding_activities fa`

// FindingActivityRepository handles finding activity persistence.
// This repository is APPEND-ONLY - it does not support Update or Delete operations.
type FindingActivityRepository struct {
	db *DB
}

// NewFindingActivityRepository creates a new FindingActivityRepository.
func NewFindingActivityRepository(db *DB) *FindingActivityRepository {
	return &FindingActivityRepository{db: db}
}

// Create persists a new finding activity.
func (r *FindingActivityRepository) Create(ctx context.Context, activity *vulnerability.FindingActivity) error {
	return insertFindingActivity(ctx, r.db, activity)
}

// insertFindingActivity writes one timeline entry through db (the pool or a
// caller's transaction).
func insertFindingActivity(ctx context.Context, db execer, activity *vulnerability.FindingActivity) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	changesJSON, err := json.Marshal(activity.Changes())
	if err != nil {
		return fmt.Errorf("failed to marshal changes: %w", err)
	}

	// A row an AI agent writes carries its provenance (run, model, prompt,
	// accountable owners); the database labels it actor_type 'ai'.
	meta := activity.SourceMetadata()
	source := string(activity.Source())
	if p, ok := aianalysis.StampActor(ctx, activity.ActorID()); ok {
		merged := make(map[string]any, len(meta)+1)
		for k, v := range meta {
			merged[k] = v
		}
		merged["ai"] = p.Map()
		meta = merged
		source = aiAgentActivitySource
	}
	var sourceMetadataJSON []byte
	if len(meta) > 0 {
		sourceMetadataJSON, err = json.Marshal(meta)
		if err != nil {
			return fmt.Errorf("failed to marshal source metadata: %w", err)
		}
	}

	query := `
		INSERT INTO finding_activities (
			id, tenant_id, finding_id,
			activity_type, actor_id, actor_type,
			changes, source, source_metadata,
			created_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`

	var actorIDStr sql.NullString
	if activity.ActorID() != nil {
		actorIDStr = sql.NullString{String: activity.ActorID().String(), Valid: true}
	}

	_, err = db.ExecContext(ctx, query,
		activity.ID().String(),
		activity.TenantID().String(),
		activity.FindingID().String(),
		string(activity.ActivityType()),
		actorIDStr,
		string(activity.ActorType()),
		changesJSON,
		nullString(source),
		nullBytes(sourceMetadataJSON),
		activity.CreatedAt(),
	)

	if err != nil {
		return fmt.Errorf("failed to create finding activity: %w", err)
	}

	return nil
}

// activityBatchChunkSize is the maximum number of activities per INSERT to avoid
// oversized queries and parameter limits (PostgreSQL max 65535 parameters).
const activityBatchChunkSize = 100

// CreateBatch persists multiple finding activities in chunked INSERTs for performance.
// This is used for bulk operations like auto-resolve and auto-reopen during ingestion.
func (r *FindingActivityRepository) CreateBatch(ctx context.Context, activities []*vulnerability.FindingActivity) error {
	if len(activities) == 0 {
		return nil
	}

	for chunkStart := 0; chunkStart < len(activities); chunkStart += activityBatchChunkSize {
		chunkEnd := chunkStart + activityBatchChunkSize
		if chunkEnd > len(activities) {
			chunkEnd = len(activities)
		}
		if err := r.insertActivityChunk(ctx, activities[chunkStart:chunkEnd]); err != nil {
			return err
		}
	}

	return nil
}

// insertActivityChunk performs a single multi-row INSERT for a chunk of activities.
func (r *FindingActivityRepository) insertActivityChunk(ctx context.Context, activities []*vulnerability.FindingActivity) error {
	const cols = 10 // number of columns per row
	valueStrings := make([]string, 0, len(activities))
	valueArgs := make([]interface{}, 0, len(activities)*cols)

	for i, activity := range activities {
		changesJSON, err := json.Marshal(activity.Changes())
		if err != nil {
			return fmt.Errorf("failed to marshal changes for activity %d: %w", i, err)
		}

		var sourceMetadataJSON []byte
		if activity.SourceMetadata() != nil && len(activity.SourceMetadata()) > 0 {
			sourceMetadataJSON, err = json.Marshal(activity.SourceMetadata())
			if err != nil {
				return fmt.Errorf("failed to marshal source metadata for activity %d: %w", i, err)
			}
		}

		var actorIDStr sql.NullString
		if activity.ActorID() != nil {
			actorIDStr = sql.NullString{String: activity.ActorID().String(), Valid: true}
		}

		offset := i * cols
		valueStrings = append(valueStrings, fmt.Sprintf(
			"($%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d)",
			offset+1, offset+2, offset+3, offset+4, offset+5,
			offset+6, offset+7, offset+8, offset+9, offset+10,
		))
		valueArgs = append(valueArgs,
			activity.ID().String(),
			activity.TenantID().String(),
			activity.FindingID().String(),
			string(activity.ActivityType()),
			actorIDStr,
			string(activity.ActorType()),
			changesJSON,
			nullString(string(activity.Source())),
			nullBytes(sourceMetadataJSON),
			activity.CreatedAt(),
		)
	}

	query := fmt.Sprintf(`
		INSERT INTO finding_activities (
			id, tenant_id, finding_id,
			activity_type, actor_id, actor_type,
			changes, source, source_metadata,
			created_at
		)
		VALUES %s
	`, strings.Join(valueStrings, ", "))

	_, err := r.db.ExecContext(ctx, query, valueArgs...)
	if err != nil {
		return fmt.Errorf("failed to batch create finding activities: %w", err)
	}

	return nil
}

// GetByTenantAndID retrieves an activity of the tenant.
func (r *FindingActivityRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.FindingActivity, error) {
	query := r.selectQuery() + " WHERE fa.tenant_id = $1 AND fa.id = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())
	return r.scanActivity(row)
}

// ListByFinding retrieves activities for a finding with pagination.
// Security: tenantID is required to prevent cross-tenant data access.
func (r *FindingActivityRepository) ListByFinding(
	ctx context.Context,
	findingID shared.ID,
	tenantID shared.ID, // Security: Required for tenant isolation
	filter vulnerability.FindingActivityFilter,
	page pagination.Pagination,
) (pagination.Result[*vulnerability.FindingActivity], error) {
	baseQuery := r.selectQuery()
	countQuery := countActivitiesQuery

	whereClause, args := r.buildWhereClause(filter, findingID, tenantID)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Always order by created_at DESC (newest first)
	baseQuery += " ORDER BY fa.created_at DESC, fa.id DESC"

	// Security: Enforce maximum limit to prevent DoS
	limit := page.Limit()
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	baseQuery += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, page.Offset())

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("failed to count activities: %w", err)
	}

	// Get activities
	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("failed to query activities: %w", err)
	}
	defer rows.Close()

	var activities []*vulnerability.FindingActivity
	for rows.Next() {
		activity, err := r.scanActivityFromRows(rows)
		if err != nil {
			return pagination.Result[*vulnerability.FindingActivity]{}, err
		}
		activities = append(activities, activity)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("failed to iterate activities: %w", err)
	}

	if err := r.nameAsThen(ctx, activities); err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, err
	}
	return pagination.NewResult(activities, total, page), nil
}

// CountByFinding counts activities for a finding.
// Security: tenantID is required to ensure tenant isolation.
func (r *FindingActivityRepository) CountByFinding(
	ctx context.Context,
	findingID shared.ID,
	tenantID shared.ID,
	filter vulnerability.FindingActivityFilter,
) (int64, error) {
	query := countActivitiesQuery

	whereClause, args := r.buildWhereClause(filter, findingID, tenantID)
	if whereClause != "" {
		query += " WHERE " + whereClause
	}

	var count int64
	err := r.db.QueryRowContext(ctx, query, args...).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count activities: %w", err)
	}

	return count, nil
}

// ListByTenant retrieves activities for a tenant with pagination.
func (r *FindingActivityRepository) ListByTenant(
	ctx context.Context,
	tenantID shared.ID,
	filter vulnerability.FindingActivityFilter,
	page pagination.Pagination,
) (pagination.Result[*vulnerability.FindingActivity], error) {
	baseQuery := r.selectQuery()
	countQuery := countActivitiesQuery

	whereClause, args := r.buildTenantWhereClause(filter, tenantID)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Always order by created_at DESC (newest first)
	baseQuery += " ORDER BY fa.created_at DESC, fa.id DESC"

	// Security: Enforce maximum limit to prevent DoS
	limit := page.Limit()
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	baseQuery += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, page.Offset())

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("failed to count activities: %w", err)
	}

	// Get activities
	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("failed to query activities: %w", err)
	}
	defer rows.Close()

	var activities []*vulnerability.FindingActivity
	for rows.Next() {
		activity, err := r.scanActivityFromRows(rows)
		if err != nil {
			return pagination.Result[*vulnerability.FindingActivity]{}, err
		}
		activities = append(activities, activity)
	}

	if err := rows.Err(); err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, fmt.Errorf("failed to iterate activities: %w", err)
	}

	if err := r.nameAsThen(ctx, activities); err != nil {
		return pagination.Result[*vulnerability.FindingActivity]{}, err
	}
	return pagination.NewResult(activities, total, page), nil
}

// nameAsThen gives each entry of a page the name its actor had when it was
// written, with one lookup for the page.
func (r *FindingActivityRepository) nameAsThen(ctx context.Context, page []*vulnerability.FindingActivity) error {
	people := make([]shared.ID, 0, len(page))
	for _, a := range page {
		if id := a.ActorID(); id != nil {
			people = append(people, *id)
		}
	}
	former, err := readFormerNames(ctx, r.db, people)
	if err != nil {
		return err
	}
	for _, a := range page {
		if id := a.ActorID(); id != nil {
			a.NameActorAs(former.at(*id, a.CreatedAt(), a.ActorName()))
		}
	}
	return nil
}

// Helper methods

func (r *FindingActivityRepository) selectQuery() string {
	return `
		SELECT fa.id, fa.tenant_id, fa.finding_id,
			fa.activity_type, fa.actor_id, fa.actor_type,
			COALESCE(u.name, '') as actor_name,
			COALESCE(u.email, '') as actor_email,
			fa.changes, fa.source, fa.source_metadata,
			fa.created_at
		FROM finding_activities fa
		LEFT JOIN users u ON fa.actor_id = u.id
	`
}

func (r *FindingActivityRepository) scanActivity(row *sql.Row) (*vulnerability.FindingActivity, error) {
	activity, err := r.doScan(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("activity not found")
		}
		return nil, fmt.Errorf("failed to scan finding activity: %w", err)
	}
	return activity, nil
}

func (r *FindingActivityRepository) scanActivityFromRows(rows *sql.Rows) (*vulnerability.FindingActivity, error) {
	return r.doScan(rows.Scan)
}

func (r *FindingActivityRepository) doScan(scan func(dest ...any) error) (*vulnerability.FindingActivity, error) {
	var (
		idStr              string
		tenantIDStr        string
		findingIDStr       string
		activityType       string
		actorIDStr         sql.NullString
		actorType          string
		actorName          string
		actorEmail         string
		changesJSON        []byte
		source             sql.NullString
		sourceMetadataJSON []byte
		createdAt          time.Time
	)

	err := scan(
		&idStr, &tenantIDStr, &findingIDStr,
		&activityType, &actorIDStr, &actorType,
		&actorName, &actorEmail,
		&changesJSON, &source, &sourceMetadataJSON,
		&createdAt,
	)
	if err != nil {
		return nil, err
	}

	id, err := shared.IDFromString(idStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id: %w", err)
	}

	tenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse tenant id: %w", err)
	}

	findingID, err := shared.IDFromString(findingIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse finding id: %w", err)
	}

	var actorID *shared.ID
	if actorIDStr.Valid {
		aid, err := shared.IDFromString(actorIDStr.String)
		if err != nil {
			return nil, fmt.Errorf("failed to parse actor id: %w", err)
		}
		actorID = &aid
	}

	var changes map[string]interface{}
	if len(changesJSON) > 0 {
		if err := json.Unmarshal(changesJSON, &changes); err != nil {
			return nil, fmt.Errorf("failed to unmarshal changes: %w", err)
		}
	}

	var sourceMetadata map[string]interface{}
	if len(sourceMetadataJSON) > 0 {
		if err := json.Unmarshal(sourceMetadataJSON, &sourceMetadata); err != nil {
			return nil, fmt.Errorf("failed to unmarshal source metadata: %w", err)
		}
	}

	return vulnerability.ReconstituteFindingActivity(
		id,
		tenantID,
		findingID,
		vulnerability.ActivityType(activityType),
		actorID,
		vulnerability.ActorType(actorType),
		actorName,
		actorEmail,
		changes,
		vulnerability.ActivitySource(source.String),
		sourceMetadata,
		createdAt,
	), nil
}

// notOurCheckComment leaves out the copies of our own check comments that came
// back from the tracker before they were recognized (jira_own_comments): the
// timeline has the check itself. Such a copy is told by our whole sentence,
// from its first word to the time at its end; the escapes of the tracker's
// markup are dropped first. A comment that somebody edited, or that only
// quotes ours, stays. The rows are kept.
const notOurCheckComment = `NOT (fa.activity_type = 'tracker_comment'
	AND COALESCE(fa.changes->>'edited', 'false') <> 'true'
	AND replace(COALESCE(fa.changes->>'content', ''), '\', '') ~ '^\s*(Fixed: ".*" is no longer detected|Verified fix regressed: ".*" was fixed and verified, and is detected again|Fix did not hold: ".*" is still detected|Regression: ".*" was detected again and reopened)\s.*Observed by [^\n]{1,100} \((retest|scan)\) at [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z\.\s*$')`

func (r *FindingActivityRepository) buildWhereClause(filter vulnerability.FindingActivityFilter, findingID shared.ID, tenantID shared.ID) (string, []any) {
	var conditions []string
	var args []any

	// Security: Always filter by tenant_id first to ensure tenant isolation
	args = append(args, tenantID.String())
	conditions = append(conditions, fmt.Sprintf("fa.tenant_id = $%d", len(args)))

	// Always filter by finding_id
	args = append(args, findingID.String())
	conditions = append(conditions, fmt.Sprintf("fa.finding_id = $%d", len(args)))

	conditions = append(conditions, notOurCheckComment)

	// Filter by activity types
	if len(filter.ActivityTypes) > 0 {
		placeholders := make([]string, len(filter.ActivityTypes))
		for i, t := range filter.ActivityTypes {
			args = append(args, string(t))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.activity_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by actor types
	if len(filter.ActorTypes) > 0 {
		placeholders := make([]string, len(filter.ActorTypes))
		for i, at := range filter.ActorTypes {
			args = append(args, string(at))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.actor_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by actor IDs
	if len(filter.ActorIDs) > 0 {
		placeholders := make([]string, len(filter.ActorIDs))
		for i, aid := range filter.ActorIDs {
			args = append(args, aid.String())
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.actor_id IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by sources
	if len(filter.Sources) > 0 {
		placeholders := make([]string, len(filter.Sources))
		for i, s := range filter.Sources {
			args = append(args, string(s))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.source IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by time range
	if filter.Since != nil {
		args = append(args, *filter.Since)
		conditions = append(conditions, fmt.Sprintf("fa.created_at >= $%d", len(args)))
	}

	if filter.Until != nil {
		args = append(args, *filter.Until)
		conditions = append(conditions, fmt.Sprintf("fa.created_at <= $%d", len(args)))
	}

	// A pentest campaign client: the client-visible types, and comments only
	// when marked visible to the client (older comment activity has no
	// visibility and stays hidden).
	if filter.ClientView {
		placeholders := make([]string, len(vulnerability.ClientVisibleActivityTypes))
		for i, t := range vulnerability.ClientVisibleActivityTypes {
			args = append(args, string(t))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions,
			fmt.Sprintf("fa.activity_type IN (%s)", strings.Join(placeholders, ", ")),
			"(fa.activity_type NOT IN ('comment_added', 'comment_updated', 'comment_deleted') OR fa.changes->>'visibility' = 'client')")
	}

	if filter.Via != "" {
		if filter.ClientView {
			conditions = append(conditions, sqlFalse)
		} else {
			args = append(args, filter.Via)
			conditions = append(conditions, vialabel.MatchSQL("fa.via_id", "$1", fmt.Sprintf("$%d", len(args))))
		}
	}

	return strings.Join(conditions, " AND "), args
}

func (r *FindingActivityRepository) buildTenantWhereClause(filter vulnerability.FindingActivityFilter, tenantID shared.ID) (string, []any) {
	var conditions []string
	var args []any

	// Always filter by tenant_id
	args = append(args, tenantID.String())
	conditions = append(conditions, fmt.Sprintf("fa.tenant_id = $%d", len(args)))

	// Filter by activity types
	if len(filter.ActivityTypes) > 0 {
		placeholders := make([]string, len(filter.ActivityTypes))
		for i, t := range filter.ActivityTypes {
			args = append(args, string(t))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.activity_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by actor types
	if len(filter.ActorTypes) > 0 {
		placeholders := make([]string, len(filter.ActorTypes))
		for i, at := range filter.ActorTypes {
			args = append(args, string(at))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.actor_type IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by actor IDs
	if len(filter.ActorIDs) > 0 {
		placeholders := make([]string, len(filter.ActorIDs))
		for i, aid := range filter.ActorIDs {
			args = append(args, aid.String())
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.actor_id IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by sources
	if len(filter.Sources) > 0 {
		placeholders := make([]string, len(filter.Sources))
		for i, s := range filter.Sources {
			args = append(args, string(s))
			placeholders[i] = fmt.Sprintf("$%d", len(args))
		}
		conditions = append(conditions, fmt.Sprintf("fa.source IN (%s)", strings.Join(placeholders, ", ")))
	}

	// Filter by time range
	if filter.Since != nil {
		args = append(args, *filter.Since)
		conditions = append(conditions, fmt.Sprintf("fa.created_at >= $%d", len(args)))
	}

	if filter.Until != nil {
		args = append(args, *filter.Until)
		conditions = append(conditions, fmt.Sprintf("fa.created_at <= $%d", len(args)))
	}

	if filter.Via != "" {
		args = append(args, filter.Via)
		conditions = append(conditions, vialabel.MatchSQL("fa.via_id", "$1", fmt.Sprintf("$%d", len(args))))
	}

	return strings.Join(conditions, " AND "), args
}

// DeletedCommentIDs returns the comment ids (among commentIDs) that have a
// comment_deleted activity on the finding.
// Security: tenant and finding scope both apply.
func (r *FindingActivityRepository) DeletedCommentIDs(ctx context.Context, tenantID, findingID shared.ID, commentIDs []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(commentIDs) == 0 {
		return out, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT changes->>'comment_id'
		FROM finding_activities
		WHERE tenant_id = $1 AND finding_id = $2
		  AND activity_type = 'comment_deleted'
		  AND changes->>'comment_id' = ANY($3)`,
		tenantID.String(), findingID.String(), pq.Array(commentIDs))
	if err != nil {
		return nil, fmt.Errorf("failed to list deleted comments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan deleted comment: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// aiAgentActivitySource is the source of a timeline row an AI agent wrote.
const aiAgentActivitySource = "ai_agent"
