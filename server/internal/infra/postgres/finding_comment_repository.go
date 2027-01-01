package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingCommentRepository handles finding comment persistence.
type FindingCommentRepository struct {
	db *DB
}

// NewFindingCommentRepository creates a new FindingCommentRepository.
func NewFindingCommentRepository(db *DB) *FindingCommentRepository {
	return &FindingCommentRepository{db: db}
}

// Create persists a new finding comment.
func (r *FindingCommentRepository) Create(ctx context.Context, comment *vulnerability.FindingComment) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	if comment.Conclusion() == nil && !comment.AboutAIResult() {
		return insertFindingComment(ctx, r.db, comment)
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error { return insertFindingCommentTx(ctx, tx, comment) })
}

// insertFindingCommentTx stores the comment with what it says of an AI's
// result: its own, or a person's judgement, which must not end that result.
func insertFindingCommentTx(ctx context.Context, tx *sql.Tx, c *vulnerability.FindingComment) error {
	if c.AboutAIResult() {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('openctem.keeps_ai_results', 'on', true)`); err != nil {
			return fmt.Errorf("keep the AI results: %w", err)
		}
	}
	if err := insertFindingComment(ctx, tx, c); err != nil {
		return err
	}
	a := c.Conclusion()
	if a == nil {
		return nil
	}
	if err := insertFindingAIResult(ctx, tx, findingAIResult{
		TenantID: c.TenantID(), FindingID: c.FindingID(), Source: aiResultOfComment, CommentID: c.ID(), Conclusion: *a, ConnectionID: c.ConnectionID(),
	}); err != nil {
		return err
	}
	return setAIOutcome(ctx, tx, c)
}

// setAIOutcome tells c what became of the result that came with it.
func setAIOutcome(ctx context.Context, tx *sql.Tx, c *vulnerability.FindingComment) error {
	out, err := aiOutcome(ctx, tx, c.TenantID(), c.FindingID(), c.ID())
	if err != nil {
		return err
	}
	c.SetAIOutcome(out)
	return nil
}

// CreateOnce implements vulnerability.FindingCommentRepository.
func (r *FindingCommentRepository) CreateOnce(ctx context.Context, c *vulnerability.FindingComment, within time.Duration) (*vulnerability.FindingComment, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('finding_comment:' || $1 || $2, 0))`,
		c.FindingID().String(), c.AuthorID().String()); err != nil {
		return nil, fmt.Errorf("lock the comments of a finding: %w", err)
	}
	// The same words with another conclusion are not the same comment. Nor are
	// they when what they said has ended since: the finding was checked again.
	// One that did not stand lasts as long as the result it answered.
	var result, knownBy, newEvidence any
	var needs []string
	if a := c.Conclusion(); a != nil {
		result, needs, knownBy, newEvidence = string(a.Result), a.Needs, string(a.KnownBy), a.NewEvidence
	}
	// The transaction carries the label of the agent it runs for.
	first, err := r.scanComment(tx.QueryRowContext(ctx, r.selectQuery()+`
		WHERE fc.tenant_id = $1 AND fc.finding_id = $2 AND fc.author_id = $3 AND fc.content = $4 AND fc.visibility = $5
		  AND fc.is_internal = $6 AND NOT fc.is_status_change AND fc.created_at > $7
		  AND fc.via_id IS NOT DISTINCT FROM NULLIF(current_setting('openctem.via_label', true), '')::uuid
		  AND NOT EXISTS (SELECT 1 FROM finding_ai_results r WHERE r.tenant_id = fc.tenant_id AND r.comment_id = fc.id
			AND (r.result, r.needs, COALESCE(r.known_by, ''), COALESCE(r.new_evidence, '')) IS DISTINCT FROM ($8::varchar, $9::text[], $10::varchar, $11::varchar))
		  AND ($8::varchar IS NULL OR EXISTS (SELECT 1 FROM finding_ai_results r WHERE r.tenant_id = fc.tenant_id AND r.comment_id = fc.id
			AND (r.ended_at IS NULL OR (r.ended_why IN ('agrees', 'earlier_stays') AND EXISTS (SELECT 1 FROM finding_ai_results e
				WHERE e.tenant_id = r.tenant_id AND e.finding_id = r.finding_id AND e.id = r.answers_id AND e.ended_at IS NULL)))))
		ORDER BY fc.created_at LIMIT 1`,
		c.TenantID().String(), c.FindingID().String(), c.AuthorID().String(), c.Content(), string(c.Visibility()), c.IsInternal(), c.CreatedAt().Add(-within),
		result, pq.Array(needs), knownBy, newEvidence))
	if err == nil {
		if err := setAIOutcome(ctx, tx, first); err != nil {
			return nil, err
		}
		return first, nil
	}
	if !errors.Is(err, shared.ErrNotFound) {
		return nil, err
	}
	if err := insertFindingCommentTx(ctx, tx, c); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	return nil, nil //nolint:nilnil // nothing was there before
}

func insertFindingComment(ctx context.Context, db interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, comment *vulnerability.FindingComment) error {
	query := `
		INSERT INTO finding_comments (
			id, tenant_id, finding_id, author_id, content,
			is_status_change, old_status, new_status,
			created_at, updated_at, is_internal, visibility, mcp_grant_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`

	_, err := db.ExecContext(ctx, query,
		comment.ID().String(),
		comment.TenantID().String(),
		comment.FindingID().String(),
		comment.AuthorID().String(),
		comment.Content(),
		comment.IsStatusChange(),
		nullFindingStatus(comment.OldStatus()),
		nullFindingStatus(comment.NewStatus()),
		comment.CreatedAt(),
		comment.UpdatedAt(),
		comment.IsInternal(),
		string(comment.Visibility()),
		connectionArg(comment.ConnectionID()),
	)

	if err != nil {
		return fmt.Errorf("failed to create finding comment: %w", err)
	}

	return nil
}

// GetByTenantAndID retrieves a comment scoped to (tenantID, commentID).
// The JOIN on findings ensures cross-tenant lookups return ErrNotFound
// even if the column tenant_id happens to be out of sync with the
// parent finding (defense in depth against trigger failure).
func (r *FindingCommentRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.FindingComment, error) {
	query := r.selectQuery() + `
		JOIN findings f ON f.id = fc.finding_id
		WHERE fc.id = $1 AND f.tenant_id = $2 AND fc.tenant_id = $2
	`
	row := r.db.QueryRowContext(ctx, query, id.String(), tenantID.String())
	return r.scanComment(row)
}

// Update updates an existing comment. The WHERE clause requires the
// row's tenant to match the caller's so a stale or cross-tenant
// commentID cannot slip through a bypassed service check. The new text is not
// what an AI application wrote any more, so its connection is forgotten.
func (r *FindingCommentRepository) Update(ctx context.Context, comment *vulnerability.FindingComment) error {
	query := `
		UPDATE finding_comments SET
			content = $2, updated_at = $3, mcp_grant_id = NULL
		WHERE id = $1 AND tenant_id = $4
	`

	result, err := r.db.ExecContext(ctx, query,
		comment.ID().String(),
		comment.Content(),
		comment.UpdatedAt(),
		comment.TenantID().String(),
	)

	if err != nil {
		return fmt.Errorf("failed to update finding comment: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("%w: comment not found", shared.ErrNotFound)
	}

	return nil
}

// Delete removes a comment, scoped to the caller's tenant. Matches the
// pattern of Update — rows-affected check gives IDOR detection at the
// storage boundary even if an upstream layer bypasses tenant scoping.
func (r *FindingCommentRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	query := `DELETE FROM finding_comments WHERE id = $1 AND tenant_id = $2`

	result, err := r.db.ExecContext(ctx, query, id.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("failed to delete finding comment: %w", err)
	}

	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}

	if rowsAffected == 0 {
		return fmt.Errorf("%w: comment not found", shared.ErrNotFound)
	}

	return nil
}

// ListByFinding returns all comments for a finding, scoped to the tenant: a
// finding id of another tenant returns no rows.
func (r *FindingCommentRepository) ListByFinding(ctx context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingComment, error) {
	query := r.selectQuery() + " WHERE fc.finding_id = $1 AND fc.tenant_id = $2 ORDER BY fc.created_at ASC, fc.id ASC"

	rows, err := r.db.QueryContext(ctx, query, findingID.String(), tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to query finding comments: %w", err)
	}
	defer rows.Close()

	var comments []*vulnerability.FindingComment
	for rows.Next() {
		comment, err := r.scanCommentFromRows(rows)
		if err != nil {
			return nil, err
		}
		comments = append(comments, comment)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read finding comments: %w", err)
	}

	return comments, nil
}

// CountByFinding returns the comment count for a finding, scoped to the tenant.
func (r *FindingCommentRepository) CountByFinding(ctx context.Context, tenantID, findingID shared.ID) (int, error) {
	query := `SELECT COUNT(*) FROM finding_comments WHERE finding_id = $1 AND tenant_id = $2`

	var count int
	err := r.db.QueryRowContext(ctx, query, findingID.String(), tenantID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count comments: %w", err)
	}

	return count, nil
}

// Helper methods

func (r *FindingCommentRepository) selectQuery() string {
	return `
		SELECT fc.id, fc.tenant_id, fc.finding_id, fc.author_id,
			COALESCE(u.name, '') as author_name,
			COALESCE(u.email, '') as author_email,
			fc.content, fc.is_status_change, fc.old_status, fc.new_status,
			fc.created_at, fc.updated_at, fc.is_internal, fc.visibility
		FROM finding_comments fc
		LEFT JOIN users u ON fc.author_id = u.id
	`
}

func (r *FindingCommentRepository) scanComment(row *sql.Row) (*vulnerability.FindingComment, error) {
	comment, err := r.doScan(row.Scan)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: comment not found", shared.ErrNotFound)
		}
		return nil, fmt.Errorf("failed to scan finding comment: %w", err)
	}
	return comment, nil
}

func (r *FindingCommentRepository) scanCommentFromRows(rows *sql.Rows) (*vulnerability.FindingComment, error) {
	return r.doScan(rows.Scan)
}

func (r *FindingCommentRepository) doScan(scan func(dest ...any) error) (*vulnerability.FindingComment, error) {
	var (
		idStr          string
		tenantIDStr    string
		findingIDStr   string
		authorIDStr    string
		authorName     string
		authorEmail    string
		content        string
		isStatusChange bool
		oldStatus      sql.NullString
		newStatus      sql.NullString
		createdAt      time.Time
		updatedAt      time.Time
		isInternal     bool
		visibility     string
	)

	err := scan(
		&idStr, &tenantIDStr, &findingIDStr, &authorIDStr,
		&authorName, &authorEmail,
		&content, &isStatusChange, &oldStatus, &newStatus,
		&createdAt, &updatedAt, &isInternal, &visibility,
	)
	if err != nil {
		return nil, err
	}

	parsedID, err := shared.IDFromString(idStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse id: %w", err)
	}

	parsedTenantID, err := shared.IDFromString(tenantIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse tenant_id: %w", err)
	}

	parsedFindingID, err := shared.IDFromString(findingIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse finding_id: %w", err)
	}

	parsedAuthorID, err := shared.IDFromString(authorIDStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse author_id: %w", err)
	}

	var parsedOldStatus, parsedNewStatus vulnerability.FindingStatus
	if oldStatus.Valid {
		parsedOldStatus, _ = vulnerability.ParseFindingStatus(oldStatus.String)
	}
	if newStatus.Valid {
		parsedNewStatus, _ = vulnerability.ParseFindingStatus(newStatus.String)
	}

	comment := vulnerability.ReconstituteFindingComment(
		parsedID,
		parsedTenantID,
		parsedFindingID,
		parsedAuthorID,
		authorName,
		authorEmail,
		content,
		isStatusChange,
		parsedOldStatus,
		parsedNewStatus,
		createdAt,
		updatedAt,
	)
	comment.SetInternal(isInternal)
	comment.SetVisibility(vulnerability.CommentVisibility(visibility))
	return comment, nil
}

// Helper function for nullable finding status
func nullFindingStatus(status vulnerability.FindingStatus) interface{} {
	if status == "" {
		return nil
	}
	return status.String()
}
