package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const newestCommentsSQL = `
	SELECT f.id, n.total, c.author_id, c.content, c.via_id IS NOT NULL, c.mcp_grant_id IS NOT NULL AND c.mcp_grant_id = $4::uuid, c.created_at
	FROM unnest($2::uuid[]) AS f(id)
	JOIN LATERAL (
		SELECT count(*) AS total FROM finding_comments
		WHERE tenant_id = $1 AND finding_id = f.id AND (NOT is_internal OR mcp_grant_id = $4::uuid)
	) n ON n.total > 0
	JOIN LATERAL (
		SELECT id, author_id, content, via_id, mcp_grant_id, created_at FROM finding_comments
		WHERE tenant_id = $1 AND finding_id = f.id AND (NOT is_internal OR mcp_grant_id = $4::uuid)
		ORDER BY created_at DESC, id DESC LIMIT $3
	) c ON TRUE
	ORDER BY f.id, c.created_at, c.id`

// connectionArg is the connection as a parameter: NULL, equal to nothing, for none.
func connectionArg(id shared.ID) any {
	if id.IsZero() {
		return nil
	}
	return id.String()
}

// NewestComments reads the newest limit comments of each finding in one query.
// One for the organization only comes only when connection wrote it, and its
// text was not changed since.
// The caller has checked that the person may read the findings, and none is of
// a pentest campaign: the rule for its clients is not applied here.
func (r *FindingCommentRepository) NewestComments(ctx context.Context, tenantID shared.ID, findings []shared.ID, connection shared.ID, limit int) (map[shared.ID]vulnerability.NewestComments, error) {
	rows, err := r.db.QueryContext(ctx, newestCommentsSQL, tenantID.String(), pq.Array(sharedIDStrings(findings)), limit, connectionArg(connection))
	if err != nil {
		return nil, fmt.Errorf("newest comments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[shared.ID]vulnerability.NewestComments, len(findings))
	for rows.Next() {
		var (
			finding, author string
			total           int
			note            vulnerability.CommentNote
		)
		if err := rows.Scan(&finding, &total, &author, &note.Content, &note.ViaApplication, &note.Own, &note.CreatedAt); err != nil {
			return nil, fmt.Errorf("newest comments: %w", err)
		}
		id, err := shared.IDFromString(finding)
		if err != nil {
			return nil, fmt.Errorf("newest comments: %w", err)
		}
		if note.AuthorID, err = shared.IDFromString(author); err != nil {
			return nil, fmt.Errorf("newest comments: %w", err)
		}
		note.CreatedAt = note.CreatedAt.UTC()
		c := out[id]
		c.Total, c.Notes = total, append(c.Notes, note)
		out[id] = c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("newest comments: %w", err)
	}
	return out, nil
}

const newestStepsSQL = `
	SELECT f.id, n.total, a.activity_type, a.actor_type, a.via_id IS NOT NULL,
		COALESCE(a.changes->>'old_status', ''), COALESCE(a.changes->>'new_status', ''),
		COALESCE(a.changes->>'old_severity', ''), COALESCE(a.changes->>'new_severity', ''), a.created_at
	FROM unnest($2::uuid[]) AS f(id)
	JOIN LATERAL (
		SELECT count(*) AS total FROM finding_activities
		WHERE tenant_id = $1 AND finding_id = f.id AND activity_type = ANY($3)
	) n ON n.total > 0
	JOIN LATERAL (
		SELECT id, activity_type, actor_type, via_id, changes, created_at FROM finding_activities
		WHERE tenant_id = $1 AND finding_id = f.id AND activity_type = ANY($3)
		ORDER BY created_at DESC, id DESC LIMIT $4
	) a ON TRUE
	ORDER BY f.id, a.created_at, a.id`

// NewestSteps reads the newest limit steps of the types of each finding in one
// query, under the conditions of NewestComments.
func (r *FindingActivityRepository) NewestSteps(ctx context.Context, tenantID shared.ID, findings []shared.ID, types []vulnerability.ActivityType, limit int) (map[shared.ID]vulnerability.NewestSteps, error) {
	names := make([]string, 0, len(types))
	for _, t := range types {
		names = append(names, string(t))
	}
	rows, err := r.db.QueryContext(ctx, newestStepsSQL, tenantID.String(), pq.Array(sharedIDStrings(findings)), pq.Array(names), limit)
	if err != nil {
		return nil, fmt.Errorf("newest steps: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[shared.ID]vulnerability.NewestSteps, len(findings))
	for rows.Next() {
		var (
			finding string
			total   int
			s       vulnerability.ActivityStep
		)
		if err := rows.Scan(&finding, &total, &s.Type, &s.ActorType, &s.ViaApplication, &s.OldStatus, &s.NewStatus, &s.OldSeverity, &s.NewSeverity, &s.CreatedAt); err != nil {
			return nil, fmt.Errorf("newest steps: %w", err)
		}
		id, err := shared.IDFromString(finding)
		if err != nil {
			return nil, fmt.Errorf("newest steps: %w", err)
		}
		s.CreatedAt = s.CreatedAt.UTC()
		n := out[id]
		n.Total, n.Steps = total, append(n.Steps, s)
		out[id] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("newest steps: %w", err)
	}
	return out, nil
}

// Comment is one comment of a finding under the rule of NewestComments, nil
// when connection may not read it or it is not there.
func (r *FindingCommentRepository) Comment(ctx context.Context, tenantID, finding, comment, connection shared.ID) (*vulnerability.CommentNote, error) {
	var author string
	var note vulnerability.CommentNote
	err := r.db.QueryRowContext(ctx, `
		SELECT author_id, content, via_id IS NOT NULL, mcp_grant_id IS NOT NULL AND mcp_grant_id = $4::uuid, created_at
		FROM finding_comments
		WHERE tenant_id = $1 AND finding_id = $2 AND id = $3 AND (NOT is_internal OR mcp_grant_id = $4::uuid)`,
		tenantID.String(), finding.String(), comment.String(), connectionArg(connection)).
		Scan(&author, &note.Content, &note.ViaApplication, &note.Own, &note.CreatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil //nolint:nilnil // not there for this reader
	case err != nil:
		return nil, fmt.Errorf("read a comment: %w", err)
	}
	if note.AuthorID, err = shared.IDFromString(author); err != nil {
		return nil, fmt.Errorf("read a comment: %w", err)
	}
	return &note, nil
}
