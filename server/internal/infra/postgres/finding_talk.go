package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const newestCommentsSQL = `
	SELECT f.id, n.total, n.internal, c.author_id, c.content, c.via_id IS NOT NULL, c.created_at
	FROM unnest($2::uuid[]) AS f(id)
	JOIN LATERAL (
		SELECT count(*) FILTER (WHERE NOT is_internal) AS total, count(*) FILTER (WHERE is_internal) AS internal
		FROM finding_comments WHERE tenant_id = $1 AND finding_id = f.id
	) n ON n.total + n.internal > 0
	LEFT JOIN LATERAL (
		SELECT id, author_id, content, via_id, created_at
		FROM finding_comments WHERE tenant_id = $1 AND finding_id = f.id AND NOT is_internal
		ORDER BY created_at DESC, id DESC LIMIT $3
	) c ON TRUE
	ORDER BY f.id, c.created_at, c.id`

// NewestComments reads the newest limit comments of each finding in one query.
// The caller has checked that the person may read the findings, and none is of
// a pentest campaign: the rule for its clients is not applied here.
func (r *FindingCommentRepository) NewestComments(ctx context.Context, tenantID shared.ID, findings []shared.ID, limit int) (map[shared.ID]vulnerability.NewestComments, error) {
	rows, err := r.db.QueryContext(ctx, newestCommentsSQL, tenantID.String(), pq.Array(sharedIDStrings(findings)), limit)
	if err != nil {
		return nil, fmt.Errorf("newest comments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[shared.ID]vulnerability.NewestComments, len(findings))
	for rows.Next() {
		var (
			finding, author, content sql.NullString
			total, internal          int
			via                      sql.NullBool
			at                       sql.NullTime
		)
		if err := rows.Scan(&finding, &total, &internal, &author, &content, &via, &at); err != nil {
			return nil, fmt.Errorf("newest comments: %w", err)
		}
		id, err := shared.IDFromString(finding.String)
		if err != nil {
			return nil, fmt.Errorf("newest comments: %w", err)
		}
		c := out[id]
		c.Total, c.Internal = total, internal
		if at.Valid {
			note := vulnerability.CommentNote{Content: content.String, ViaAgent: via.Bool, CreatedAt: at.Time.UTC()}
			if author.Valid {
				if note.AuthorID, err = shared.IDFromString(author.String); err != nil {
					return nil, fmt.Errorf("newest comments: %w", err)
				}
			}
			c.Notes = append(c.Notes, note)
		}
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
		if err := rows.Scan(&finding, &total, &s.Type, &s.ActorType, &s.ViaAgent, &s.OldStatus, &s.NewStatus, &s.OldSeverity, &s.NewSeverity, &s.CreatedAt); err != nil {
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
