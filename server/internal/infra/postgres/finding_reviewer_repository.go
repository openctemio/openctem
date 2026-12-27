package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

func uuidArray(ids []shared.ID) any {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return pq.Array(out)
}

// FindingVerifiersAmong returns those of userIDs who may act now and hold
// findings:verify, people only.
func (r *FindingRepository) FindingVerifiersAmong(ctx context.Context, tenantID shared.ID, userIDs []shared.ID) (map[shared.ID]bool, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT m.user_id FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND m.user_id = ANY($2::uuid[]) AND `+vulnerability.FindingVerifierSQL,
		tenantID.String(), uuidArray(userIDs))
	if err != nil {
		return nil, fmt.Errorf("read who may verify: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID]bool{}
	for rows.Next() {
		var id shared.ID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan who may verify: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// FindingPeople reads the reviewer, the person whose AI works on it and the
// last triage decision of each of ids. Pentest findings name nobody here:
// their team is the campaign's. One statement for each of the three.
func (r *FindingRepository) FindingPeople(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingPeople, error) {
	out := make(map[shared.ID]vulnerability.FindingPeople, len(ids))
	for _, read := range []func(context.Context, shared.ID, []shared.ID, map[shared.ID]vulnerability.FindingPeople) error{
		r.readReviewers, r.readReviewerAI, r.readLastTriage,
	} {
		if err := read(ctx, tenantID, ids, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *FindingRepository) readReviewers(ctx context.Context, tenantID shared.ID, ids []shared.ID, out map[shared.ID]vulnerability.FindingPeople) error {
	rows, err := r.db.QueryContext(ctx, `
		SELECT f.id, f.reviewer_id, ru.name, COALESCE(ru.avatar_url, ''), f.reviewer_at, f.reviewer_by::text, COALESCE(bu.name, ''),
			EXISTS (SELECT 1 FROM tenant_members m
				JOIN users u ON u.id = m.user_id
				LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
				WHERE m.tenant_id = f.tenant_id AND m.user_id = f.reviewer_id AND `+vulnerability.FindingVerifierSQL+`)
		FROM findings f
		JOIN users ru ON ru.id = f.reviewer_id
		LEFT JOIN users bu ON bu.id = f.reviewer_by
		WHERE f.tenant_id = $1 AND f.id = ANY($2::uuid[]) AND f.source <> 'pentest'`,
		tenantID.String(), uuidArray(ids))
	if err != nil {
		return fmt.Errorf("read reviewers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id     shared.ID
			rev    vulnerability.FindingReviewer
			since  sql.NullTime
			by     sql.NullString
			byName string
		)
		if err := rows.Scan(&id, &rev.UserID, &rev.Name, &rev.AvatarURL, &since, &by, &byName, &rev.Able); err != nil {
			return fmt.Errorf("scan reviewer: %w", err)
		}
		rev.Since = since.Time
		if by.Valid {
			byID, err := shared.IDFromString(by.String)
			if err != nil {
				return err
			}
			rev.SetBy = &vulnerability.FindingPerson{UserID: byID, Name: byName}
		}
		p := out[id]
		p.Reviewer = &rev
		out[id] = p
	}
	return rows.Err()
}

// readReviewerAI names the first person who asked about the finding and still
// waits: whoever asks later joins that question.
func (r *FindingRepository) readReviewerAI(ctx context.Context, tenantID shared.ID, ids []shared.ID, out map[shared.ID]vulnerability.FindingPeople) error {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT ON (q.finding_id) q.finding_id, u.id, u.name
		FROM (SELECT t.finding_id, t.requested_by AS user_id, t.requested_at AS asked_at FROM ai_triage_results t
				WHERE t.tenant_id = $1 AND t.finding_id = ANY($2::uuid[]) AND t.status IN ('pending', 'processing') AND t.automation_cause IS NULL
			UNION ALL
			SELECT t.finding_id, w.user_id, w.asked_at FROM ai_triage_results t
				JOIN ai_triage_waiters w ON w.tenant_id = t.tenant_id AND w.run_id = t.id
				WHERE t.tenant_id = $1 AND t.finding_id = ANY($2::uuid[]) AND t.status IN ('pending', 'processing') AND t.automation_cause IS NULL) q
		JOIN users u ON u.id = q.user_id AND u.kind = 'person'
		JOIN findings f ON f.tenant_id = $1 AND f.id = q.finding_id AND f.source <> 'pentest'
		ORDER BY q.finding_id, q.asked_at, u.id`,
		tenantID.String(), uuidArray(ids))
	if err != nil {
		return fmt.Errorf("read whose AI checks: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id shared.ID
		var who vulnerability.FindingPerson
		if err := rows.Scan(&id, &who.UserID, &who.Name); err != nil {
			return fmt.Errorf("scan whose AI checks: %w", err)
		}
		p := out[id]
		p.ReviewerAI = &who
		out[id] = p
	}
	return rows.Err()
}

// readLastTriage reads who made the last triage decision. A finding that is new
// (again) has none: the timeline keeps the old one. triagedBySQL is the same
// rule for the filter.
func (r *FindingRepository) readLastTriage(ctx context.Context, tenantID shared.ID, ids []shared.ID, out map[shared.ID]vulnerability.FindingPeople) error {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT ON (d.finding_id) d.finding_id, d.id, d.actor_id, COALESCE(u.name, ''), d.created_at, d.decision
		FROM (SELECT a.finding_id, a.id, a.actor_id, a.created_at, `+vulnerability.TriageDecisionSQL("a")+` AS decision
			FROM finding_activities a WHERE a.tenant_id = $1 AND a.finding_id = ANY($2::uuid[])) d
		JOIN findings f ON f.tenant_id = $1 AND f.id = d.finding_id AND f.source <> 'pentest' AND f.status <> 'new'
		LEFT JOIN users u ON u.id = d.actor_id
		WHERE d.decision IS NOT NULL
		ORDER BY d.finding_id, d.created_at DESC, d.id DESC`,
		tenantID.String(), uuidArray(ids))
	if err != nil {
		return fmt.Errorf("read last triage decisions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id shared.ID
		var t vulnerability.FindingTriage
		if err := rows.Scan(&id, &t.EntryID, &t.By.UserID, &t.By.Name, &t.At, &t.Decision); err != nil {
			return fmt.Errorf("scan last triage decision: %w", err)
		}
		p := out[id]
		p.Triage = &t
		out[id] = p
	}
	return rows.Err()
}

// MoveReviewers puts to (nil: nobody) in the reviewer's place of each finding
// whose place still is as the move says, with its timeline entry, and returns
// those it moved. All or none on an error. reason is kept on the entry.
//
// row_version stays: the reviewer is no part of the finding's own write, so a
// person who has the finding open is not told that it changed.
func (r *FindingRepository) MoveReviewers(ctx context.Context, tenantID shared.ID, moves []vulnerability.ReviewerMove, to *shared.ID, by shared.ID, reason string) ([]shared.ID, error) {
	if len(moves) == 0 {
		return nil, nil
	}
	ids := make([]string, len(moves))
	from := make([]sql.NullString, len(moves))
	for i, m := range moves {
		ids[i] = m.FindingID.String()
		if m.From != nil {
			from[i] = sql.NullString{String: m.From.String(), Valid: true}
		}
	}
	var target any
	if to != nil {
		target = to.String()
		if reason == "" && *to == by {
			reason = vulnerability.ReviewerTaken
		}
	}
	var moved []shared.ID
	err := retryWriteConflict(ctx, func() error {
		moved = moved[:0]
		return r.db.Transaction(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `SELECT set_config('app.findings_keep_row_version', 'on', true)`); err != nil {
				return err
			}
			rows, err := tx.QueryContext(ctx, `
				WITH want AS (SELECT * FROM unnest($2::uuid[], $3::uuid[]) AS w(id, old)),
				locked AS (
					SELECT f.id, f.reviewer_id AS old FROM findings f JOIN want w ON w.id = f.id
					WHERE f.tenant_id = $1 AND f.source <> 'pentest' AND f.reviewer_id IS NOT DISTINCT FROM w.old
					ORDER BY f.id FOR UPDATE OF f),
				moved AS (
					UPDATE findings f SET reviewer_id = $4::uuid,
						reviewer_at = CASE WHEN $4::uuid IS NULL THEN NULL ELSE now() END,
						reviewer_by = CASE WHEN $4::uuid IS NULL THEN NULL ELSE $5::uuid END
					FROM locked l WHERE f.tenant_id = $1 AND f.id = l.id
						AND f.reviewer_id IS NOT DISTINCT FROM l.old AND l.old IS DISTINCT FROM $4::uuid
					RETURNING f.id, l.old),
				said AS (
					INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, changes, source)
					SELECT $1, m.id, CASE WHEN $4::uuid IS NULL THEN 'reviewer_cleared' ELSE 'reviewer_set' END, 'user', $5::uuid,
						jsonb_strip_nulls(jsonb_build_object(
							'reviewer_id', $4::text, 'reviewer_name', nu.name,
							'old_reviewer_id', m.old::text, 'old_reviewer_name', ou.name,
							'reason', NULLIF($6::text, ''))), 'api'
					FROM moved m LEFT JOIN users ou ON ou.id = m.old LEFT JOIN users nu ON nu.id = $4::uuid)
				SELECT id FROM moved`,
				tenantID.String(), pq.Array(ids), pq.Array(from), target, by.String(), reason)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id shared.ID
				if err := rows.Scan(&id); err != nil {
					return err
				}
				moved = append(moved, id)
			}
			return rows.Err()
		})
	})
	if err != nil {
		return nil, fmt.Errorf("move reviewers: %w", err)
	}
	return moved, nil
}

// inheritReviewer gives the finding that stays the reviewer of the one merged
// into it when it has none, with the timeline entry. A pentest finding gives
// and gets none.
func inheritReviewer(ctx context.Context, tx *sql.Tx, tenantID, survivorID, loserID string) error {
	if _, err := tx.ExecContext(ctx, `
		WITH moved AS (
			UPDATE findings s SET reviewer_id = l.reviewer_id, reviewer_at = l.reviewer_at, reviewer_by = l.reviewer_by
			FROM findings l
			WHERE s.id = $1::uuid AND s.tenant_id = $3 AND l.id = $2::uuid AND l.tenant_id = $3
			  AND s.source <> 'pentest' AND l.source <> 'pentest'
			  AND s.reviewer_id IS NULL AND l.reviewer_id IS NOT NULL
			RETURNING s.id, s.reviewer_id)
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, changes, source)
		SELECT $3, m.id, 'reviewer_set', 'system', jsonb_strip_nulls(jsonb_build_object(
			'reviewer_id', m.reviewer_id::text, 'reviewer_name', u.name, 'reason', 'merged', 'merged_from', $2::text)), 'auto'
		FROM moved m LEFT JOIN users u ON u.id = m.reviewer_id`,
		survivorID, loserID, tenantID); err != nil {
		return fmt.Errorf("inherit reviewer: %w", err)
	}
	return nil
}
