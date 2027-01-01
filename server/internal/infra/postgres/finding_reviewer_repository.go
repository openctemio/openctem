package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingVerifiersAmong returns those of userIDs who may act now and hold
// findings:verify, people only.
func (r *FindingRepository) FindingVerifiersAmong(ctx context.Context, tenantID shared.ID, userIDs []shared.ID) (map[shared.ID]bool, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT m.user_id FROM tenant_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN v_user_effective_role ver ON ver.user_id = m.user_id AND ver.tenant_id = m.tenant_id
		WHERE m.tenant_id = $1 AND m.user_id = ANY($2::uuid[]) AND `+vulnerability.FindingVerifierSQL,
		tenantID.String(), idArray(userIDs))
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

// peopleFactsSQL answers vulnerability.FindingPeople. Pentest findings name
// nobody here: their team is the campaign's.
func peopleFactsSQL(tenant string) []string {
	return []string{reviewerFactSQL, reviewerAIFactSQL, lastTriageFactSQL(tenant), lastChangeFactSQL(tenant)}
}

// reviewerFactSQL reads the reviewer of each finding of the page.
//
// sqlgate:optional: page is the CTE that namedPageSQL puts in front of this
// part; the whole statement runs in the FindingPeople database tests.
const reviewerFactSQL = `SELECT f.id, json_build_object('Reviewer', json_build_object('UserID', f.reviewer_id, 'Since', f.reviewer_at,
			'SetBy', CASE WHEN f.reviewer_by IS NOT NULL THEN json_build_object('UserID', f.reviewer_by) END)), ARRAY[f.reviewer_id, f.reviewer_by]
		FROM page f WHERE f.reviewer_id IS NOT NULL AND f.source <> 'pentest'`

// reviewerAIFactSQL names those who asked about the finding and still wait,
// the first one first: whoever asks later joins that question.
//
// sqlgate:optional: page is the CTE of namedPageSQL, as above.
const reviewerAIFactSQL = `SELECT f.id, json_build_object('AskedAI', json_agg(q.user_id ORDER BY q.asked_at, q.user_id)), array_agg(q.user_id)
		FROM page f
		JOIN ai_triage_results t ON t.tenant_id = f.tenant_id AND t.finding_id = f.id AND t.status IN ('pending', 'processing') AND t.automation_cause IS NULL
		CROSS JOIN LATERAL (SELECT t.requested_by AS user_id, t.requested_at AS asked_at
			UNION ALL SELECT w.user_id, w.asked_at FROM ai_triage_waiters w WHERE w.tenant_id = t.tenant_id AND w.run_id = t.id) q
		WHERE f.source <> 'pentest' AND q.user_id IS NOT NULL GROUP BY f.id`

// lastTriageFactSQL answers who made the last triage decision and the AI that
// made it for them; no client of a campaign reads these findings, so the label
// needs no rule of its own. A finding that is new (again) has none, nor one
// reopened after the decision: the timeline keeps the old one. A reopening is
// looked for in the same pass as the decision. triagedBySQL is the same rule
// for the filter.
func lastTriageFactSQL(tenant string) string {
	return `SELECT f.id, json_build_object('Triage', json_build_object('By', json_build_object('UserID', t.actor_id),
			'At', t.created_at, 'Decision', t.decision, 'Via', ` + labelJSONSQL("t.created_at") + `)), ARRAY[t.actor_id, l.person_id]
		FROM page f
		JOIN LATERAL (SELECT d.* FROM (SELECT a.id, a.actor_id, a.created_at, a.via_id, ` + vulnerability.TriageDecisionSQL("a") + ` AS decision,
					` + vulnerability.ReopenSQL("a") + ` AS reopens
				FROM finding_activities a WHERE a.tenant_id = ` + tenant + ` AND a.finding_id = f.id) d
			WHERE d.reopens OR d.decision IS NOT NULL
			ORDER BY d.created_at DESC, (d.decision IS NOT NULL) DESC, d.id DESC LIMIT 1) t ON t.decision IS NOT NULL
		LEFT JOIN via_labels l ON l.tenant_id = ` + tenant + ` AND l.id = t.via_id
		WHERE f.source <> 'pentest' AND f.status <> 'new'`
}

// FindingPeople reads whom each of ids names (peopleFactsSQL), in one
// statement.
func (r *FindingRepository) FindingPeople(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingPeople, error) {
	return r.findingPeople(ctx, tenantID, ids, peopleFactsSQL("$1::uuid"))
}

func (r *FindingRepository) findingPeople(ctx context.Context, tenantID shared.ID, ids []shared.ID, parts []string, more ...string) (map[shared.ID]vulnerability.FindingPeople, error) {
	facts, err := r.readPageFacts(ctx, namedPageSQL("$1::uuid", "$2::uuid[]", parts, more...), tenantID.String(), idArray(ids))
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]vulnerability.FindingPeople, len(facts))
	for id, f := range facts {
		out[id] = f.FindingPeople
	}
	return out, nil
}

// FindingPeopleSteps is FindingPeople with who took each step since the last
// reopen. It is what one finding shows; lists do not pay for it.
func (r *FindingRepository) FindingPeopleSteps(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingPeople, error) {
	return r.findingPeople(ctx, tenantID, ids, append(peopleFactsSQL("$1::uuid"), stepFactsSQL("$1::uuid")...), roundAtColumn("$1::uuid"))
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
