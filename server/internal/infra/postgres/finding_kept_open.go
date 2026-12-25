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

// "Keep open" (docs/architecture/finding-verification-plan.md, "Kept open"): a
// person looked at the evidence of a proposed closing and decided that the
// finding stays. The finding carries the time of that evidence
// (findings.kept_open_evidence_at); person, time, reason and note stay in the
// decided proposal. keptOpenSQL says while it holds.

// dismissProposalsSQL keeps the findings of the pending proposals open: the
// finding takes the evidence time, its default branch counts it as open again,
// the proposal records the decision and the timeline says who and why. A
// finding that was closed meanwhile is left alone and its proposal is not
// decided. The branch row is written also when it is open, so a run that marks
// it at the same moment is waited for.
func dismissProposalsSQL(scope string) string {
	return `
		WITH ` + findingLockCTE("findings f JOIN finding_closure_proposals p ON p.tenant_id = f.tenant_id AND p.finding_id = f.id",
		`p.tenant_id = $1 AND p.state = 'pending' AND p.id = ANY($2::uuid[])
				AND f.status IN `+stillOpenSQL+` AND `+scope) + `, kept AS (
			UPDATE findings f
			SET kept_open_evidence_at = p.evidence_at
			FROM locked l, finding_closure_proposals p
			WHERE f.tenant_id = $1 AND f.id = l.locked_id AND f.status IN ` + stillOpenSQL + `
				AND p.tenant_id = $1 AND p.finding_id = f.id AND p.state = 'pending' AND p.id = ANY($2::uuid[])
			RETURNING f.id, p.id AS proposal_id
		), branch AS (
			UPDATE finding_branch_occurrences o
			SET status = 'open', resolved_at = NULL, resolved_reason = NULL, updated_at = NOW()
			FROM kept k, repository_branches b
			WHERE o.tenant_id = $1 AND o.finding_id = k.id AND b.id = o.branch_id AND b.is_default
				AND (o.status = 'open' OR (o.status = 'auto_fixed' AND o.resolved_reason = 'not_seen_in_scan'))
		), noted AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, actor_name, changes, source, message)
			SELECT $1, k.id, '` + string(vulnerability.ActivityDecisionReview) + `', 'user', $3::uuid, $6,
				jsonb_build_object('event', 'kept_open', 'reason', $4::text, 'note', $5::text), 'closure_review', 'Kept open'
			FROM kept k
		)
		UPDATE finding_closure_proposals p
		SET state = 'dismissed', decided_by = $3::uuid, decided_at = now(), reason = $4, note = $5
		FROM kept k
		WHERE p.tenant_id = $1 AND p.id = k.proposal_id
		RETURNING p.id::text, p.finding_id::text, p.method`
}

// KeptOpen returns the choice that keeps the finding open, or nil when none
// holds. The decision of a finding merged into this one counts for it.
func (r *FindingRepository) KeptOpen(ctx context.Context, tenantID, findingID shared.ID) (*vulnerability.KeptOpen, error) {
	var (
		k      vulnerability.KeptOpen
		by     sql.NullString
		reason string
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT p.decided_by::text, COALESCE(u.name, ''), COALESCE(p.decided_at, p.evidence_at), p.reason, p.note
		FROM findings f
		JOIN finding_closure_proposals p ON p.tenant_id = f.tenant_id AND p.state = 'dismissed'
			AND p.finding_id IN (SELECT f.id UNION ALL
				SELECT d.id FROM findings d WHERE d.tenant_id = f.tenant_id AND d.duplicate_of = f.id)
		LEFT JOIN users u ON u.id = p.decided_by
		WHERE f.tenant_id = $1 AND f.id = $2 AND f.status IN `+stillOpenSQL+` AND `+keptOpenSQL("f")+`
		ORDER BY p.decided_at DESC
		LIMIT 1`, tenantID.String(), findingID.String()).Scan(&by, &k.ByName, &k.At, &reason, &k.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read kept open: %w", err)
	}
	if by.Valid {
		k.By, _ = shared.IDFromString(by.String)
	}
	k.Reason = vulnerability.ClosureDismissReason(reason)
	return &k, nil
}

// EndKeptOpen takes a "Keep open" back, with its timeline entry. The finding
// stays open; the next run judges it as usual. False when none holds.
func (r *FindingRepository) EndKeptOpen(ctx context.Context, tenantID, findingID, actorID shared.ID, actorName string) (bool, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `
		WITH ended AS (
			UPDATE findings f SET kept_open_evidence_at = NULL
			WHERE f.tenant_id = $1 AND f.id = $2 AND f.status IN `+stillOpenSQL+` AND `+keptOpenSQL("f")+`
			RETURNING f.id
		), noted AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_id, actor_name, changes, source, message)
			SELECT $1, e.id, '`+string(vulnerability.ActivityDecisionReview)+`', 'user', $3::uuid, $4,
				jsonb_build_object('event', 'kept_open_ended'), 'closure_review', 'No longer kept open'
			FROM ended e
		)
		SELECT count(*) FROM ended`, tenantID.String(), findingID.String(), actorID.String(), actorName).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("end kept open: %w", err)
	}
	return n == 1, nil
}

// CountClosedDespiteKeptOpen counts the organization's findings that a rule of
// the platform closed as fixed after a person kept them open, and that no scan
// saw after the evidence that person judged. It reads only: what to do about
// them is the organization's decision.
func (r *FindingRepository) CountClosedDespiteKeptOpen(ctx context.Context, tenantID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, closedDespiteKeptOpenSQL, pq.Array([]string{tenantID.String()})).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count findings closed despite keep open: %w", err)
	}
	return n, nil
}

const closedDespiteKeptOpenSQL = `
	SELECT count(DISTINCT f.id)
	FROM finding_closure_proposals p
	JOIN findings f ON f.id = p.finding_id AND (f.tenant_id = p.tenant_id) IS TRUE
	WHERE p.tenant_id = ANY($1::uuid[]) AND p.state = 'dismissed'
		AND f.status = 'resolved' AND f.closure_reason = 'fixed' AND f.resolved_by IS NULL
		AND f.resolved_at > p.decided_at
		AND COALESCE(f.last_seen_at, f.created_at) <= p.evidence_at`
