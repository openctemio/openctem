package postgres

// Keeping a decision under review
// (server/docs/architecture/finding-status-lifecycle.md, "Keep the decision"):
// the open review flags of a decided finding, and the write that clears them
// when a person says the decision still holds.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// FindingDecisionKeepRepository implements vulnerability.DecisionKeepStore.
type FindingDecisionKeepRepository struct {
	db *DB
}

// NewFindingDecisionKeepRepository returns the repository.
func NewFindingDecisionKeepRepository(db *DB) *FindingDecisionKeepRepository {
	return &FindingDecisionKeepRepository{db: db}
}

var _ vulnerability.DecisionKeepStore = (*FindingDecisionKeepRepository)(nil)

// OpenDecisionReviews lists the finding's open review flags, oldest first.
// Only the signal names of the evidence are read (never values).
func (r *FindingDecisionKeepRepository) OpenDecisionReviews(ctx context.Context, tenantID, findingID shared.ID) ([]vulnerability.DecisionReview, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT reason, decision_status, raised_at,
		       CASE WHEN jsonb_typeof(evidence->'signals') = 'array'
		            THEN ARRAY(SELECT jsonb_array_elements_text(evidence->'signals')) ELSE '{}'::text[] END
		FROM finding_decision_reviews
		WHERE tenant_id = $1 AND finding_id = $2 AND cleared_at IS NULL
		ORDER BY raised_at, reason`, tenantID.String(), findingID.String())
	if err != nil {
		return nil, fmt.Errorf("list open decision reviews: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []vulnerability.DecisionReview{}
	for rows.Next() {
		var (
			d       vulnerability.DecisionReview
			status  string
			signals pq.StringArray
		)
		if err := rows.Scan(&d.Reason, &status, &d.RaisedAt, &signals); err != nil {
			return nil, fmt.Errorf("scan decision review: %w", err)
		}
		d.DecisionStatus = vulnerability.FindingStatus(status)
		d.Signals = []string(signals)
		out = append(out, d)
	}
	return out, rows.Err()
}

// KeepDecision clears every open review flag of the finding while it still
// holds its decision, with a decision_review timeline entry (action kept) and
// the audit row finding_approval.decision_kept, in one transaction. The
// finding row is locked first, so a status change racing it either lands
// before (the flags are cleared by the status trigger and nothing is left to
// keep) or after.
func (r *FindingDecisionKeepRepository) KeepDecision(ctx context.Context, in vulnerability.KeepDecisionInput) ([]string, error) {
	var cleared []string
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var status string
		err := tx.QueryRowContext(ctx, `SELECT status FROM findings WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			in.TenantID.String(), in.FindingID.String()).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return vulnerability.FindingNotFoundError(in.FindingID)
		}
		if err != nil {
			return fmt.Errorf("lock finding: %w", err)
		}
		if !vulnerability.IsDispositionedStatus(vulnerability.FindingStatus(status)) {
			return vulnerability.ErrNoOpenDecisionReview
		}
		if err := keeperMayKeep(ctx, tx, in); err != nil {
			return err
		}
		if cleared, err = clearDecisionReviews(ctx, tx, in); err != nil {
			return err
		}
		if len(cleared) == 0 {
			return vulnerability.ErrNoOpenDecisionReview
		}
		return recordDecisionKept(ctx, tx, in, status, cleared)
	})
	if err != nil {
		return nil, err
	}
	return cleared, nil
}

// clearDecisionReviews clears the finding's open review flags and returns
// their reasons.
func clearDecisionReviews(ctx context.Context, tx *sql.Tx, in vulnerability.KeepDecisionInput) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		UPDATE finding_decision_reviews SET cleared_at = NOW()
		WHERE tenant_id = $1 AND finding_id = $2 AND cleared_at IS NULL
		RETURNING reason`, in.TenantID.String(), in.FindingID.String())
	if err != nil {
		return nil, fmt.Errorf("clear decision reviews: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var cleared []string
	for rows.Next() {
		var reason string
		if err := rows.Scan(&reason); err != nil {
			return nil, fmt.Errorf("scan cleared review: %w", err)
		}
		cleared = append(cleared, reason)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("clear decision reviews: %w", err)
	}
	return cleared, nil
}

// keptEntry is what the timeline entry (changes) and the audit row
// (metadata, without the action and the note) record of a kept decision.
type keptEntry struct {
	Action         string   `json:"action,omitempty"`
	DecisionStatus string   `json:"decision_status"`
	Reasons        []string `json:"reasons"`
	Note           string   `json:"note,omitempty"`
}

// keeperMayKeep refuses the person who asked for the standing decision when
// it was approved by someone else: a decision two people made is kept by two
// people too (the asker and someone else), never by its asker alone. A
// decision its asker made alone (single person, or the sole member's own
// approval) may be kept by them; a duplicate has no request.
func keeperMayKeep(ctx context.Context, tx *sql.Tx, in vulnerability.KeepDecisionInput) error {
	var (
		requestedBy sql.NullString
		alone       bool
	)
	err := tx.QueryRowContext(ctx, `
		SELECT requested_by::text, COALESCE(single_person, false) OR COALESCE(self_approved, false)
		FROM finding_status_approvals
		WHERE tenant_id = $1 AND finding_id = $2 AND status = 'approved'
		ORDER BY approved_at DESC NULLS LAST, created_at DESC
		LIMIT 1`, in.TenantID.String(), in.FindingID.String()).Scan(&requestedBy, &alone)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the standing decision: %w", err)
	}
	if !alone && requestedBy.Valid && strings.EqualFold(requestedBy.String, in.ActorID.String()) {
		return vulnerability.ErrKeepNeedsAnotherPerson
	}
	return nil
}

func recordDecisionKept(ctx context.Context, tx *sql.Tx, in vulnerability.KeepDecisionInput, status string, cleared []string) error {
	changes, err := json.Marshal(keptEntry{Action: "kept", DecisionStatus: status, Reasons: cleared, Note: in.Note})
	if err != nil {
		return fmt.Errorf("marshal keep entry: %w", err)
	}
	msg := "The " + status + " decision was reviewed and kept"
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_id, actor_type, actor_name, changes, source, message)
		VALUES ($1, $2, $3, $4, 'user', $5, $6, 'manual', $7)`,
		in.TenantID.String(), in.FindingID.String(), string(vulnerability.ActivityDecisionReview), in.ActorID.String(),
		in.ActorEmail, changes, msg); err != nil {
		return fmt.Errorf("record kept decision: %w", err)
	}
	meta, err := json.Marshal(keptEntry{DecisionStatus: status, Reasons: cleared})
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_logs (id, tenant_id, actor_id, actor_email, action, resource_type, resource_id, result, severity, message, metadata, logged_at)
		VALUES (gen_random_uuid(), $1, $2, $3, $4, 'finding', $5, 'success', 'medium', $6, $7, $8)`,
		in.TenantID.String(), in.ActorID.String(), in.ActorEmail, string(audit.ActionFindingApprovalDecisionKept),
		in.FindingID.String(), msg, meta, time.Now().UTC()); err != nil {
		return fmt.Errorf("record keep audit: %w", err)
	}
	return nil
}
