package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/campaignaccess"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"

	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// FindingApprovalRepository implements vulnerability.ApprovalRepository using PostgreSQL.
type FindingApprovalRepository struct {
	db *DB
}

// NewFindingApprovalRepository creates a new FindingApprovalRepository.
func NewFindingApprovalRepository(db *DB) *FindingApprovalRepository {
	return &FindingApprovalRepository{db: db}
}

// Create persists a new approval request.
func (r *FindingApprovalRepository) Create(ctx context.Context, a *vulnerability.Approval) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	query := `
		INSERT INTO finding_status_approvals (
			id, tenant_id, finding_id, requested_status, requested_by,
			justification, status, expires_at, version, created_at, requested_by_actor, decide_by, closure_reason,
			tier, risk_class, required_approvals, policy_eval, requested_via, ai_read
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
	`

	var requestedBy any
	if !a.RequestedBy.IsZero() {
		requestedBy = a.RequestedBy.String()
	}
	_, err := r.db.ExecContext(ctx, query,
		a.ID.String(), a.TenantID.String(), a.FindingID.String(),
		a.RequestedStatus, requestedBy,
		a.Justification, string(a.Status), a.ExpiresAt, a.Version, a.CreatedAt,
		nullString(a.RequestedByActor), a.DecideBy, nullString(a.ClosureReason.String()),
		nullString(a.Tier), nullString(a.RiskClass), nullRequired(a), nullJSON(a.PolicyEval),
		nullString(a.RequestedVia), nullString(string(a.AIRead)),
	)
	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return vulnerability.ErrPendingRequestExists
		}
		return fmt.Errorf("failed to create approval: %w", err)
	}

	return nil
}

// GetByTenantAndID retrieves an approval by tenant and ID.
func (r *FindingApprovalRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Approval, error) {
	query := r.selectQuery() + " WHERE id = $1 AND tenant_id = $2"
	row := r.db.QueryRowContext(ctx, query, id.String(), tenantID.String())
	return r.scanApproval(row)
}

// ListByFinding retrieves all approvals for a finding.
func (r *FindingApprovalRepository) ListByFinding(ctx context.Context, tenantID, findingID shared.ID) ([]*vulnerability.Approval, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND finding_id = $2 ORDER BY created_at DESC"
	rows, err := r.db.QueryContext(ctx, query, tenantID.String(), findingID.String())
	if err != nil {
		return nil, fmt.Errorf("failed to list approvals by finding: %w", err)
	}
	defer rows.Close()

	approvals := make([]*vulnerability.Approval, 0)
	for rows.Next() {
		a, err := r.scanApprovalFromRows(rows)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, a)
	}

	return approvals, rows.Err()
}

// approvalWhere is the tenant (and, for a restricted caller, data-scope)
// condition of an approval list; args start with the tenant id. The scope
// mirrors datascope.FilterFindings: the approval's finding must sit on an
// asset in the user's scope.
func approvalWhere(tenantID shared.ID, scope *shared.DataScope) (string, []any) {
	where := "a.tenant_id = $1"
	args := []any{tenantID.String()}
	if scope != nil {
		cond, scopeArgs := dataScopeCondAt("f.asset_id", scope, len(args)+1)
		args = append(args, scopeArgs...)
		where += ` AND a.finding_id IN (SELECT f.id FROM findings f WHERE f.tenant_id = $1 AND ` + cond + `)`
	}
	return where, args
}

// approvalListWhere is approvalWhere plus the pentest visibility of the
// filter's viewer: the condition every approval list and count shares.
func approvalListWhere(tenantID shared.ID, filter vulnerability.ApprovalFilter, scope *shared.DataScope) (string, []any) {
	where, args := approvalWhere(tenantID, scope)
	if filter.PentestViewerID != nil {
		// A pentest finding's approval (its reason, the finding title) is
		// shown only to its campaign team, a client once published.
		args = append(args, filter.PentestViewerID.String())
		where += ` AND a.finding_id IN (SELECT f.id FROM findings f WHERE f.tenant_id = $1 AND (f.source <> 'pentest' OR ` +
			campaignaccess.FindingVisibleSQL("f", "$1", fmt.Sprintf("$%d", len(args))) + `))`
	}
	if filter.Via != "" {
		if filter.PentestViewerID != nil {
			where += ` AND NOT EXISTS (SELECT 1 FROM findings cf WHERE cf.id = a.finding_id AND cf.tenant_id = $1 AND ` +
				campaignaccess.ClientFindingSQL("cf", "$1", fmt.Sprintf("$%d", len(args))) + `)`
		}
		args = append(args, filter.Via)
		where += " AND " + vialabel.MatchSQL("a.via_id", "$1", fmt.Sprintf("$%d", len(args)))
	}
	return where, args
}

// countApprovalQueues counts the pending requests of both personal queues of
// the caller bound at $callerArg, under where. Review is pending by its own
// condition; requested counts the caller's pending requests.
func (r *FindingApprovalRepository) countApprovalQueues(ctx context.Context, where string, args []any, callerArg int,
	filter vulnerability.ApprovalFilter,
) (map[vulnerability.ApprovalQueue]int64, error) {
	review := approvalQueueCond(vulnerability.ApprovalQueueReview, callerArg, filter)
	requested := approvalQueueCond(vulnerability.ApprovalQueueRequested, callerArg, filter)
	var nReview, nRequested int64
	if err := r.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FILTER (WHERE "+review+"), COUNT(*) FILTER (WHERE a.status = 'pending' AND "+requested+
			") FROM finding_status_approvals a WHERE "+where, args...).Scan(&nReview, &nRequested); err != nil {
		return nil, fmt.Errorf("failed to count approval queues: %w", err)
	}
	return map[vulnerability.ApprovalQueue]int64{
		vulnerability.ApprovalQueueReview:    nReview,
		vulnerability.ApprovalQueueRequested: nRequested,
	}, nil
}

// CountQueues counts the pending requests of the caller's two personal
// queues (review, requested) with one statement: the queue_counts a queue
// page of List carries, under the same tenant, data scope and pentest
// visibility, without reading a page.
func (r *FindingApprovalRepository) CountQueues(ctx context.Context, tenantID shared.ID, filter vulnerability.ApprovalFilter, scope *shared.DataScope) (map[vulnerability.ApprovalQueue]int64, error) {
	if filter.CallerID == nil {
		return nil, fmt.Errorf("%w: a personal queue needs the caller", shared.ErrValidation)
	}
	where, args := approvalListWhere(tenantID, filter, scope)
	args = append(args, filter.CallerID.String())
	return r.countApprovalQueues(ctx, where, args, len(args), filter)
}

// CountToDecide counts the decisions waiting for filter.CallerID: the single
// requests of their review queue and the group exceptions they may decide
// (one each, however many findings). With selfApprove (the sole member of an
// organization approves their own requests) their own pending requests and
// groups count too.
func (r *FindingApprovalRepository) CountToDecide(ctx context.Context, tenantID shared.ID, filter vulnerability.ApprovalFilter,
	scope *shared.DataScope, selfApprove bool,
) (int64, error) {
	if filter.CallerID == nil {
		return 0, fmt.Errorf("%w: a personal queue needs the caller", shared.ErrValidation)
	}
	if !filter.CallerCanApprove {
		return 0, nil
	}
	where, args := approvalListWhere(tenantID, filter, scope)
	args = append(args, filter.CallerID.String())
	caller := fmt.Sprintf("$%d::uuid", len(args))
	cond := approvalQueueCond(vulnerability.ApprovalQueueReview, len(args), filter)
	if selfApprove {
		cond = "(" + cond + ` OR (a.status = 'pending' AND a.batch_id IS NULL
			AND (a.decide_by IS NULL OR a.decide_by > now())
			AND COALESCE(a.requested_via, '') = ''
			AND (a.requested_by = ` + caller + ` OR ` + workGiverSQL("a") + ` = ` + caller + `::text)))`
	}
	var singles int64
	if err := r.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM finding_status_approvals a WHERE "+where+" AND "+cond,
		args...).Scan(&singles); err != nil {
		return 0, fmt.Errorf("failed to count approvals to decide: %w", err)
	}
	groups, err := r.countBatchesToDecide(ctx, tenantID, filter, scope, selfApprove)
	if err != nil {
		return 0, err
	}
	return singles + groups, nil
}

// List returns a tenant's approvals, newest first, filtered by status (empty
// = every status) and, for a restricted caller, by data scope. Total and the
// per-status counts use the same tenant and scope condition.
func (r *FindingApprovalRepository) List(ctx context.Context, tenantID shared.ID, filter vulnerability.ApprovalFilter, page pagination.Pagination, scope *shared.DataScope) (vulnerability.ApprovalPage, error) {
	where, args := approvalListWhere(tenantID, filter, scope)

	var queueCounts map[vulnerability.ApprovalQueue]int64
	if filter.Queue != "" {
		if filter.CallerID == nil {
			return vulnerability.ApprovalPage{}, fmt.Errorf("%w: a personal queue needs the caller", shared.ErrValidation)
		}
		args = append(args, filter.CallerID.String())
		callerArg := len(args)
		var err error
		if queueCounts, err = r.countApprovalQueues(ctx, where, args, callerArg, filter); err != nil {
			return vulnerability.ApprovalPage{}, err
		}
		where += " AND " + approvalQueueCond(filter.Queue, callerArg, filter)
	}

	counts := make(map[vulnerability.ApprovalStatus]int64, len(vulnerability.ApprovalStatuses))
	countRows, err := r.db.QueryContext(ctx,
		"SELECT a.status, COUNT(*) FROM finding_status_approvals a WHERE "+where+" GROUP BY a.status", args...)
	if err != nil {
		return vulnerability.ApprovalPage{}, fmt.Errorf("failed to count approvals: %w", err)
	}
	defer countRows.Close()
	var all int64
	for countRows.Next() {
		var st string
		var n int64
		if err := countRows.Scan(&st, &n); err != nil {
			return vulnerability.ApprovalPage{}, fmt.Errorf("failed to scan approval count: %w", err)
		}
		counts[vulnerability.ApprovalStatus(st)] = n
		all += n
	}
	if err := countRows.Err(); err != nil {
		return vulnerability.ApprovalPage{}, fmt.Errorf("failed to count approvals: %w", err)
	}

	total := all
	if filter.Status != "" {
		args = append(args, string(filter.Status))
		where += fmt.Sprintf(" AND a.status = $%d", len(args))
		total = counts[filter.Status]
	}
	args = append(args, page.Limit(), page.Offset())
	query := r.selectQuery() + " WHERE " + where +
		fmt.Sprintf(" ORDER BY a.created_at DESC, a.id DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return vulnerability.ApprovalPage{}, fmt.Errorf("failed to list approvals: %w", err)
	}
	defer rows.Close()

	// Pre-allocate at the const cold-cap max so make() has ZERO
	// user-influenced size input (CodeQL go/unsafe-slice-allocation keeps
	// page.Limit() tainted even after the bounds clamp).
	const maxApprovalsCap = 100
	approvals := make([]*vulnerability.Approval, 0, maxApprovalsCap)
	for rows.Next() {
		a, err := r.scanApprovalFromRows(rows)
		if err != nil {
			return vulnerability.ApprovalPage{}, err
		}
		approvals = append(approvals, a)
	}
	if err := rows.Err(); err != nil {
		return vulnerability.ApprovalPage{}, fmt.Errorf("failed to iterate approvals: %w", err)
	}

	return vulnerability.ApprovalPage{
		Result:       pagination.NewResult(approvals, total, page),
		StatusCounts: counts,
		QueueCounts:  queueCounts,
	}, nil
}

// approvalQueueCond is the condition of one personal queue for the caller
// bound at $callerArg ($1 is the tenant). Review mirrors who the approval
// policy lets sign: not the requester, not someone who signed already, not
// an owner of the finding's asset, not the person who gave an AI agent that
// work and, under a policy that says so, not the finding's assignee; a group
// exception's request and one past its decide-by time cannot be decided
// alone, so they are left out. Without the approve permission the caller
// reviews nothing.
func approvalQueueCond(q vulnerability.ApprovalQueue, callerArg int, filter vulnerability.ApprovalFilter) string {
	caller := fmt.Sprintf("$%d::uuid", callerArg)
	switch q {
	case vulnerability.ApprovalQueueReview:
		if !filter.CallerCanApprove {
			// Still names the caller's parameter: the statement binds it.
			return "(FALSE AND a.requested_by = " + caller + ")"
		}
		assignee := ""
		if filter.ExcludeAssignee {
			assignee = `
			AND NOT EXISTS (SELECT 1 FROM findings fa
				WHERE fa.tenant_id = $1 AND fa.id = a.finding_id AND fa.assigned_to = ` + caller + `)`
		}
		return `(a.status = 'pending' AND a.batch_id IS NULL
			AND (a.decide_by IS NULL OR a.decide_by > now())
			AND a.requested_by IS DISTINCT FROM ` + caller + `
			AND NOT EXISTS (SELECT 1 FROM approval_signoffs s
				WHERE s.tenant_id = a.tenant_id AND s.subject_type = 'finding_approval'
				  AND s.subject_id = a.id AND s.user_id = ` + caller + `)
			AND NOT EXISTS (SELECT 1 FROM findings fo
				WHERE fo.tenant_id = $1 AND fo.id = a.finding_id AND fo.asset_id IS NOT NULL
				  AND ` + caller + ` IN (` + fmt.Sprintf(assetOwnersSQL, "fo.asset_id") + `))
			AND ` + workGiverSQL("a") + ` IS DISTINCT FROM ` + caller + `::text` + assignee + `)`
	case vulnerability.ApprovalQueueRequested:
		return "(a.requested_by = " + caller + ")"
	}
	return "FALSE"
}

// Update updates an approval.
func (r *FindingApprovalRepository) Update(ctx context.Context, a *vulnerability.Approval) error {
	query := `
		UPDATE finding_status_approvals SET
			status = $2,
			approved_by = $3,
			approved_at = $4,
			rejected_by = $5,
			rejected_at = $6,
			rejection_reason = $7,
			version = $8
		WHERE id = $1 AND version = $9 AND tenant_id = $10
		  -- A request past its decide-by time can no longer be rejected (the
		  -- expiry job expires it); the database decides, not the caller's clock.
		  AND NOT ($2 = 'rejected' AND decide_by IS NOT NULL AND decide_by <= now())
	`

	var approvedBy, rejectedBy *string
	if a.ApprovedBy != nil {
		s := a.ApprovedBy.String()
		approvedBy = &s
	}
	if a.RejectedBy != nil {
		s := a.RejectedBy.String()
		rejectedBy = &s
	}

	result, err := r.db.ExecContext(ctx, query,
		a.ID.String(),
		string(a.Status),
		approvedBy,
		a.ApprovedAt,
		rejectedBy,
		a.RejectedAt,
		a.RejectionReason,
		a.Version,
		a.Version-1,
		a.TenantID.String(),
	)
	if err != nil {
		return fmt.Errorf("failed to update approval: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to get rows affected: %w", err)
	}
	if rows == 0 {
		return vulnerability.ErrConcurrentModification
	}

	return nil
}

// ListExpiredApproved retrieves all approved approvals that have expired.
// Cross-tenant query for the background expiration controller.
func (r *FindingApprovalRepository) ListExpiredApproved(ctx context.Context, limit int) ([]*vulnerability.Approval, error) {
	if limit <= 0 {
		limit = 100
	}

	query := r.selectQuery() + ` WHERE status = 'approved' AND expires_at IS NOT NULL AND expires_at < NOW() ORDER BY expires_at ASC LIMIT $1`
	rows, err := r.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list expired approved approvals: %w", err)
	}
	defer rows.Close()

	approvals := make([]*vulnerability.Approval, 0, limit)
	for rows.Next() {
		a, err := r.scanApprovalFromRows(rows)
		if err != nil {
			return nil, err
		}
		approvals = append(approvals, a)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate expired approvals: %w", err)
	}

	return approvals, nil
}

func (r *FindingApprovalRepository) selectQuery() string {
	return `
		SELECT id, tenant_id, finding_id, requested_status, requested_by,
			justification, approved_by, approved_at, rejected_by, rejected_at,
			rejection_reason, status, expires_at, created_at, version, requested_by_actor, decide_by, closure_reason,
			self_approved, COALESCE(self_approval_reason, ''), single_person,
			COALESCE(tier, ''), COALESCE(risk_class, ''), COALESCE(required_approvals, -1), policy_eval, decision_facts,
			(SELECT COUNT(*) FROM approval_signoffs s
			 WHERE s.tenant_id = a.tenant_id AND s.subject_type = 'finding_approval' AND s.subject_id = a.id),
			a.batch_id, COALESCE(a.requested_via, ''), COALESCE(a.ai_read, ''),
			` + workGiverSQL("a") + `
		FROM finding_status_approvals a
	`
}

// workGiverSQL is the person who gave an AI agent the work in which it wrote
// the row, from the label the server put on it; null for anything else.
func workGiverSQL(alias string) string {
	return `(SELECT vl.person_id::text FROM via_labels vl WHERE vl.tenant_id = ` + alias + `.tenant_id AND vl.id = ` + alias + `.via_id
			 AND vl.kind = 'ai_agent' AND NOT vl.automatic)`
}

type approvalScanner interface {
	Scan(dest ...any) error
}

func (r *FindingApprovalRepository) scanApprovalRow(scanner approvalScanner) (*vulnerability.Approval, error) {
	var (
		a               vulnerability.Approval
		id              string
		tenantID        string
		findingID       string
		requestedBy     sql.NullString // NULL once the requester is deleted
		approvedBy      *string
		approvedAt      *time.Time
		rejectedBy      *string
		rejectedAt      *time.Time
		rejectionReason *string
		status          string
		expiresAt       *time.Time
		actor           sql.NullString
		decideBy        *time.Time
		closureReason   sql.NullString
		required        int
		batchID         sql.NullString
		giver           sql.NullString
	)

	err := scanNullAsZero(scanner,
		&id, &tenantID, &findingID, &a.RequestedStatus, &requestedBy,
		&a.Justification, &approvedBy, &approvedAt, &rejectedBy, &rejectedAt,
		&rejectionReason, &status, &expiresAt, &a.CreatedAt, &a.Version, &actor, &decideBy, &closureReason,
		&a.SelfApproved, &a.SelfApprovalReason, &a.SinglePerson,
		&a.Tier, &a.RiskClass, &required, &a.PolicyEval, &a.DecisionFacts, &a.ApprovalsCollected, &batchID,
		&a.RequestedVia, &a.AIRead, &giver,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("%w: approval not found", shared.ErrNotFound)
		}
		return nil, fmt.Errorf("failed to scan approval: %w", err)
	}

	a.ID, _ = shared.IDFromString(id)
	a.TenantID, _ = shared.IDFromString(tenantID)
	a.FindingID, _ = shared.IDFromString(findingID)
	if requestedBy.Valid {
		a.RequestedBy, _ = shared.IDFromString(requestedBy.String)
	}
	a.WorkGiver = parseNullID(giver)
	a.RequestedByActor = actor.String
	a.ClosureReason = vulnerability.ClosureReason(closureReason.String)
	a.Status = vulnerability.ApprovalStatus(status)
	a.ApprovedAt = approvedAt
	a.RejectedAt = rejectedAt
	a.ExpiresAt = expiresAt
	a.DecideBy = decideBy
	a.RequiredApprovals = legacyRequired(required)
	if batchID.Valid {
		if bid, err := shared.IDFromString(batchID.String); err == nil {
			a.BatchID = &bid
		}
	}

	if approvedBy != nil {
		aid, _ := shared.IDFromString(*approvedBy)
		a.ApprovedBy = &aid
	}
	if rejectedBy != nil {
		rid, _ := shared.IDFromString(*rejectedBy)
		a.RejectedBy = &rid
	}
	if rejectionReason != nil {
		a.RejectionReason = *rejectionReason
	}

	return &a, nil
}

func (r *FindingApprovalRepository) scanApproval(row *sql.Row) (*vulnerability.Approval, error) {
	return r.scanApprovalRow(row)
}

func (r *FindingApprovalRepository) scanApprovalFromRows(rows *sql.Rows) (*vulnerability.Approval, error) {
	return r.scanApprovalRow(rows)
}

// ApproveAndApply implements vulnerability.ApprovalRepository: the request
// row, the finding's status (and acceptance end) and the timeline entry are
// written in one transaction. The request is claimed with its version and
// pending status, so a concurrent approver or a cancel makes this one fail
// with ErrConcurrentModification; a finding that is no longer in a status
// the lifecycle allows to move from rolls everything back.
func (r *FindingApprovalRepository) ApproveAndApply(ctx context.Context, a *vulnerability.Approval, entry *vulnerability.FindingActivity) error {
	if a == nil || a.Status != vulnerability.ApprovalStatusApproved || a.ApprovedBy == nil {
		return fmt.Errorf("%w: only an approved request is applied", shared.ErrValidation)
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if a.SelfApproved {
			// The sole member's own approval: the rule is checked again at
			// the moment of writing, so a member who joined or a level
			// raised since the service checked refuses it.
			if err := recheckSoloApproval(ctx, tx, a); err != nil {
				return err
			}
		}
		// A decision the requester makes alone: the level and the finding's
		// facts are read again with the finding locked, as for a decision
		// applied as it is made.
		if a.SinglePerson || (a.SelfApproved && a.IsAIApplicationRequest()) {
			if err := recheckSinglePerson(ctx, tx, a.TenantID, a.FindingID, vulnerability.FindingStatus(a.RequestedStatus)); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE finding_status_approvals SET
				status = 'approved', approved_by = $3, approved_at = $4, expires_at = $5, version = $6,
				self_approved = $8, self_approval_reason = $9, decision_facts = COALESCE($10, decision_facts),
				single_person = $11
			WHERE id = $1 AND tenant_id = $2 AND status = 'pending' AND version = $7
			  AND (decide_by IS NULL OR decide_by > now())`,
			a.ID.String(), a.TenantID.String(), a.ApprovedBy.String(), a.ApprovedAt, a.ExpiresAt,
			a.Version, a.Version-1, a.SelfApproved, nullString(a.SelfApprovalReason), nullJSON(a.DecisionFacts), a.SinglePerson)
		if err != nil {
			return fmt.Errorf("failed to approve request: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil {
			return fmt.Errorf("failed to approve request: %w", err)
		} else if n == 0 {
			return claimFailure(ctx, tx, a)
		}
		return applyApprovedInTx(ctx, tx, a, entry)
	})
}

// CreateApplied writes a request that is decided as it is made (a false
// positive or accepted risk one person may decide alone under the
// organization's level) and applies it, in one transaction:
// the request row (approved, single_person), the finding's status and the
// timeline entry. The one-pending-request index still applies to pending
// rows only, so an earlier pending request of another person is left as is.
func (r *FindingApprovalRepository) CreateApplied(ctx context.Context, a *vulnerability.Approval, entry *vulnerability.FindingActivity) error {
	// Read-only AI assistance never writes (docs/architecture/ai-analysis.md).
	if err := aianalysis.RefuseAssist(ctx); err != nil {
		return err
	}
	if a == nil || a.Status != vulnerability.ApprovalStatusApproved || a.ApprovedBy == nil || !a.SinglePerson {
		return fmt.Errorf("%w: only a single-person decision is created applied", shared.ErrValidation)
	}
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// The organization's level and the finding's facts are read again
		// inside the transaction, with the finding locked: a level raised or
		// a finding that became material since the caller decided makes the
		// decision fall back to a request for a second person.
		if err := recheckSinglePerson(ctx, tx, a.TenantID, a.FindingID, vulnerability.FindingStatus(a.RequestedStatus)); err != nil {
			return err
		}
		if err := refuseDecidedFalsePositive(ctx, tx, a); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO finding_status_approvals (
				id, tenant_id, finding_id, requested_status, requested_by, justification, status,
				expires_at, version, created_at, closure_reason, approved_by, approved_at, single_person,
				tier, risk_class, required_approvals, policy_eval, decision_facts, requested_via, ai_read
			) VALUES ($1, $2, $3, $4, $5, $6, 'approved', $7, $8, $9, $10, $11, $12, true, $13, $14, $15, $16, $17, $18, $19)`,
			a.ID.String(), a.TenantID.String(), a.FindingID.String(), a.RequestedStatus, a.RequestedBy.String(),
			a.Justification, a.ExpiresAt, a.Version, a.CreatedAt, nullString(a.ClosureReason.String()),
			a.ApprovedBy.String(), a.ApprovedAt,
			nullString(a.Tier), nullString(a.RiskClass), nullRequired(a), nullJSON(a.PolicyEval), nullJSON(a.DecisionFacts),
			nullString(a.RequestedVia), nullString(string(a.AIRead))); err != nil {
			return fmt.Errorf("failed to record the decision: %w", err)
		}
		return applyApprovedInTx(ctx, tx, a, entry)
	})
}

// refuseDecidedFalsePositive reads the status again, with the finding locked
// by recheckSinglePerson: of decisions sent at the same moment one is kept. An
// accepted risk may be taken again, for a new end or reason.
func refuseDecidedFalsePositive(ctx context.Context, tx *sql.Tx, a *vulnerability.Approval) error {
	if vulnerability.FindingStatus(a.RequestedStatus) != vulnerability.FindingStatusFalsePositive {
		return nil
	}
	var current string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM findings WHERE tenant_id = $1 AND id = $2`,
		a.TenantID.String(), a.FindingID.String()).Scan(&current); err != nil {
		return fmt.Errorf("read the finding's status: %w", err)
	}
	if vulnerability.FindingStatus(current) == vulnerability.FindingStatusFalsePositive {
		return vulnerability.ErrAlreadyFalsePositive
	}
	return nil
}

// applyApprovedInTx writes an approved request's effect inside tx: the
// finding's status (and acceptance end, and closure) and the timeline entry.
// A finding no longer in a status the lifecycle allows to move from fails
// the whole transaction.
func applyApprovedInTx(ctx context.Context, tx *sql.Tx, a *vulnerability.Approval, entry *vulnerability.FindingActivity) error {
	status := vulnerability.FindingStatus(a.RequestedStatus)
	var acceptanceEnd *time.Time
	if status == vulnerability.FindingStatusAccepted {
		if a.ExpiresAt == nil {
			return fmt.Errorf("%w: an accepted risk needs an end", shared.ErrValidation)
		}
		acceptanceEnd = a.ExpiresAt
	}
	closure := vulnerability.Closure{Reason: a.ClosureReason}
	if status == vulnerability.FindingStatusFalsePositive && !a.SelfApproved && !a.SinglePerson {
		// A false positive a second person approved is security-reviewed;
		// one person alone establishes no verification.
		closure.Verification = vulnerability.VerificationSecurityReview
	}
	pentestFinding, err := findingIsPentestTx(ctx, tx, a.TenantID, a.FindingID)
	if err != nil {
		return err
	}
	var (
		query string
		args  []any
	)
	if pentestFinding {
		// A pentest finding's only request is a risk acceptance, written by
		// its own guarded statement (the shared one leaves pentest
		// findings alone).
		query, args, err = pentestAcceptanceWriteSQL(a.TenantID, a.FindingID, status, a.ApprovedBy, closure, acceptanceEnd)
	} else {
		// nil: the statuses a person may move from. A VEX statement's request
		// follows the moves a statement may ask for; staying put is no move.
		var from []vulnerability.FindingStatus
		if a.RequestedByActor == vulnerability.ApprovalActorVEX && status == vulnerability.FindingStatusFalsePositive {
			from = append(vulnerability.VEXRequestFromStatuses(), status)
		}
		query, args, err = statusWriteSQL(a.TenantID, []shared.ID{a.FindingID}, status, "", a.ApprovedBy, closure, acceptanceEnd, from)
	}
	if err != nil {
		return err
	}
	if err := markStatusWriteTx(ctx, tx); err != nil {
		return err
	}
	// A decision a connected application makes at once is recorded with it.
	var res sql.Result
	if err := recordAIChange(ctx, tx, func() (err error) {
		res, err = tx.ExecContext(ctx, query, args...)
		return err
	}); err != nil {
		return fmt.Errorf("failed to apply approved status: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("failed to apply approved status: %w", err)
	} else if n == 0 {
		return fmt.Errorf("%w: the finding changed since the request; it can no longer move to %s", shared.ErrValidation, status)
	}
	// The finding's ticket status push, queued with the move.
	if err := enqueueContextJobsForTx(ctx, tx, []shared.ID{a.FindingID}, []shared.ID{a.FindingID}); err != nil {
		return err
	}
	if entry != nil {
		if err := insertFindingActivity(ctx, tx, entry); err != nil {
			return err
		}
	}
	return nil
}

// FalsePositiveFacts reads the facts of a finding that decide whether one
// person may mark it a false positive (tenant-scoped; the asset's facts are
// false when it has none).
func (r *FindingApprovalRepository) FalsePositiveFacts(ctx context.Context, tenantID, findingID shared.ID) (vulnerability.FPFacts, error) {
	var (
		f        vulnerability.FPFacts
		severity string
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT f.severity, COALESCE(f.is_in_kev, false), COALESCE(f.priority_class, ''),
		       COALESCE(f.validation_outcome = 'reproducible', false),
		       COALESCE(a.is_crown_jewel, false), COALESCE(`+asset.InternetFacingSQL("a")+`, false)
		FROM findings f
		LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
		WHERE f.tenant_id = $1 AND f.id = $2`,
		tenantID.String(), findingID.String()).Scan(&severity, &f.KEV, &f.PriorityClass, &f.ExploitValidated, &f.CrownJewel, &f.InternetExposed)
	if errors.Is(err, sql.ErrNoRows) {
		return f, fmt.Errorf("%w: finding not found", shared.ErrNotFound)
	}
	if err != nil {
		return f, fmt.Errorf("read false-positive facts: %w", err)
	}
	f.Severity = vulnerability.Severity(severity)
	return f, nil
}

// ExpireOverdueRequests expires pending requests whose decide-by time has
// passed, across tenants (the hourly approval expiration job). Each expired
// request gets a timeline entry on its finding and an audit row in its
// tenant, in the same statement. The finding itself is not touched. Returns
// how many requests it expired.
func (r *FindingApprovalRepository) ExpireOverdueRequests(ctx context.Context) (int64, error) {
	var n int64
	err := r.db.WriteRow(ctx, `
		WITH ended AS (
			UPDATE finding_status_approvals a SET status = 'expired', version = a.version + 1
			WHERE a.status = 'pending'
			  -- A row without a decide-by time (written by an older writer)
			  -- gets the default window from its creation.
			  AND COALESCE(a.decide_by, a.created_at + INTERVAL '14 days') < NOW()
			RETURNING a.id, a.tenant_id, a.finding_id, a.requested_status, a.decide_by
		), timeline AS (
			INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, actor_name, changes, source, message)
			SELECT e.tenant_id, e.finding_id, 'approval_canceled', 'system', 'system: approval expiry',
			       jsonb_build_object('approval_id', e.id, 'approval_status', 'expired',
			                          'requested_status', e.requested_status,
			                          'reason', 'decision_overdue', 'decide_by', e.decide_by),
			       'auto', 'Nobody decided the request in time; it expired'
			FROM ended e
		), audit AS (
			INSERT INTO audit_logs (id, tenant_id, action, resource_type, resource_id, result, severity, message, metadata, logged_at)
			SELECT gen_random_uuid(), e.tenant_id, 'finding_approval.expired', 'finding_approval', e.id::text, 'success', 'low',
			       'A pending finding approval request was not decided in time and expired',
			       jsonb_build_object('finding_id', e.finding_id, 'requested_status', e.requested_status,
			                          'decide_by', e.decide_by), NOW()
			FROM ended e
			-- Tenants ascending, then id: concurrent sweeps take the per-tenant
			-- audit chain locks in one order, so they cannot deadlock.
			ORDER BY e.tenant_id, e.id
		)
		SELECT COUNT(*) FROM ended`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("expire overdue approval requests: %w", err)
	}
	// Group exceptions past their decision deadline expire with them.
	nb, err := r.ExpireOverdueBatches(ctx)
	if err != nil {
		return n, err
	}
	return n + nb, nil
}

// MarkReminded records a reminder for a pending request when the last one is
// at least minInterval old (atomic: two clicks at once remind once). It
// answers whether the reminder was recorded.
func (r *FindingApprovalRepository) MarkReminded(ctx context.Context, tenantID, id shared.ID, now time.Time, minInterval time.Duration) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE finding_status_approvals SET reminded_at = $3
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'
		  AND (reminded_at IS NULL OR reminded_at <= $4)`,
		tenantID.String(), id.String(), now, now.Add(-minInterval))
	if err != nil {
		return false, fmt.Errorf("mark approval reminded: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("rows affected: %w", err)
	}
	return n == 1, nil
}

// claimFailure explains why an approve claimed no row: the request is past
// its decide-by time (ErrDecisionOverdue), or someone else decided or
// changed it first (ErrConcurrentModification).
func claimFailure(ctx context.Context, tx *sql.Tx, a *vulnerability.Approval) error {
	var overdue bool
	err := tx.QueryRowContext(ctx, `
		SELECT status = 'pending' AND decide_by IS NOT NULL AND decide_by <= now()
		FROM finding_status_approvals WHERE id = $1 AND tenant_id = $2`,
		a.ID.String(), a.TenantID.String()).Scan(&overdue)
	if err == nil && overdue {
		return vulnerability.ErrDecisionOverdue
	}
	return vulnerability.ErrConcurrentModification
}

// recheckSoloApproval answers vulnerability.ErrSoloApprovalNotAllowed
// unless the approver is still the organization's only active person and
// its owner, and, for an accepted risk,
// vulnerability.ErrSoloApprovalFalsePositiveOnly unless the organization's
// risk acceptance level in force is still high_and_above or off. The
// tenant's row is read FOR SHARE, so a concurrent settings change waits for
// this decision or is seen by it.
func recheckSoloApproval(ctx context.Context, tx *sql.Tx, a *vulnerability.Approval) error {
	var raw []byte
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(settings->'finding_approvals', '{}'::jsonb) FROM tenants WHERE id = $1 FOR SHARE`,
		a.TenantID.String()).Scan(&raw); err != nil {
		return fmt.Errorf("read the approval level: %w", err)
	}
	sole, err := isSoleActiveOwner(ctx, tx, a.TenantID, a.ApprovedBy.String())
	if err != nil {
		return err
	}
	if !sole {
		return vulnerability.ErrSoloApprovalNotAllowed
	}
	if vulnerability.FindingStatus(a.RequestedStatus) != vulnerability.FindingStatusAccepted {
		return nil
	}
	var settings tenantdom.FindingApprovalSettings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return vulnerability.ErrSoloApprovalFalsePositiveOnly // unreadable: a second person decides
	}
	if settings.EffectiveAcceptApproval(time.Now()) == tenantdom.FPApprovalAll {
		return vulnerability.ErrSoloApprovalFalsePositiveOnly
	}
	return nil
}

// recheckSinglePerson answers vulnerability.ErrSinglePersonNotAllowed
// unless the organization's level in force (false positive or risk
// acceptance, by status) still lets one person decide on the finding. The finding row is locked (FOR UPDATE) and
// the tenant's settings row is read FOR SHARE, so a concurrent change of
// either waits for this decision or is seen by it.
func recheckSinglePerson(ctx context.Context, tx *sql.Tx, tenantID, findingID shared.ID, status vulnerability.FindingStatus) error {
	var raw []byte
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(settings->'finding_approvals', '{}'::jsonb) FROM tenants WHERE id = $1 FOR SHARE`,
		tenantID.String()).Scan(&raw); err != nil {
		return fmt.Errorf("read the approval level: %w", err)
	}
	var settings tenantdom.FindingApprovalSettings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return vulnerability.ErrSinglePersonNotAllowed // unreadable: a second person decides
	}
	var (
		f        vulnerability.FPFacts
		severity string
	)
	err := tx.QueryRowContext(ctx, `
		SELECT f.severity, COALESCE(f.is_in_kev, false), COALESCE(f.priority_class, ''),
		       COALESCE(f.validation_outcome = 'reproducible', false),
		       COALESCE(a.is_crown_jewel, false), COALESCE(`+asset.InternetFacingSQL("a")+`, false)
		FROM findings f
		LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
		WHERE f.tenant_id = $1 AND f.id = $2
		FOR UPDATE OF f`,
		tenantID.String(), findingID.String()).Scan(&severity, &f.KEV, &f.PriorityClass, &f.ExploitValidated, &f.CrownJewel, &f.InternetExposed)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: finding not found", shared.ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("read false-positive facts: %w", err)
	}
	f.Severity = vulnerability.Severity(severity)
	level := settings.EffectiveFPApproval(time.Now())
	switch status {
	case vulnerability.FindingStatusFalsePositive:
	case vulnerability.FindingStatusAccepted:
		level = settings.EffectiveAcceptApproval(time.Now())
	default:
		return vulnerability.ErrSinglePersonNotAllowed
	}
	if !vulnerability.SinglePersonFP(level, f) {
		return vulnerability.ErrSinglePersonNotAllowed
	}
	return nil
}

// PendingForDigest lists the pending requests of every tenant, oldest
// first, at most limit (the daily approver digest; a background job: each
// row carries its tenant and every later read is scoped by it).
func (r *FindingApprovalRepository) PendingForDigest(ctx context.Context, limit int) ([]*vulnerability.Approval, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := r.db.QueryContext(ctx, r.selectQuery()+` WHERE status = 'pending' ORDER BY tenant_id, created_at LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending requests for the digest: %w", err)
	}
	defer rows.Close()
	out := make([]*vulnerability.Approval, 0)
	for rows.Next() {
		a, err := r.scanApprovalFromRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecidedAloneSince lists the requests of every tenant one person decided
// (single_person under the organization's level, or the sole member's own
// approval) at or after since, oldest first, at most limit (the daily
// approver digest; a background job: each row carries its tenant and every
// later read is scoped by it).
func (r *FindingApprovalRepository) DecidedAloneSince(ctx context.Context, since time.Time, limit int) ([]*vulnerability.Approval, error) {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := r.db.QueryContext(ctx, r.selectQuery()+` WHERE status = 'approved' AND (single_person OR self_approved)
		AND approved_at >= $1 ORDER BY tenant_id, approved_at, id LIMIT $2`, since, limit)
	if err != nil {
		return nil, fmt.Errorf("list decisions made by one person for the digest: %w", err)
	}
	defer rows.Close()
	out := make([]*vulnerability.Approval, 0)
	for rows.Next() {
		a, err := r.scanApprovalFromRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// FlagDecidedAlone raises the review flag (material_change_single_person,
// change level_raised, with a timeline entry; flag_single_person_decision_review)
// on every standing decision of status in the tenant whose latest approved
// request one person decided (single_person or self_approved) and for which
// needsSecond answers true on the finding's facts now. A decision already
// flagged keeps its open flag. It answers how many decisions it put under
// review. Every read and write names the tenant.
func (r *FindingApprovalRepository) FlagDecidedAlone(ctx context.Context, tenantID shared.ID, status vulnerability.FindingStatus, level string,
	needsSecond func(approvalpolicy.Facts) bool,
) (int, error) {
	ids, err := r.decidedAloneNeedingSecond(ctx, tenantID, status, needsSecond)
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	if _, err := r.db.ExecContext(ctx, `
		SELECT flag_single_person_decision_review($1, x, $2, 'level_raised', jsonb_build_object('level', $4::text))
		FROM unnest($3::uuid[]) AS x`,
		tenantID.String(), string(status), pq.Array(ids), level); err != nil {
		return 0, fmt.Errorf("flag decisions made alone: %w", err)
	}
	return len(ids), nil
}

// decidedAloneNeedingSecond lists the findings of the tenant holding status
// by a latest approved request one person decided, whose facts now make
// needsSecond answer true.
func (r *FindingApprovalRepository) decidedAloneNeedingSecond(ctx context.Context, tenantID shared.ID, status vulnerability.FindingStatus,
	needsSecond func(approvalpolicy.Facts) bool,
) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (x.finding_id) x.finding_id, x.single_person, x.self_approved
			FROM finding_status_approvals x
			WHERE x.tenant_id = $1 AND x.requested_status = $2 AND x.status = 'approved'
			ORDER BY x.finding_id, x.approved_at DESC NULLS LAST, x.created_at DESC
		)
		SELECT l.finding_id, `+standingFactsSQL+`
		FROM latest l
		JOIN findings f ON f.tenant_id = $1 AND f.id = l.finding_id
		LEFT JOIN assets a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id
		WHERE f.status = $2 AND (l.single_person OR l.self_approved)
		ORDER BY l.finding_id`, tenantID.String(), string(status))
	if err != nil {
		return nil, fmt.Errorf("list decisions made alone: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var (
			id  string
			raw []byte
			f   approvalpolicy.Facts
		)
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("scan decision made alone: %w", err)
		}
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("read the facts of a decision made alone: %w", err)
		}
		if needsSecond(f) {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list decisions made alone: %w", err)
	}
	return ids, nil
}

// MarkDigestSent records that the user got the digest now, when the last
// one is at least minInterval old (atomic: two workers send it once). It
// answers whether the digest may be sent.
func (r *FindingApprovalRepository) MarkDigestSent(ctx context.Context, tenantID, userID shared.ID, minInterval time.Duration) (bool, error) {
	var ok bool
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO finding_approval_digest_sent (tenant_id, user_id, sent_at) VALUES ($1, $2, now())
		ON CONFLICT (tenant_id, user_id) DO UPDATE SET sent_at = now()
		WHERE finding_approval_digest_sent.sent_at <= now() - $3::interval
		RETURNING true`, tenantID.String(), userID.String(), fmt.Sprintf("%d seconds", int64(minInterval.Seconds()))).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("mark approval digest sent: %w", err)
	}
	return ok, nil
}

// ClaimUnnotifiedVEXRequests marks up to limit pending requests made by VEX
// statements that no approver was told about yet as notified, and answers
// them by tenant (the notice outbox; a background job across tenants, each
// row carries its tenant). SKIP LOCKED: two workers never claim the same
// row. Claim-then-send: a crash in between loses that notice (the daily
// digest still lists the request).
func (r *FindingApprovalRepository) ClaimUnnotifiedVEXRequests(ctx context.Context, limit int) (map[shared.ID][]shared.ID, error) {
	if limit <= 0 {
		limit = 2000
	}
	rows, err := r.db.WriteRows(ctx, `
		WITH due AS MATERIALIZED (
			SELECT id FROM finding_status_approvals
			WHERE status = 'pending' AND requested_by_actor = $2 AND approvers_notified_at IS NULL
			ORDER BY created_at LIMIT $1
			FOR UPDATE SKIP LOCKED)
		UPDATE finding_status_approvals a SET approvers_notified_at = now()
		WHERE a.id IN (SELECT id FROM due)
		RETURNING a.tenant_id::text, a.finding_id::text`, limit, vulnerability.ApprovalActorVEX)
	if err != nil {
		return nil, fmt.Errorf("claim vex requests to notify: %w", err)
	}
	defer rows.Close()
	out := map[shared.ID][]shared.ID{}
	for rows.Next() {
		var t, f string
		if err := rows.Scan(&t, &f); err != nil {
			return nil, err
		}
		tid, err1 := shared.IDFromString(t)
		fid, err2 := shared.IDFromString(f)
		if err1 != nil || err2 != nil {
			continue
		}
		out[tid] = append(out[tid], fid)
	}
	return out, rows.Err()
}

// findingIsPentestTx reports whether the finding is a pentest finding (its
// campaign governs it). Not found: ErrNotFound.
func findingIsPentestTx(ctx context.Context, tx *sql.Tx, tenantID, findingID shared.ID) (bool, error) {
	var source string
	err := tx.QueryRowContext(ctx, `SELECT source FROM findings WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), findingID.String()).Scan(&source)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("%w: finding not found", shared.ErrNotFound)
	}
	if err != nil {
		return false, fmt.Errorf("read the finding's source: %w", err)
	}
	return source == string(vulnerability.FindingSourcePentest), nil
}

// pentestAcceptanceWriteSQL is the status write of an approved risk
// acceptance on a pentest finding: accepted, with its end, only while the
// finding is still a published open finding of the tenant
// (pentest.RiskAcceptanceFromStatuses).
func pentestAcceptanceWriteSQL(tenantID, findingID shared.ID, status vulnerability.FindingStatus, resolvedBy *shared.ID,
	closure vulnerability.Closure, acceptanceEnd *time.Time,
) (string, []any, error) {
	if status != vulnerability.FindingStatusAccepted || acceptanceEnd == nil {
		return "", nil, fmt.Errorf("%w: a pentest finding takes an accepted risk with an end only", shared.ErrValidation)
	}
	reasonArg, verificationArg, err := closureArgs(status, closure)
	if err != nil {
		return "", nil, err
	}
	query := `
		UPDATE findings f
		SET status = 'accepted', resolution = NULL, resolved_by = $3, closure_reason = $4, verification = $5,
		    resolved_at = NOW(), acceptance_expires_at = $6, updated_at = NOW()
		WHERE f.tenant_id = $1 AND f.id = $2 AND f.source = 'pentest' AND f.status = ANY($7)`
	return query, []any{tenantID.String(), findingID.String(), nullID(resolvedBy), reasonArg, verificationArg,
		*acceptanceEnd, pq.Array(statusStrings(pentest.RiskAcceptanceFromStatuses()))}, nil
}
