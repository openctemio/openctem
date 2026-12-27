package finding

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The audit entries of a dismissal of several findings and of its undo. The
// service writes them, so every way to a dismissal leaves the same trail.

// bulkAuditContext is the caller's audit context, or the person and the
// organization when the caller gave none.
func bulkAuditContext(actx audit.AuditContext, tenantID, userID shared.ID) audit.AuditContext {
	if actx.TenantID == "" {
		actx.TenantID = tenantID.String()
	}
	if actx.ActorID == "" {
		actx.ActorID = userID.String()
	}
	return actx
}

func (s *VulnerabilityService) logBulkAudit(ctx context.Context, actx audit.AuditContext, event audit.AuditEvent) {
	if err := s.auditService.LogEvent(ctx, actx, event); err != nil {
		s.logger.Error("failed to write audit event", "action", string(event.Action), "error", err)
	}
}

// auditBulkDismiss writes the audit rows of an applied bulk dismiss: one
// per decision made alone (as a single request writes), and one for the
// bulk (high severity when more than 100 were decided alone). A replay
// changed nothing and never comes here.
func (s *VulnerabilityService) auditBulkDismiss(ctx context.Context, actx audit.AuditContext, out *BulkDismissResult) {
	if s.auditService == nil {
		return
	}
	for _, a := range out.Applied {
		s.logBulkAudit(ctx, actx, WithApprovalMetadata(DecidedAloneAudit(
			audit.NewSuccessEvent(auditdom.ActionFindingApprovalSinglePerson, auditdom.ResourceTypeFindingApproval, a.ID.String()).
				WithMetadata("closure_reason", a.ClosureReason.String()).
				WithMetadata("bulk_id", out.BulkID).
				WithMessage("Dismissed a finding alone in a bulk dismiss: the organization's level does not require a second person for it"), a), a))
	}
	ev := audit.NewSuccessEvent(auditdom.ActionFindingsBulkDismissed, auditdom.ResourceTypeFindingBulkDismissal, out.BulkID).
		WithMetadata("bulk_id", out.BulkID).
		WithMetadata("status", out.Status).
		WithMetadata("decided", out.Counts.Decided).
		WithMetadata("grouped", out.Counts.Grouped).
		WithMetadata("skipped", out.Counts.Skipped).
		WithMetadata("budget_overflow", out.Counts.BudgetOverflow).
		WithMessage(fmt.Sprintf("Dismissed findings in bulk: %d decided alone, %d sent for approval, %d skipped",
			out.Counts.Decided, out.Counts.Grouped, out.Counts.Skipped))
	if out.FilterHash != "" {
		ev = ev.WithMetadata("filter_hash", out.FilterHash)
	}
	if out.SourceLabel != "" {
		ev = ev.WithMetadata("source_label", out.SourceLabel)
	}
	if out.Grouped != nil && out.Grouped.BatchID != "" {
		ev = ev.WithMetadata("batch_id", out.Grouped.BatchID)
	}
	if out.Counts.Decided > BulkDismissNoticeAbove {
		ev = ev.WithSeverity(auditdom.SeverityHigh)
	}
	s.logBulkAudit(ctx, actx, ev)
}

func (s *VulnerabilityService) auditBulkDismissUndo(ctx context.Context, actx audit.AuditContext, out *UndoBulkDismissResult) {
	if s.auditService == nil {
		return
	}
	s.logBulkAudit(ctx, actx, audit.NewSuccessEvent(auditdom.ActionFindingsBulkDismissUndone, auditdom.ResourceTypeFindingBulkDismissal, out.BulkID).
		WithMetadata("bulk_id", out.BulkID).
		WithMetadata("reopened", len(out.Reopened)).
		WithMetadata("skipped", len(out.Skipped)).
		WithMetadata("group_canceled", out.GroupCanceled).
		WithMessage(fmt.Sprintf("Undid a bulk dismissal: %d findings reopened, %d left as they are", len(out.Reopened), len(out.Skipped))))
}

// DecidedAloneAudit marks the audit row of a decision one person made
// alone: decided_alone, the organization rule that let them (fp_approval or
// accept_approval) and its level then, so an auditor sees that nobody else
// looked and why.
func DecidedAloneAudit(event audit.AuditEvent, a *vulnerability.Approval) audit.AuditEvent {
	rule := "fp_approval"
	if vulnerability.FindingStatus(a.RequestedStatus) == vulnerability.FindingStatusAccepted {
		rule = "accept_approval"
	}
	event = event.WithMetadata("decided_alone", true).WithMetadata("rule", rule)
	if a.DecidedAloneLevel != "" {
		event = event.WithMetadata("policy", a.DecidedAloneLevel)
	}
	return event
}

// WithApprovalMetadata adds an approval's facts to its audit event.
func WithApprovalMetadata(event audit.AuditEvent, a *vulnerability.Approval) audit.AuditEvent {
	if a != nil {
		event = event.WithMetadata("finding_id", a.FindingID.String()).
			WithMetadata("requested_status", a.RequestedStatus).
			WithMetadata("status", string(a.Status))
		if !a.RequestedBy.IsZero() {
			event = event.WithMetadata("requested_by", a.RequestedBy.String())
		}
		if a.RequestedByActor != "" {
			event = event.WithMetadata("requested_by_actor", a.RequestedByActor)
		}
		if a.ExpiresAt != nil {
			event = event.WithMetadata("acceptance_end", a.ExpiresAt.UTC().Format(time.RFC3339))
		}
		if a.DecideBy != nil {
			event = event.WithMetadata("decide_by", a.DecideBy.UTC().Format(time.RFC3339))
		}
	}
	return event
}
