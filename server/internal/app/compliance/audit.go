package compliance

import (
	"context"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	compliancedom "github.com/openctemio/openctem/server/pkg/domain/compliance"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AuditLogger records a change. auditapp.AuditService implements it.
type AuditLogger interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// SetAudit wires the audit log of assessment and mapping changes.
func (s *ComplianceService) SetAudit(a AuditLogger) {
	s.audit = a
}

func (s *ComplianceService) record(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) {
	if s.audit == nil {
		return
	}
	if err := s.audit.LogEvent(ctx, actx, event); err != nil {
		s.logger.Warn("compliance audit log failed", "action", string(event.Action), "error", logger.SanitizeError(err))
	}
}

// recordAssessment records an assessment change with the values before and
// after, so notes, owner, priority and due date that were replaced or cleared
// stay readable.
func (s *ComplianceService) recordAssessment(ctx context.Context, actx auditapp.AuditContext, before, after *compliancedom.Assessment) {
	changes := auditdom.NewChanges()
	set := func(field, from, to string) {
		if from != to {
			changes.Set(field, from, to)
		}
	}
	set("status", string(before.Status()), string(after.Status()))
	set("priority", string(before.Priority()), string(after.Priority()))
	set("owner", before.Owner(), after.Owner())
	set("notes", before.Notes(), after.Notes())
	set("due_date", dayOrEmpty(before.DueDate()), dayOrEmpty(after.DueDate()))

	s.record(ctx, actx, auditapp.NewSuccessEvent(auditdom.ActionComplianceAssessmentUpdated,
		auditdom.ResourceTypeComplianceAssessment, after.ID().String()).
		WithChanges(changes).
		WithMetadata("control_id", after.ControlID().String()).
		WithMetadata("framework_id", after.FrameworkID().String()).
		WithMessage("Compliance assessment updated"))
}

func (s *ComplianceService) recordMapping(ctx context.Context, actx auditapp.AuditContext, action auditdom.Action, m *compliancedom.FindingControlMapping) {
	changes := auditdom.NewChanges()
	message := "Finding mapped to a compliance control"
	if action == auditdom.ActionComplianceFindingUnmapped {
		message = "Finding unmapped from a compliance control"
		changes.Set("impact", string(m.Impact()), nil)
		changes.Set("notes", m.Notes(), nil)
	} else {
		changes.Set("impact", nil, string(m.Impact()))
	}
	s.record(ctx, actx, auditapp.NewSuccessEvent(action, auditdom.ResourceTypeComplianceMapping, m.ID().String()).
		WithChanges(changes).
		WithMetadata("finding_id", m.FindingID().String()).
		WithMetadata("control_id", m.ControlID().String()).
		WithMessage(message))
}

func dayOrEmpty(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}
