package assistant

import (
	"context"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
)

// Auditor records audit events (*audit.AuditService).
type Auditor = *auditapp.AuditService

// AuditContext is who asked and from where.
type AuditContext = auditapp.AuditContext

// recordQuestion audits that a question was asked: how it ended, the model,
// the tokens and the tools, never the question or the answer. Each tool call
// has its own entry besides.
func (s *Service) recordQuestion(ctx context.Context, r *Run, out outcome) {
	if s.d.Audit == nil {
		return
	}
	tools := make([]string, 0, len(out.steps))
	for _, st := range out.steps {
		tools = append(tools, st.Tool)
	}
	actx := r.in.Audit
	actx.TenantID = r.in.Caller.TenantID
	auditapp.RecordOrWarn(ctx, s.d.Log, s.d.Audit, actx,
		auditapp.NewSuccessEvent(audit.ActionAssistantQuestionAsked, audit.ResourceTypeUser, r.in.Caller.UserID).
			WithMetadata("status", string(out.status)).
			WithMetadata("reason", out.reason).
			WithMetadata("agent", "assistant").
			WithMetadata("connection", out.connection).
			WithMetadata("provider", out.provider).
			WithMetadata("model", out.model).
			WithMetadata("tokens", out.prompt+out.reply).
			WithMetadata("tools", tools).
			WithMessage("Asked the assistant a question").
			WithSeverity(audit.SeverityLow))
}
