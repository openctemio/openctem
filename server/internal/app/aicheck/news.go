package aicheck

import (
	"context"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// InApp sends a notice to one person's bell.
type InApp interface {
	Notify(ctx context.Context, p notification.NotificationParams) error
}

// Admins lists the owners and administrators of an organization.
type Admins interface {
	ActiveAdminIDs(ctx context.Context, tenant shared.ID) ([]shared.ID, error)
}

// Bell tells the person of a check and the administrators.
type Bell struct {
	checks aicheckdom.Store
	inApp  InApp
	admins Admins
	audit  Audit
	log    *logger.Logger
}

// Audit writes the audit log.
type Audit interface {
	LogEvent(ctx context.Context, who auditapp.AuditContext, did auditapp.AuditEvent) error
}

// SetAudit wires the audit log.
func (b *Bell) SetAudit(a Audit) { b.audit = a }

// record writes down what the server did to a check on its own. A person's
// steps are recorded where they press.
func (b *Bell) record(ctx context.Context, tenant, check shared.ID, n News) {
	var action auditdom.Action
	switch {
	case n.What == Finished:
		action = auditdom.ActionAICheckFinished
	case n.What == StandsStill && n.Why != aicheckdom.HeldPerson:
		action = auditdom.ActionAICheckPaused
	default:
		return
	}
	if b.audit == nil {
		return
	}
	did := auditapp.NewSuccessEvent(action, auditdom.ResourceTypeAITriage, check.String())
	if n.Why != "" {
		did = did.WithMetadata("reason", string(n.Why))
	}
	if err := b.audit.LogEvent(ctx, auditapp.AuditContext{TenantID: tenant.String(), ActorEmail: "system"}, did); err != nil {
		b.log.Error("AI check: audit entry not written", "check_id", check.String(), "error", logger.SanitizeError(err))
	}
}

// NewBell returns the Teller of the engine.
func NewBell(checks aicheckdom.Store, inApp InApp, admins Admins, log *logger.Logger) *Bell {
	return &Bell{checks: checks, inApp: inApp, admins: admins, log: log}
}

type words struct {
	msg         *notification.Message
	title, body string
	severity    string
}

func wordsFor(n News) (words, bool) {
	const still = "The AI check stands still"
	medium := notification.SeverityMedium
	switch n.What {
	case Finished:
		return words{notification.Msg("ai_check.finished"), "The AI check is done", "Look at the groups and decide.", notification.SeverityInfo}, true
	case TrialWaits:
		return words{notification.Msg("ai_check.trial_waits"), "The AI trial waits for you", "Judge its findings. Then you can start the rest.", notification.SeverityInfo}, true
	case GoesOn:
		return words{notification.Msg("ai_check.goes_on"), "The AI check goes on", "The connection to the model works again.", notification.SeverityInfo}, true
	case SlowNow:
		return words{notification.Msg("ai_check.slow"), "The AI check goes slowly", "Many groups wait for a decision. It speeds up when fewer wait.", notification.SeverityInfo}, true
	}
	switch n.Why {
	case aicheckdom.HeldBudget:
		return words{notification.Msg("ai_check.held.budget"), still, "The AI budget of this month is used up. It goes on when there is budget again.", medium}, true
	case aicheckdom.HeldLimit:
		return words{notification.Msg("ai_check.held.limit"), still, "It has used its own limit of tokens. Raise the limit to go on.", medium}, true
	case aicheckdom.HeldAway:
		return words{notification.Msg("ai_check.held.model_away"), still, "The model does not answer. It goes on by itself when the model is back.", medium}, true
	case aicheckdom.HeldAnswersFail:
		return words{notification.Msg("ai_check.held.answers_fail"), still, "The model often leaves out parts of its answers or writes what cannot be read. Choose another model, then continue.", medium}, true
	case aicheckdom.HeldProvider:
		return words{notification.Msg("ai_check.held.provider"), still, "The AI provider refused several requests. Check the connection in the AI settings. The check tries again from time to time and goes on by itself.", medium}, true
	case aicheckdom.HeldNotAllowed:
		return words{notification.Msg("ai_check.held.not_allowed"), still, "AI is turned off, or may not be used for this any more.", medium}, true
	case aicheckdom.HeldNoAccess:
		return words{notification.Msg("ai_check.held.no_access"), still, "The person it runs for has lost access. An administrator can take it over.", medium}, true
	case aicheckdom.HeldChanged:
		return words{notification.Msg("ai_check.held.connection_changed"), still, "The model or its connection has changed. It needs a new trial.", medium}, true
	case aicheckdom.HeldNotOpened:
		return words{notification.Msg("ai_check.held.not_opened"), still, "Nobody has opened this check for 3 days. It goes on when a person continues it.", medium}, true
	case aicheckdom.HeldFirst:
		return words{notification.Msg("ai_check.held.first_500"), still, "The first 500 findings are done. Look at them, then continue.", notification.SeverityInfo}, true
	}
	return words{}, false
}

// Tell implements Teller. A notice that cannot be sent never stops a check.
func (b *Bell) Tell(ctx context.Context, tenant, check shared.ID, n News) {
	b.record(ctx, tenant, check, n)
	w, ok := wordsFor(n)
	if !ok {
		return
	}
	s, err := b.checks.Get(ctx, tenant, check)
	if err != nil {
		b.log.Warn("AI check notice: read the check", "check_id", check.String(), "error", logger.SanitizeError(err))
		return
	}
	who := []shared.ID{s.Runner}
	if n.What != TrialWaits {
		admins, err := b.admins.ActiveAdminIDs(ctx, tenant)
		if err != nil {
			b.log.Warn("AI check notice: list administrators", "check_id", check.String(), "error", logger.SanitizeError(err))
		}
		who = append(who, admins...)
	}
	told := map[shared.ID]bool{{}: true}
	for _, p := range who {
		if told[p] {
			continue
		}
		told[p] = true
		if err := b.inApp.Notify(ctx, notification.NotificationParams{
			TenantID: tenant, Audience: notification.AudienceUser, AudienceID: &p, NotificationType: notification.TypeSystemAlert,
			Severity: w.severity, Title: w.title, Body: w.body, Message: w.msg, ResourceType: "ai_check", ResourceID: &check,
			URL: "/ai-work/" + check.String(),
		}); err != nil {
			b.log.Warn("AI check notice", "check_id", check.String(), "error", logger.SanitizeError(err))
		}
	}
}
