package tenantai

// The organization's in-product assistant settings
// (docs/architecture/ai-assistant.md).
//
// Security model:
//   - Reads need settings:read; a change needs an administrator and
//     settings:write (route). A change that sends more, keeps more or allows
//     more (turning the assistant on, a higher data class, keeping full
//     prompts, a longer retention, higher limits) is a loosening: it needs a
//     signed-in person with a recent second factor, is audited as critical
//     and notifies the organization's owners and administrators. A tightening
//     is one click.
//   - Data class restricted (raw evidence, code, pentest prose) counts only for the
//     connection it was chosen for, by the rule of every use case (top_level.go).

import (
	"context"
	"fmt"
	"strings"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrAssistantUnavailable is a build whose settings store has no assistant
// settings.
var ErrAssistantUnavailable = fmt.Errorf("%w: assistant settings store not wired", shared.ErrInternal)

func (s *Service) assistantStore() (assistant.SettingsRepository, bool) {
	r, ok := s.repo.(assistant.SettingsRepository)
	return r, ok
}

// AssistantView is the settings as an administrator sees them.
type AssistantView struct {
	assistant.Settings
	// Loosened lists what the last change loosened (on a save).
	Loosened []string
}

// Assistant returns the organization's assistant settings, with the ceiling in force
// for the connection in use.
func (s *Service) Assistant(ctx context.Context, tenantID string) (assistant.Settings, error) {
	store, ok := s.assistantStore()
	if !ok {
		return assistant.Settings{}, ErrAssistantUnavailable
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return assistant.Settings{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	set, err := store.GetAssistant(ctx, tid)
	if err != nil || set.Ceiling != aidom.DataClassRestricted {
		return set, err
	}
	conn, err := s.connection(ctx, tid)
	if err != nil {
		return assistant.Settings{}, err
	}
	return set.At(conn), nil
}

// SaveAssistant changes the assistant settings.
func (s *Service) SaveAssistant(ctx context.Context, tenantID string, in assistant.Settings, actx auditapp.AuditContext, may ailimit.Authority) (AssistantView, error) {
	store, ok := s.assistantStore()
	if !ok {
		return AssistantView{}, ErrAssistantUnavailable
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return AssistantView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if err := in.Validate(); err != nil {
		return AssistantView{}, err
	}
	stored, err := store.GetAssistant(ctx, tid)
	if err != nil {
		return AssistantView{}, err
	}
	conn, err := s.connection(ctx, tid)
	if err != nil {
		return AssistantView{}, err
	}
	// What is in force decides what the person may do and what loosens; what is
	// stored is what the change replaces.
	before := stored.At(conn)
	next := before
	next.Enabled, next.Ceiling, next.KeepPrompts = in.Enabled, in.Ceiling, in.KeepPrompts
	next.RetentionDays, next.HourlyLimit, next.DailyLimit = in.RetentionDays, in.HourlyLimit, in.DailyLimit
	next.RestrictedEnded = false
	var refused error
	next.RestrictedFor, refused = chooseTop(conn, top{before.Ceiling, before.RestrictedFor}, next.Ceiling)
	actx.TenantID = tenantID
	if err := s.limits.Check(ctx, actx, may, ailimitapp.SettingAssistant, before, next); err != nil {
		return AssistantView{}, err
	}
	if refused != nil {
		return AssistantView{}, refused
	}
	loosened := assistant.Loosened(before, next)
	if len(loosened) > 0 {
		if actx.ActorID == "" {
			return AssistantView{}, ErrNoActor
		}
		if err := s.requireLooseningStepUp(ctx, actx.ActorID); err != nil {
			return AssistantView{}, err
		}
	}
	now := s.stamp()
	next.UpdatedAt, next.UpdatedBy = &now, actx.ActorID
	// Written only over the setting this change was compared with.
	saved, err := store.SaveAssistant(ctx, tid, stored, next)
	if err != nil {
		return AssistantView{}, err
	}
	if !saved {
		return AssistantView{}, ErrSettingChanged
	}

	severity := audit.SeverityMedium
	if len(loosened) > 0 {
		severity = audit.SeverityCritical
	}
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAssistantSettingsUpdated, audit.ResourceTypeTenant, tenantID).
		WithChanges(auditapp.DiffChanges(assistantAuditFields(before), assistantAuditFields(next))).
		WithMetadata("loosened", loosened).
		WithMessage(assistantMessage(before, next, loosened)).
		WithSeverity(severity))
	if len(loosened) > 0 && s.notifier != nil {
		s.notifier.NotifyPolicyLoosenedWith(ctx, tenantID, actx, "settings.ai_assistant_widened", "Assistant settings widened",
			"Assistant: "+strings.Join(assistantLoosenedText(loosened, next), "; "),
			"/settings/ai", "changes", assistantLoosenedMessage(loosened, next))
	}
	return AssistantView{Settings: next, Loosened: loosened}, nil
}

// Keys of the audit changes and notice parameters.
const (
	assistantEnabledKey = "enabled"
	assistantCeilingKey = "ceiling"
)

func assistantAuditFields(s assistant.Settings) map[string]any {
	return map[string]any{
		assistantEnabledKey: s.Enabled, assistantCeilingKey: string(s.Ceiling), "keep_prompts": s.KeepPrompts,
		"retention_days": s.RetentionDays, "hourly_limit": s.HourlyLimit, "daily_limit": s.DailyLimit,
	}
}

func assistantMessage(before, next assistant.Settings, loosened []string) string {
	switch {
	case before.Enabled != next.Enabled && next.Enabled:
		return "Assistant turned on"
	case before.Enabled != next.Enabled:
		return "Assistant turned off"
	case len(loosened) > 0:
		return "Assistant settings widened"
	default:
		return "Assistant settings changed"
	}
}

func assistantLoosenedText(reasons []string, next assistant.Settings) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		switch r {
		case assistant.LoosenEnabled:
			out = append(out, "members can now ask the assistant")
		case assistant.LoosenCeilingRaised:
			out = append(out, fmt.Sprintf("data up to %s is now sent to the AI provider", next.Ceiling))
		case assistant.LoosenKeepPrompts:
			out = append(out, "the text sent to the AI provider is now kept with each answer")
		case assistant.LoosenRetention:
			out = append(out, fmt.Sprintf("conversations are now kept %d days", next.RetentionDays))
		case assistant.LoosenLimits:
			out = append(out, "people may now ask more questions")
		}
	}
	return out
}

func assistantLoosenedMessage(reasons []string, next assistant.Settings) *notificationdom.Message {
	items := make([]*notificationdom.Message, 0, len(reasons))
	for _, r := range reasons {
		switch r {
		case assistant.LoosenEnabled:
			items = append(items, notificationdom.Msg("settings.ai_assistant.enabled"))
		case assistant.LoosenCeilingRaised:
			items = append(items, notificationdom.Msg("settings.ai_assistant.ceiling_raised", assistantCeilingKey, string(next.Ceiling)))
		case assistant.LoosenKeepPrompts:
			items = append(items, notificationdom.Msg("settings.ai_assistant.keep_prompts"))
		case assistant.LoosenRetention:
			items = append(items, notificationdom.Msg("settings.ai_assistant.retention_longer", "days", next.RetentionDays))
		case assistant.LoosenLimits:
			items = append(items, notificationdom.Msg("settings.ai_assistant.limits_raised"))
		}
	}
	return notificationdom.Lines("settings.ai_assistant.changes", items)
}
