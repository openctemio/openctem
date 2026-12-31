package tenantai

// Automatic AI triage policy (docs/architecture/ai-triage.md, "Automatic
// triage"): whether new findings are sent to the AI provider without a person
// asking, for which severities, and after what delay.
//
// Security model: the route needs an owner or administrator with
// settings:write. A change that sends more without a person asking (turning
// it on, adding a severity while on) is a loosening: it needs a recent
// re-authentication, is audited at high severity and every owner and
// administrator is told. Tightening (off, fewer severities) and the delay
// need neither, so turning it off in an incident is one click.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// LooseningNotifier tells the organization's owners and administrators that
// a policy was loosened (*tenant.TenantService).
type LooseningNotifier interface {
	NotifyPolicyLoosenedWith(ctx context.Context, tenantID string, actx auditapp.AuditContext, code, title, what, url string, kv ...any)
}

// ErrAutoTriageUnavailable: the store cannot write the policy.
var ErrAutoTriageUnavailable = fmt.Errorf("%w: automatic triage policy store not wired", shared.ErrInternal)

// ErrStepUpUnavailable: a loosening needs a recent re-authentication and no
// step-up check is wired. The change is refused (fail closed), never made
// without the check.
var ErrStepUpUnavailable = errors.New("step-up re-authentication is not available")

// ErrNeedsAI: the person who widens automatic triage cannot use AI. It counts by
// them, so nothing would be sent.
var ErrNeedsAI = fmt.Errorf("%w: only somebody who can use AI may turn automatic triage on or widen it", shared.ErrForbidden)

// SetAIUsers wires who can use AI (docs/specs/ai-access-list.md). Without it
// nobody can, so automatic triage cannot be widened.
func (s *Service) SetAIUsers(may func(ctx context.Context, tenantID, person shared.ID) (bool, error)) {
	s.usesAI = may
}

// autoTriageBy says who automatic triage counts by after a save: the person who
// saves when they can use AI, else whoever it counted by.
func (s *Service) autoTriageBy(ctx context.Context, tid shared.ID, actorID, before string, loosened bool) (string, error) {
	uses := false
	if person, err := shared.IDFromString(actorID); err == nil && s.usesAI != nil {
		if uses, err = s.usesAI(ctx, tid, person); err != nil {
			return "", err
		}
	}
	switch {
	case uses:
		return actorID, nil
	case loosened:
		return "", ErrNeedsAI
	}
	return before, nil
}

// SetStepUpGate wires the recent re-authentication asked for a loosening.
// Without it every loosening is refused (ErrStepUpUnavailable).
func (s *Service) SetStepUpGate(g shared.RecentAuthGate) { s.stepUp = g }

// requireLooseningStepUp asks the actor for a recent re-authentication before
// a loosening of an AI policy (auto triage, use cases, autonomy). It fails
// closed when no step-up check is wired.
func (s *Service) requireLooseningStepUp(ctx context.Context, actorID string) error {
	if s.stepUp == nil {
		return ErrStepUpUnavailable
	}
	return stepup.Require(ctx, s.stepUp, actorID, stepup.TierSensitive)
}

// SetLooseningNotifier wires the owner and administrator notice.
func (s *Service) SetLooseningNotifier(n LooseningNotifier) { s.notifier = n }

// SetAutoTriageDefaults wires the platform defaults that apply to keys an
// organization never saved.
func (s *Service) SetAutoTriageDefaults(fn func() tenant.AISettings) { s.defaults = fn }

func (s *Service) autoTriageDefaults() tenant.AISettings {
	if s.defaults == nil {
		return tenant.AISettings{}
	}
	return s.defaults()
}

// AutoTriageView is the policy in force with the platform defaults applied.
type AutoTriageView struct {
	tenant.AutoTriagePolicy
	// Loosened reports that the saved change was a loosening (audited high,
	// owners and administrators told).
	Loosened bool
}

// GetAutoTriage returns the automatic triage policy in force.
func (s *Service) GetAutoTriage(ctx context.Context, tenantID string) (tenant.AutoTriagePolicy, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return tenant.AutoTriagePolicy{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	p, _, err := s.autoTriage(ctx, tid)
	return p, err
}

// autoTriage is the policy in force and the stored form it was read from.
func (s *Service) autoTriage(ctx context.Context, tid shared.ID) (tenant.AutoTriagePolicy, string, error) {
	a, err := s.repo.Get(ctx, tid, s.autoTriageDefaults())
	if err != nil {
		return tenant.AutoTriagePolicy{}, "", err
	}
	p := a.AutoTriagePolicy()
	if n, err := p.Normalized(); err == nil {
		p = n
	}
	return p, a.StoredPolicy, nil
}

// SetLimits wires the guard that refuses, and records, a loosening by somebody who
// may only tighten.
func (s *Service) SetLimits(g *ailimitapp.Guard) { s.limits = g }

// SaveAutoTriage replaces the automatic triage policy (every key written).
func (s *Service) SaveAutoTriage(ctx context.Context, tenantID string, in tenant.AutoTriagePolicy, actx auditapp.AuditContext, may ailimit.Authority) (AutoTriageView, error) {
	store, ok := s.repo.(tenant.AutoTriagePolicyRepository)
	if !ok {
		return AutoTriageView{}, ErrAutoTriageUnavailable
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return AutoTriageView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	next, err := in.Normalized()
	if err != nil {
		return AutoTriageView{}, err
	}
	before, stored, err := s.autoTriage(ctx, tid)
	if err != nil {
		return AutoTriageView{}, err
	}
	actx.TenantID = tenantID
	if err := s.limits.Check(ctx, actx, may, ailimitapp.SettingAutoTriage, before, next); err != nil {
		return AutoTriageView{}, err
	}
	loosened := tenant.AutoTriageLoosened(before, next)
	if loosened {
		// A loosening is a person's decision: never made without one, and
		// never on a stale sign-in.
		if actx.ActorID == "" {
			return AutoTriageView{}, ErrNoActor
		}
		if err := s.requireLooseningStepUp(ctx, actx.ActorID); err != nil {
			return AutoTriageView{}, err
		}
	}
	// Whoever may only tighten never becomes the person it counts by.
	next.By = before.By
	if may == ailimit.MayLoosen {
		if next.By, err = s.autoTriageBy(ctx, tid, actx.ActorID, before.By, loosened); err != nil {
			return AutoTriageView{}, err
		}
	}
	// Written only over the setting this change was compared with.
	saved, err := store.SaveAutoTriagePolicy(ctx, tid, stored, next)
	if err != nil {
		return AutoTriageView{}, err
	}
	if !saved {
		return AutoTriageView{}, ErrSettingChanged
	}

	severity := audit.SeverityMedium
	if loosened {
		severity = audit.SeverityHigh
	}
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAIAutoTriageUpdated, audit.ResourceTypeTenant, tenantID).
		WithChanges(auditapp.DiffChanges(
			map[string]any{"enabled": before.Enabled, "severities": before.Severities, "delay_seconds": before.DelaySeconds},
			map[string]any{"enabled": next.Enabled, "severities": next.Severities, "delay_seconds": next.DelaySeconds})).
		WithMetadata("loosened", loosened).
		WithMessage(autoTriageMessage(before, next, loosened)).
		WithSeverity(severity))
	if loosened && s.notifier != nil {
		s.notifier.NotifyPolicyLoosenedWith(ctx, tenantID, actx, "settings.ai_auto_triage_widened", "Automatic AI triage widened",
			fmt.Sprintf("automatic AI triage: %s findings that are added one by one are now sent to the AI provider without a person asking",
				strings.Join(next.Severities, ", ")), "/settings/ai",
			"severities", strings.Join(next.Severities, ", "))
	}
	return AutoTriageView{AutoTriagePolicy: next, Loosened: loosened}, nil
}

func autoTriageMessage(before, next tenant.AutoTriagePolicy, loosened bool) string {
	switch {
	case !before.Enabled && next.Enabled:
		return "Automatic AI triage turned on"
	case before.Enabled && !next.Enabled:
		return "Automatic AI triage turned off"
	case loosened:
		return "Automatic AI triage widened to more severities"
	default:
		return "Automatic AI triage policy changed"
	}
}
