// Package scangov is scan approval governance (RFC-073,
// docs/rfcs/RFC-073-scan-approval-governance.md): the organization's
// approval settings (the mode an owner chooses and the approval rules).
//
// Threat model. Scan approval is an organization's own control, opt-in,
// against a careless or compromised member running a scan the organization
// would not want. Turning it off or loosening the rules is the guarded
// direction: the mode is owner-only, the rules owner or administrator, both
// behind step-up re-authentication and a reason, audited at high severity.
// A platform administrator may set the least mode (scanpolicy); a choice below
// it is refused, a stricter one never is. Every read and write is the authenticated
// tenant's own settings section. Platform abuse controls (deny list, domain
// proof for platform sensors, exclusions, scope, act scope) are independent
// of this and stay on in every mode.
package scangov

import (
	"context"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ModeSource answers an organization's mode in force (*scanpolicy.Service).
type ModeSource interface {
	EffectiveMode(ctx context.Context, tenantID shared.ID) (scangov.Mode, string, scangov.PlatformPolicy, error)
	// HeldUntil is when the owner's choice applies again after the platform
	// kept it off (nil: it applies now); ReleaseHold applies it at once.
	HeldUntil(ctx context.Context, tenantID shared.ID) (*time.Time, error)
	ReleaseHold(ctx context.Context, tenantID shared.ID) error
}

// SettingsStore reads and writes the organization's settings section
// (*tenant.TenantService).
type SettingsStore interface {
	GetScanGovernanceSettings(ctx context.Context, tenantID string) (*tenant.ScanGovernanceSettings, error)
	UpdateScanGovernanceSettings(ctx context.Context, tenantID string, change func(*tenant.ScanGovernanceSettings) error,
		action audit.Action, reason string, actx auditapp.AuditContext) (*tenant.ScanGovernanceSettings, error)
}

// TierCeilings records a change of the organization's scope entry tier
// ceilings with the job signer's ledger (*scope.Service): turning them off
// is accepted by the signer before save, or fails.
type TierCeilings interface {
	CommitTierCeilings(ctx context.Context, tenantID shared.ID, enforced bool, requester string, mode scangov.Mode, save func() error) error
}

// Service is scan approval governance.
type Service struct {
	modes    ModeSource
	settings SettingsStore
	log      *logger.Logger
	ceilings TierCeilings
	// leftovers tells what stays waiting after Strict; nil: nothing is told.
	leftovers ScopeLeftovers

	// Requests and the run gate (wiring.go).
	repo      scangov.Repository
	approvers ApproverDirectory
	scans     ScanSource
	totp      TOTPVerifier
	inApp     InAppNotifier
	audit     AuditLogger
	now       func() time.Time

	// Requester and time facts (requester.go).
	requesters RequesterDirectory
	timezones  TimezoneSource
	// lister lists the tenant's scans for the rule tester (tester.go).
	lister ScanLister
}

// NewService creates the service.
func NewService(modes ModeSource, settings SettingsStore, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{modes: modes, settings: settings, log: log.With("service", "scan_governance")}
}

// SetTierCeilings wires the job signer's ledger for the tier ceilings,
// which follow the mode (in force only in Strict).
func (s *Service) SetTierCeilings(c TierCeilings) { s.ceilings = c }

// View is the organization's settings as the settings page shows them.
type View struct {
	Settings tenant.ScanGovernanceSettings
	// Mode in force and who decided it; Policy is the platform policy.
	Mode   scangov.Mode
	Source string
	Policy scangov.PlatformPolicy
	// HeldUntil is when the owner's choice applies again (nil: it applies
	// now).
	HeldUntil *time.Time
	// ExclusionsWaiting, after a change that leaves Strict: scope exclusions
	// that stay waiting until a person confirms them.
	ExclusionsWaiting int
}

// ScopeLeftovers answers how many scope exclusions stay waiting after the
// organization left Strict, and tells who can confirm them.
type ScopeLeftovers interface {
	LeftStrict(ctx context.Context, tenantID shared.ID) (int, error)
}

// SetScopeLeftovers wires what leaving Strict reports.
func (s *Service) SetScopeLeftovers(l ScopeLeftovers) { s.leftovers = l }

// Settings returns the organization's settings and the mode in force.
func (s *Service) Settings(ctx context.Context, tenantID shared.ID) (*View, error) {
	st, err := s.settings.GetScanGovernanceSettings(ctx, tenantID.String())
	if err != nil {
		return nil, err
	}
	m, src, p, err := s.modes.EffectiveMode(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	held, err := s.modes.HeldUntil(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if next, _ := scangov.Effective(st.EffectiveMode(), p); next == m {
		held = nil // nothing waits
	}
	return &View{Settings: *st, Mode: m, Source: src, Policy: p, HeldUntil: held}, nil
}

// SetMode changes the owner's choice (the route checked the owner role and
// step-up). A mode below the least one the platform set is refused. The choice
// applies at once, so it also ends a hold (scanpolicy). Turning the mode on
// with no rule seeds the Light preset, so On is never silently empty.
func (s *Service) SetMode(ctx context.Context, tenantID shared.ID, m scangov.Mode, reason string, actx auditapp.AuditContext) (*View, error) {
	if !m.Valid() {
		return nil, fmt.Errorf("%w: scan approval must be off, on or strict", shared.ErrValidation)
	}
	prev, _, p, err := s.modes.EffectiveMode(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !scangov.TenantMayChoose(m, p) {
		return nil, scangov.ErrModeForced
	}
	save := func() error {
		_, err := s.settings.UpdateScanGovernanceSettings(ctx, tenantID.String(), func(st *tenant.ScanGovernanceSettings) error {
			st.Mode = m
			if m != scangov.ModeOff && len(st.Rules) == 0 {
				st.Rules = scangov.Preset(scangov.PresetLight)
			}
			return nil
		}, audit.ActionScanGovernanceModeChanged, reason, actx)
		if err != nil {
			return err
		}
		return s.modes.ReleaseHold(ctx, tenantID)
	}
	next, _ := scangov.Effective(m, p)
	if changed, enforced := scangov.CeilingsChange(prev, next); changed && s.ceilings != nil {
		err = s.ceilings.CommitTierCeilings(ctx, tenantID, enforced, actx.ActorID, next, save)
	} else {
		err = save()
	}
	if err != nil {
		return nil, err
	}
	v, err := s.Settings(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if s.leftovers != nil && scangov.ScopeEntriesNeedApproval(prev) && !scangov.ScopeEntriesNeedApproval(next) {
		// The mode is saved: a failure here must not say it is not.
		if v.ExclusionsWaiting, err = s.leftovers.LeftStrict(ctx, tenantID); err != nil {
			s.log.Warn("scan approval: exclusions that stay waiting", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
	return v, nil
}

// RulesInput replaces the approval rules (and the pending expiry).
type RulesInput struct {
	Rules             []scangov.Rule
	PendingExpiryDays int
	Reason            string
}

// SetRules replaces the rules (the route checked an administrator and
// step-up).
func (s *Service) SetRules(ctx context.Context, tenantID shared.ID, in RulesInput, actx auditapp.AuditContext) (*View, error) {
	rules, err := scangov.Normalize(in.Rules)
	if err != nil {
		return nil, err
	}
	_, err = s.settings.UpdateScanGovernanceSettings(ctx, tenantID.String(), func(st *tenant.ScanGovernanceSettings) error {
		st.Rules, st.PendingExpiryDays = rules, in.PendingExpiryDays
		return nil
	}, audit.ActionScanGovernanceRulesUpdated, in.Reason, actx)
	if err != nil {
		return nil, err
	}
	return s.Settings(ctx, tenantID)
}
