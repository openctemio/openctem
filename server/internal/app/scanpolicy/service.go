// Package scanpolicy serves the platform policy for scan approval (RFC-073,
// docs/rfcs/RFC-073-scan-approval-governance.md §5): a platform default and
// a per-organization override, set only by a platform administrator, that
// lets the organization choose its scan approval mode or sets the least one;
// and the effective mode of an organization (the stricter of its owner's
// choice and that least mode).
//
// Threat model: the policy can add approvals, never remove those an
// organization's owner chose; a value that used to force Off reads as "the
// organization chooses". Lowering the least mode loosens an organization only
// to its owner's own choice. Every change is an operator's explicit
// choice: super_admin with a fresh console authenticator code (checked by
// the handler) and a reason, written to the admin audit log at critical
// severity, the other platform administrators emailed, and the
// organization told in-app and in its own audit log, with the reason and
// without the administrator's name. No tenant route writes the override. Reads fail closed: an unreadable policy
// or setting is an error, which the callers treat as the strictest answer
// (scope entries keep their approvals; a scan run is refused).
package scanpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/platformchange"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"

	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Admin audit actions.
const (
	ActionDefaultChanged  = "platform.scan_approval_policy_changed"
	ActionTenantOverrides = "organization.scan_approval_policy_changed"
)

// Sources of an effective policy.
const (
	SourcePlatformDefault = "platform_default"
	SourceOrganization    = "organization_override"
)

// cacheTTL bounds how long a replica serves the platform default it read.
const cacheTTL = 15 * time.Second

// ErrVersionConflict: the platform default changed since it was read.
var ErrVersionConflict = fmt.Errorf("%w: the scan approval policy was changed by someone else; reload and try again", shared.ErrConflict)

// ErrNotFound: no platform default stored (tenant_controlled applies).
var ErrNotFound = errors.New("scan approval policy not stored")

// Repository persists the platform default (platform_settings) and the
// per-organization override (tenants.scan_approval_policy).
type Repository interface {
	GetDefault(ctx context.Context) (scangov.PlatformPolicy, int, error)
	SetDefault(ctx context.Context, p scangov.PlatformPolicy, expectedVersion int, by shared.ID, at time.Time) (int, error)
	GetOverride(ctx context.Context, tenantID shared.ID) (*scangov.PlatformPolicy, error)
	SetOverride(ctx context.Context, tenantID shared.ID, p *scangov.PlatformPolicy) error
	// ListFollowingDefault lists the organizations with no override.
	ListFollowingDefault(ctx context.Context) ([]shared.ID, error)
}

// TierCeilings records a change of an organization's scope entry tier
// ceilings with the job signer's ledger (*scope.Service): turning them off
// is accepted by the signer before save, or fails.
type TierCeilings interface {
	CommitTierCeilings(ctx context.Context, tenantID shared.ID, enforced bool, requester string, mode scangov.Mode, save func() error) error
}

// SettingsReader reads an organization's scan governance settings
// (*tenant.TenantService).
type SettingsReader interface {
	GetScanGovernanceSettings(ctx context.Context, tenantID string) (*tenant.ScanGovernanceSettings, error)
}

// AuditWriter writes admin audit rows (admin.AuditLogRepository).
type AuditWriter interface {
	Create(ctx context.Context, log *admin.AuditLog) error
}

// AdminLister lists the active platform administrators (alert recipients).
type AdminLister interface {
	ListActive(ctx context.Context) ([]*admin.AdminUser, error)
}

// Mailer emails the other platform administrators (asynchronous).
type Mailer interface {
	NotifyScopePolicyChanged(ctx context.Context, recipients []string, subject, body string)
}

// TenantNotifier tells an organization's administrators in-app.
type TenantNotifier interface {
	NotifyAdminsMsg(ctx context.Context, tenantID shared.ID, title, body string, msg *notificationdom.Message)
}

// Service reads and changes the policy.
type Service struct {
	repo     Repository
	settings SettingsReader
	audit    AuditWriter
	admins   AdminLister
	mail     Mailer
	tenants  TenantNotifier
	ceilings TierCeilings
	optOut   SharedSensorsOptOut
	log      *logger.Logger

	// changes writes an administrator's change for one organization to that
	// organization's own log.
	changes *platformchange.Recorder

	// managed is MANAGED_SERVICE: it changes the default of the proof
	// requirement, never a stored value (docs/rfcs/RFC-100-shared-sensors.md
	// §6).
	managed bool
	// counter keeps the per-organization daily anomaly counters of
	// shared sensor use (nil: signals off).
	counter AnomalyCounter
	metrics AnomalyMetrics

	mu       sync.Mutex
	cached   *scangov.PlatformPolicy
	cachedV  int
	cachedAt time.Time

	proofCached *bool
	proofVer    int
	proofAt     time.Time

	zonesCached *bool
	zonesVer    int
	zonesAt     time.Time

	thresholdsCached *AnomalyThresholds
	thresholdsAt     time.Time

	// The hold of organizations whose approval the platform forced off
	// (hold.go).
	holdOwners HoldOwners
	holdInApp  HoldInApp
	holdMail   HoldMailer
	holdAudit  HoldAuditor
	now        func() time.Time
}

// NewService creates the service; every dependency but repo may be nil.
func NewService(repo Repository, audit AuditWriter, admins AdminLister, mail Mailer, tenants TenantNotifier, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{repo: repo, audit: audit, admins: admins, mail: mail, tenants: tenants, log: log.With("service", "scan_policy"), now: time.Now}
}

// SetManagedService sets MANAGED_SERVICE (read at start-up). It changes only
// what applies while nothing is stored: the proof requirement defaults on. A
// stored console value always wins.
func (s *Service) SetManagedService(managed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.managed = managed
	s.proofCached, s.zonesCached = nil, nil
}

// SetPlatformChanges writes what an administrator changes for one organization to
// that organization's own audit log, before the change is made.
func (s *Service) SetPlatformChanges(r *platformchange.Recorder) { s.changes = r }

// SetSettings wires the organization settings the effective mode reads.
// Without it every organization is Off unless the policy sets a least mode.
func (s *Service) SetSettings(r SettingsReader) { s.settings = r }

// SetTierCeilings wires the job signer's ledger for the tier ceilings,
// which follow the mode in force (only Strict enforces them).
func (s *Service) SetTierCeilings(c TierCeilings) { s.ceilings = c }

// chosenMode is the owner's choice as it counts now: Off while a hold keeps it
// from applying (hold.go).
func (s *Service) chosenMode(ctx context.Context, tenantID shared.ID) (scangov.Mode, error) {
	m, err := s.ownersChoice(ctx, tenantID)
	if err != nil || m == scangov.ModeOff {
		return m, err
	}
	until, err := s.HeldUntil(ctx, tenantID)
	if err != nil {
		return "", err
	}
	if until != nil {
		return scangov.ModeOff, nil
	}
	return m, nil
}

// ownersChoice is what the organization's owner chose (Off without settings).
func (s *Service) ownersChoice(ctx context.Context, tenantID shared.ID) (scangov.Mode, error) {
	if s.settings == nil {
		return scangov.ModeOff, nil
	}
	st, err := s.settings.GetScanGovernanceSettings(ctx, tenantID.String())
	if err != nil {
		return "", fmt.Errorf("read scan governance settings: %w", err)
	}
	if st == nil {
		return scangov.ModeOff, nil
	}
	return st.EffectiveMode(), nil
}

// commitCeilings runs save, telling the job signer's ledger first when the
// change turns the organization's tier ceilings off, after when it turns
// them on.
func (s *Service) commitCeilings(ctx context.Context, tenantID shared.ID, prev, next scangov.Mode, save func() error) error {
	changed, enforced := scangov.CeilingsChange(prev, next)
	if !changed || s.ceilings == nil {
		return save()
	}
	return s.ceilings.CommitTierCeilings(ctx, tenantID, enforced, "", next, save)
}

// Default returns the platform default and its version (0: nothing stored,
// tenant_controlled).
func (s *Service) Default(ctx context.Context) (scangov.PlatformPolicy, int, error) {
	s.mu.Lock()
	if s.cached != nil && time.Since(s.cachedAt) < cacheTTL {
		p, v := *s.cached, s.cachedV
		s.mu.Unlock()
		return p, v, nil
	}
	s.mu.Unlock()
	p, v, err := s.repo.GetDefault(ctx)
	if errors.Is(err, ErrNotFound) {
		p, v, err = scangov.PolicyTenantControlled, 0, nil
	}
	if err != nil {
		return "", 0, err
	}
	s.mu.Lock()
	s.cached, s.cachedV, s.cachedAt = &p, v, time.Now()
	s.mu.Unlock()
	return p, v, nil
}

// Policy returns an organization's platform policy and where it comes from.
func (s *Service) Policy(ctx context.Context, tenantID shared.ID) (scangov.PlatformPolicy, string, error) {
	o, err := s.repo.GetOverride(ctx, tenantID)
	if err != nil {
		return "", "", fmt.Errorf("read scan approval policy: %w", err)
	}
	if o != nil && o.Valid() {
		return *o, SourceOrganization, nil
	}
	p, _, err := s.Default(ctx)
	if err != nil {
		return "", "", fmt.Errorf("read scan approval policy: %w", err)
	}
	if !p.Valid() {
		return "", "", errors.New("read scan approval policy: invalid stored value")
	}
	return p, SourcePlatformDefault, nil
}

// EffectiveMode is the organization's scan approval mode in force (its
// owner's choice under the platform policy), who decided it
// (scangov.SourceOrganization or SourcePlatform), and the policy.
func (s *Service) EffectiveMode(ctx context.Context, tenantID shared.ID) (scangov.Mode, string, scangov.PlatformPolicy, error) {
	p, _, err := s.Policy(ctx, tenantID)
	if err != nil {
		return "", "", "", err
	}
	chosen, err := s.chosenMode(ctx, tenantID)
	if err != nil {
		return "", "", "", err
	}
	m, src := scangov.Effective(chosen, p)
	return m, src, p, nil
}

// ScanGovernanceMode is EffectiveMode for the scope service: an unreadable
// policy or setting answers Strict (scope entries keep their approvals).
func (s *Service) ScanGovernanceMode(ctx context.Context, tenantID shared.ID) (scangov.Mode, string) {
	m, src, _, err := s.EffectiveMode(ctx, tenantID)
	if err != nil {
		s.log.Warn("scan governance unreadable; strict in force for scope entries", "error", logger.SanitizeError(err))
		return scangov.ModeStrict, scangov.SourcePlatform
	}
	return m, src
}

// TierCeilingsEnforced reports whether the organization's scope entry tier
// ceilings are in force (Strict only; an unreadable mode is Strict).
func (s *Service) TierCeilingsEnforced(ctx context.Context, tenantID shared.ID) bool {
	m, _ := s.ScanGovernanceMode(ctx, tenantID)
	return scangov.TierCeilingsEnforced(m)
}

// Change describes who changes the policy and why.
type Change struct {
	Actor     *admin.AdminUser
	Reason    string
	IP        string
	UserAgent string
}

func (c Change) check() error {
	if c.Actor == nil {
		return fmt.Errorf("%w: a platform administrator changes the policy", shared.ErrForbidden)
	}
	if strings.TrimSpace(c.Reason) == "" || len(c.Reason) > 1000 {
		return fmt.Errorf("%w: a reason (at most 1000 characters) is required", shared.ErrValidation)
	}
	return nil
}

// UpdateDefault changes the platform default. The caller checked super_admin
// and a fresh authenticator code.
func (s *Service) UpdateDefault(ctx context.Context, p scangov.PlatformPolicy, expectedVersion int, c Change) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	if !p.Valid() {
		return 0, fmt.Errorf("%w: policy must be tenant_controlled, on or strict", shared.ErrValidation)
	}
	prev, _, err := s.Default(ctx)
	if err != nil {
		return 0, err
	}
	var v int
	err = s.acrossFollowers(ctx, prev, p, func() error {
		var err error
		v, err = s.repo.SetDefault(ctx, p, expectedVersion, c.Actor.ID(), time.Now().UTC())
		return err
	})
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.cached, s.cachedV, s.cachedAt = &p, v, time.Now()
	s.mu.Unlock()
	s.record(ctx, c, ActionDefaultChanged, nil, string(prev), string(p))
	s.mailOthers(ctx, c, "[Scans] Platform default for scan approval changed",
		fmt.Sprintf("%s changed the platform default for scan approval from %s to %s. Reason: %s",
			c.Actor.Email(), prev, p, strings.TrimSpace(c.Reason)))
	return v, nil
}

// UpdateOverride sets (nil: removes) an organization's override. The caller
// checked super_admin, a fresh authenticator code and that the
// organization exists.
func (s *Service) UpdateOverride(ctx context.Context, tenantID shared.ID, p *scangov.PlatformPolicy, c Change) error {
	if err := c.check(); err != nil {
		return err
	}
	if p != nil && !p.Valid() {
		return fmt.Errorf("%w: policy must be tenant_controlled, on, strict or null", shared.ErrValidation)
	}
	prevMode, _, _, err := s.EffectiveMode(ctx, tenantID)
	if err != nil {
		return err
	}
	prev, err := s.repo.GetOverride(ctx, tenantID)
	if err != nil {
		return err
	}
	nextPolicy := scangov.PolicyTenantControlled
	if p != nil {
		nextPolicy = *p
	} else if nextPolicy, _, err = s.Default(ctx); err != nil {
		return err
	}
	chosen, err := s.chosenMode(ctx, tenantID)
	if err != nil {
		return err
	}
	next, _ := scangov.Effective(chosen, nextPolicy)
	if err := s.changes.Apply(ctx, platformchange.Change{TenantID: tenantID, Item: "scan_approval", Name: "Scan approval",
		Before: platformchange.Values{"set_by_platform": policyText(prev), "in_effect": describeMode(prevMode)},
		After:  platformchange.Values{"set_by_platform": policyText(p), "in_effect": describeMode(next)}, Reason: c.Reason}, func() error {
		return s.commitCeilings(ctx, tenantID, prevMode, next, func() error { return s.repo.SetOverride(ctx, tenantID, p) })
	}); err != nil {
		return err
	}
	s.record(ctx, c, ActionTenantOverrides, &tenantID, policyText(prev), policyText(p))
	s.mailOthers(ctx, c, "[Scans] Scan approval policy changed for an organization",
		fmt.Sprintf("%s changed the scan approval policy of organization %s from %s to %s (in effect: %s). Reason: %s",
			c.Actor.Email(), tenantID, policyText(prev), policyText(p), next, strings.TrimSpace(c.Reason)))
	if s.tenants != nil && prevMode != next {
		s.tenants.NotifyAdminsMsg(ctx, tenantID, "Scan approval changed by your platform administrator",
			"Scan approval in your organization is now "+describeMode(next)+". Step-up, scope exclusions, ownership proof, the platform deny list, audit and notifications still apply.",
			modeChangedMessage(next))
	}
	return nil
}

// acrossFollowers runs save (a change of the platform default from prev to
// next) with the tier ceilings of every organization that follows the
// default and whose mode crosses Strict: those turned off are accepted by
// the job signer before save (any refusal fails the change, and the ones
// already accepted are narrowed back), those turned on are sent after.
func (s *Service) acrossFollowers(ctx context.Context, prev, next scangov.PlatformPolicy, save func() error) error {
	if s.ceilings == nil || prev == next {
		return save()
	}
	ids, err := s.repo.ListFollowingDefault(ctx)
	if err != nil {
		return err
	}
	type crossing struct {
		id         shared.ID
		mode, prev scangov.Mode
	}
	var off, on []crossing
	for _, id := range ids {
		chosen, err := s.chosenMode(ctx, id)
		if err != nil {
			return err
		}
		a, _ := scangov.Effective(chosen, prev)
		b, _ := scangov.Effective(chosen, next)
		changed, enforced := scangov.CeilingsChange(a, b)
		switch {
		case !changed:
		case enforced:
			on = append(on, crossing{id, b, a})
		default:
			off = append(off, crossing{id, b, a})
		}
	}
	noop := func() error { return nil }
	for i, c := range off {
		if err := s.ceilings.CommitTierCeilings(ctx, c.id, false, "", c.mode, noop); err != nil {
			for _, done := range off[:i] {
				_ = s.ceilings.CommitTierCeilings(context.WithoutCancel(ctx), done.id, true, "", done.prev, noop)
			}
			return err
		}
	}
	if err := save(); err != nil {
		for _, done := range off {
			_ = s.ceilings.CommitTierCeilings(context.WithoutCancel(ctx), done.id, true, "", done.prev, noop)
		}
		return err
	}
	for _, c := range on {
		_ = s.ceilings.CommitTierCeilings(context.WithoutCancel(ctx), c.id, true, "", c.mode, noop)
	}
	return nil
}

func policyText(p *scangov.PlatformPolicy) string {
	if p == nil {
		return "platform default"
	}
	return string(*p)
}

// modeChangedMessage is the language-neutral notice of a new scan approval
// mode: the mode is a nested message (scanpolicy.mode.<off|on|strict>).
func modeChangedMessage(m scangov.Mode) *notificationdom.Message {
	return notificationdom.Msg("scanpolicy.approval_changed", "mode", modeMessage(m))
}

func modeMessage(m scangov.Mode) *notificationdom.Message {
	mode := "off"
	switch m {
	case scangov.ModeOn:
		mode = "on"
	case scangov.ModeStrict:
		mode = "strict"
	}
	return notificationdom.Msg("scanpolicy.mode." + mode)
}

func describeMode(m scangov.Mode) string {
	switch m {
	case scangov.ModeOn:
		return "on: the organization's rules decide which scans need approval"
	case scangov.ModeStrict:
		return "strict: matched scans need two approvers, and scope entries need approval"
	}
	return "off: no scan needs approval"
}

// record writes the critical admin audit row and a WARN line for alerting.
func (s *Service) record(ctx context.Context, c Change, action string, tenantID *shared.ID, from, to string) {
	s.recordFor(ctx, c, action, tenantID, scangov.PlatformPolicyKey, from, to)
}

// recordKey is record for another platform setting.
func (s *Service) recordKey(ctx context.Context, c Change, action, key, from, to string) {
	s.recordFor(ctx, c, action, nil, key, from, to)
}

func (s *Service) recordFor(ctx context.Context, c Change, action string, tenantID *shared.ID, key, from, to string) {
	s.log.Warn("platform scanning policy changed", "alert", strings.TrimPrefix(strings.TrimPrefix(action, "platform."), "organization."),
		"admin_id", c.Actor.ID().String(), "setting", key, "from", logger.SanitizeValue(from), "to", logger.SanitizeValue(to))
	if s.audit == nil {
		return
	}
	resourceType := "platform_setting"
	if tenantID != nil {
		resourceType = "tenant"
	}
	entry := admin.NewAuditLogBuilder(c.Actor, action).
		Resource(resourceType, tenantID, key).
		Context(c.IP, c.UserAgent).
		Request("PUT", "", map[string]any{"from": from, "to": to, "reason": strings.TrimSpace(c.Reason)}).
		Critical().
		Build()
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.audit.Create(actx, entry); err != nil {
		s.log.Error("write admin audit for scan approval policy change", "error", err)
	}
}

func (s *Service) mailOthers(ctx context.Context, c Change, subject, body string) {
	if s.admins == nil || s.mail == nil {
		return
	}
	others, err := s.admins.ListActive(ctx)
	if err != nil {
		s.log.Warn("list administrators for scan policy alert", "error", err)
		return
	}
	to := []string{}
	for _, o := range others {
		// A system alert (no actor) goes to every administrator.
		if (c.Actor == nil || o.ID() != c.Actor.ID()) && o.Email() != "" {
			to = append(to, o.Email())
		}
	}
	if len(to) > 0 {
		s.mail.NotifyScopePolicyChanged(ctx, to, subject, body)
	}
}

// Override returns an organization's override (nil: the platform default).
func (s *Service) Override(ctx context.Context, tenantID shared.ID) (*scangov.PlatformPolicy, error) {
	return s.repo.GetOverride(ctx, tenantID)
}
