package scope

// Scope entries: one-off expiry, requests, widening approvals, step-up and
// administrator notification (RFC-054 §6.1, §7; owner decisions S3, S5, S6).
//
// Widening (create, activate, a later or removed expiry, a higher tier) is
// the guarded direction. Whether it needs a second person follows the
// organization's scan approval mode (RFC-073 §6, owner decision 2026-10-10:
// approvals are for scans, not scope entries):
//
//   - Off and On: any caller the route lets write scope (scope:write)
//     re-authenticates (step-up) and the entry takes effect at once; there
//     are no requests and no approvals;
//   - Strict: a caller holding attack_surface:scope:approve re-authenticates
//     and the entry needs the tenant's approval count of other approvers
//     before it takes effect (0 = at once); a caller without it only
//     REQUESTS a one-off entry for a single name or address, with a reason;
//     it needs at least one approver;
//   - in every mode, a widening by a person who does not see everything the
//     entry reaches waits for one who does (full_access_approval.go);
//   - every widening that takes effect, and every new request, notifies the
//     tenant's administrators.
//
// Narrowing (deactivate, delete, an earlier expiry, a lower tier) stays one
// click. A call with no actor is a system path: it widens at once.

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Actor is who changes a scope entry and whether they hold
// attack_surface:scope:approve. A zero Actor is the system.
type Actor struct {
	UserID     string
	CanApprove bool
	// Automatic marks a platform path that adds entries on the
	// organization's behalf from evidence (an address its own network holds,
	// research/425). It has no user, like the system, but the organization's
	// approval policy still applies: its entries wait for their approvers
	// when approvals are required, never effective by default.
	Automatic bool
}

func (a Actor) system() bool { return a.UserID == "" }

// SettingsReader reads the tenant's scope settings (*tenant.TenantService).
type SettingsReader interface {
	GetScopeSettings(ctx context.Context, tenantID string) (*tenant.ScopeSettings, error)
}

// AdminDirectory lists the tenant's active owners and administrators
// (*postgres.MemberLifecycleRepository).
type AdminDirectory interface {
	ActiveAdminIDs(ctx context.Context, tenantID shared.ID) ([]shared.ID, error)
}

// InAppNotifier delivers an in-app notification (*integration.NotificationService).
type InAppNotifier interface {
	Notify(ctx context.Context, params notificationdom.NotificationParams) error
}

// SetEntryPolicy wires the settings, the administrator directory and the
// in-app notifier. Without settings the defaults apply; without a directory
// the approval count assumes two administrators (one approval, the safe
// side) and nobody is notified.
func (s *Service) SetEntryPolicy(settings SettingsReader, admins AdminDirectory, inApp InAppNotifier) {
	s.settings, s.admins, s.inApp = settings, admins, inApp
}

// SetGuardrails sets the platform's scope guardrails (RFC-054 §8): checked on
// every new entry, whoever creates it. Nil: the built-in guardrails.
func (s *Service) SetGuardrails(g scopedom.Guardrails) { s.guardrails = &g }

// guardrailsFor are the platform guardrails as one organization sees them:
// its exceptions to the government and military rule apply.
func (s *Service) guardrailsFor(tenantID shared.ID) scopedom.Guardrails {
	g := scopedom.DefaultGuardrails()
	if s.guardrails != nil {
		g = *s.guardrails
	}
	return g.For(tenantID)
}

// SetStepUpGate wires step-up re-authentication for widening. Without it a
// person's widening is refused (fail closed).
func (s *Service) SetStepUpGate(g shared.RecentAuthGate) { s.stepUp = g }

// Entry error codes (the handler answers them with their code).
var (
	ErrOneOffTooLong        = shared.NewDomainError("ONE_OFF_TOO_LONG", "the expiry is beyond the organization's one-off limit", shared.ErrValidation)
	ErrOneOffDisabled       = shared.NewDomainError("ONE_OFF_DISABLED", "one-off scope entries are turned off for this organization", shared.ErrValidation)
	ErrRequestNotAllowed    = shared.NewDomainError("REQUEST_NOT_ALLOWED", "members may not request scope entries in this organization; ask an administrator", shared.ErrForbidden)
	ErrRequestMustBeOneOff  = shared.NewDomainError("REQUEST_MUST_BE_ONE_OFF", "a request is for a one-off entry: set expires_in_days or expires_at", shared.ErrValidation)
	ErrRequestMustBeSingle  = shared.NewDomainError("REQUEST_MUST_BE_SINGLE", "a request is for one name or address, not a wildcard or a range", shared.ErrValidation)
	ErrRequestTier          = shared.NewDomainError("REQUEST_TIER", "a request may not ask for intrusive (t2) probes", shared.ErrValidation)
	ErrWideningNeedsApprove = shared.NewDomainError("WIDENING_NEEDS_APPROVER", "widening a scope entry needs the scope approval permission; ask an administrator", shared.ErrForbidden)
	ErrStepUpNotWired       = shared.NewDomainError("STEP_UP_UNAVAILABLE", "re-authentication is not available; widening is refused", shared.ErrForbidden)
)

// policy is what an entry decision needs from the tenant.
type policy struct {
	settings tenant.ScopeSettings
	admins   int
	// mode is the organization's scan approval mode in force (RFC-073):
	// entries need approvals only in Strict.
	mode scangov.Mode
}

// GovernanceSource answers a tenant's scan approval mode in force and who
// decided it (*scanpolicy.Service). It fails closed (Strict).
type GovernanceSource interface {
	ScanGovernanceMode(ctx context.Context, tenantID shared.ID) (scangov.Mode, string)
}

// SetGovernance wires scan approval governance. Without it every tenant is
// Strict: entries keep the approvals of RFC-054 §7.
func (s *Service) SetGovernance(src GovernanceSource) { s.governance = src }

// ApprovalPolicy answers the tenant's scan approval mode and its source
// (organization or platform).
func (s *Service) ApprovalPolicy(ctx context.Context, tenantID string) (scangov.Mode, string) {
	id, err := shared.IDFromString(tenantID)
	if err != nil || s.governance == nil {
		return scangov.ModeStrict, scangov.SourcePlatform
	}
	return s.governance.ScanGovernanceMode(ctx, id)
}

func (s *Service) loadPolicy(ctx context.Context, tenantID shared.ID) (policy, error) {
	p := policy{admins: 2, mode: scangov.ModeStrict}
	if s.governance != nil {
		p.mode, _ = s.governance.ScanGovernanceMode(ctx, tenantID)
	}
	if s.settings != nil {
		st, err := s.settings.GetScopeSettings(ctx, tenantID.String())
		if err != nil {
			return p, fmt.Errorf("read scope settings: %w", err)
		}
		if st != nil {
			p.settings = *st
		}
	}
	if s.admins != nil {
		ids, err := s.admins.ActiveAdminIDs(ctx, tenantID)
		if err != nil {
			return p, fmt.Errorf("count administrators: %w", err)
		}
		p.admins = len(ids)
	}
	return p, nil
}

// twoPerson reports whether entries keep the RFC-054 approvals and requests
// (Strict only).
func (p policy) twoPerson() bool { return scangov.ScopeEntriesNeedApproval(p.mode) }

// entriesNeedApproval reports whether the tenant's scope entries and
// exclusions need a second person (the Strict mode). Without governance, or
// when the mode cannot be read, they do (fail closed).
func (s *Service) entriesNeedApproval(ctx context.Context, tenantID shared.ID) bool {
	if s.governance == nil {
		return true
	}
	m, _ := s.governance.ScanGovernanceMode(ctx, tenantID)
	return scangov.ScopeEntriesNeedApproval(m)
}

// mayWiden reports whether a person may widen an entry directly: they hold
// the approval permission, or the organization needs no approvals for
// entries (the route already required scope:write).
func (a Actor) mayWiden(needsApproval bool) bool { return a.CanApprove || !needsApproval }

// approvals is the approval count for a widening of an entry of tier tier.
func (p policy) approvals(tier scopedom.Tier, request bool) int {
	n := p.settings.EffectiveApprovalsUnder(p.mode, p.admins, tier == scopedom.TierIntrusive)
	if request && n < 1 {
		n = 1
	}
	return n
}

// requireStepUp asks the actor to have re-authenticated as the
// organization's sensitive rule says (scope and exclusion approvals are
// sensitive: off unless the organization turns the tier on). Fails closed
// without a gate.
// RequireStepUp asks for the recent re-authentication a widening change
// needs (a bulk change asks it once for the whole batch).
func (s *Service) RequireStepUp(ctx context.Context, a Actor) error { return s.requireStepUp(ctx, a) }

func (s *Service) requireStepUp(ctx context.Context, a Actor) error {
	if a.system() {
		return nil
	}
	if s.stepUp == nil {
		return ErrStepUpNotWired
	}
	return stepup.Require(ctx, s.stepUp, a.UserID, stepup.TierSensitive)
}

// expiryBound is the longest an entry of tier may last, in days, and the
// error for going past it: the organization's t2 maximum for an intrusive
// entry (RFC-054 §12.4), the one-off bound for any other.
func expiryBound(p policy, tier scopedom.Tier) (int, error) {
	if tier == scopedom.TierIntrusive {
		days, _ := p.settings.T2Max()
		return days, scopedom.ErrIntrusiveTooLong
	}
	return p.settings.MaxDays(), ErrOneOffTooLong
}

// resolveExpiry turns expires_in_days / expires_at into an expiry within the
// tenant's bound for tier (nil: permanent).
func resolveExpiry(p policy, tier scopedom.Tier, now time.Time, at *time.Time, days *int) (*time.Time, error) {
	maxDays, tooLong := expiryBound(p, tier)
	switch {
	case days != nil:
		if *days < 1 || *days > maxDays {
			return nil, fmt.Errorf("%w: expires_in_days must be between 1 and %d", tooLong, maxDays)
		}
		e := now.Add(time.Duration(*days) * 24 * time.Hour)
		return &e, nil
	case at != nil:
		if !at.After(now) {
			return nil, fmt.Errorf("%w: expires_at must be in the future", shared.ErrValidation)
		}
		if at.After(now.Add(time.Duration(maxDays)*24*time.Hour + time.Minute)) {
			return nil, fmt.Errorf("%w: at most %d days", tooLong, maxDays)
		}
		e := at.UTC()
		return &e, nil
	}
	return nil, nil
}

// intrusivePermanent reports whether the organization allows permanent t2
// entries.
func (p policy) intrusivePermanent() bool {
	_, permanent := p.settings.T2Max()
	return permanent
}

// singleTarget reports whether a pattern names one name or one address.
func singleTarget(t scopedom.TargetType, pattern string) bool {
	if strings.Contains(pattern, "*") {
		return false
	}
	switch t {
	case scopedom.TargetTypeDomain, scopedom.TargetTypeSubdomain, scopedom.TargetTypeURL,
		scopedom.TargetTypeWebsite, scopedom.TargetTypeAPI, scopedom.TargetTypeHost:
		return true
	case scopedom.TargetTypeIPAddress:
		_, err := netip.ParseAddr(strings.TrimSpace(pattern))
		return err == nil
	}
	return false
}

// entryDecision is how a new or widened entry is created.
type entryDecision struct {
	expiresAt *time.Time
	tier      scopedom.Tier
	approvals int
	request   bool
	// intrusivePermanent: the organization allows permanent t2 entries.
	intrusivePermanent bool
	// discovery is the switch of the new entry (nil: on).
	discovery *bool
	// fullAccess: an approver needs access to all assets, because the author
	// does not see everything the entry reaches.
	fullAccess bool
}

func (s *Service) decideNewEntry(ctx context.Context, tenantID shared.ID, targetType scopedom.TargetType, in CreateTargetInput, now time.Time, preview bool) (entryDecision, error) {
	d := entryDecision{discovery: in.Discovery}
	p, err := s.loadPolicy(ctx, tenantID)
	if err != nil {
		return d, err
	}
	tierText := in.MaxTier
	if tierText == "" {
		tierText = p.settings.Tier()
	}
	if d.tier, err = scopedom.ParseTier(tierText); err != nil {
		return d, err
	}
	if d.expiresAt, err = resolveExpiry(p, d.tier, now, in.ExpiresAt, in.ExpiresInDays); err != nil {
		return d, err
	}
	// A t2 entry's expiry is its own bound (t2_max_duration), not a one-off.
	if d.expiresAt != nil && d.tier != scopedom.TierIntrusive && p.settings.OneOffPolicy() == tenant.OneOffDisabled {
		return d, ErrOneOffDisabled
	}
	d.intrusivePermanent = p.intrusivePermanent()
	if d.tier == scopedom.TierIntrusive && d.expiresAt == nil && !d.intrusivePermanent {
		return d, scopedom.ErrIntrusiveNeeds
	}
	if in.Actor.system() {
		if in.Actor.Automatic {
			d.approvals = p.approvals(d.tier, false)
		}
		return d, nil
	}
	if !in.Actor.mayWiden(p.twoPerson()) {
		d.request = true
		switch {
		case p.settings.OneOffPolicy() != tenant.OneOffAdminsAndRequests:
			return d, ErrRequestNotAllowed
		case d.expiresAt == nil:
			return d, ErrRequestMustBeOneOff
		case !singleTarget(targetType, in.Pattern):
			return d, ErrRequestMustBeSingle
		case d.tier == scopedom.TierIntrusive:
			return d, ErrRequestTier
		case strings.TrimSpace(in.Reason) == "":
			return d, scopedom.ErrReasonRequiredFor
		}
	} else if !preview {
		if err := s.requireStepUp(ctx, in.Actor); err != nil {
			return d, err
		}
	}
	return s.withFullAccessApproval(ctx, tenantID, targetType, in, d, p.approvals(d.tier, d.request))
}

// widenEntry applies a widening change made by actor: step-up and the
// policy's approvals for an approver (or anyone with scope:write when the
// organization needs no approvals); refused for anyone else (they request a
// new entry).
func (s *Service) widenEntry(ctx context.Context, t *scopedom.Target, actor Actor, now time.Time) error {
	if actor.system() {
		t.Widen("", 0, now)
		return nil
	}
	p, err := s.loadPolicy(ctx, t.TenantID())
	if err != nil {
		return err
	}
	if !actor.mayWiden(p.twoPerson()) {
		return ErrWideningNeedsApprove
	}
	if err := s.requireStepUp(ctx, actor); err != nil {
		return err
	}
	approvals, _, err := s.approvalsFor(ctx, t.TenantID(), actor, targetReach(t), p.approvals(t.MaxTier(), false))
	if err != nil {
		return err
	}
	t.Widen(actor.UserID, approvals, now)
	return nil
}

// TargetPreview is what CreateTarget would do, without saving or asking for
// step-up (the review-by-rule preview, RFC-054 §6.7).
type TargetPreview struct {
	Status            scopedom.Status
	ApprovalsRequired int
	StepUpRequired    bool
	// NeedsFullAccess: it would wait for somebody with access to all assets.
	NeedsFullAccess bool
	// DiscoveryLeftOff: the name would be added without discovery because the
	// caller's data scope is limited and they did not ask for discovery.
	DiscoveryLeftOff bool
}

// PreviewTarget runs CreateTarget's checks (guardrails, one-off and request
// rules, approvals) and answers what it would create. An error is the
// refusal CreateTarget would give.
func (s *Service) PreviewTarget(ctx context.Context, input CreateTargetInput) (*TargetPreview, error) {
	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	targetType, err := scopedom.ParseTargetType(input.TargetType)
	if err != nil {
		return nil, err // wraps shared.ErrValidation
	}
	if targetType.Retired() {
		return nil, scopedom.ErrTargetTypeRetired
	}
	if targetType == scopedom.TargetTypeRepository {
		input.Pattern = scopedom.NormalizeRepositoryPattern(input.Pattern)
	}
	if err := scopedom.ValidatePattern(targetType, input.Pattern); err != nil {
		return nil, err // wraps shared.ErrValidation
	}
	g := s.guardrailsFor(tenantID)
	if err := g.CheckPattern(targetType, input.Pattern); err != nil {
		return nil, err
	}
	if err := s.targetDuplicate(ctx, tenantID, targetType, input.Pattern); err != nil {
		return nil, err
	}
	d, err := s.decideNewEntry(ctx, tenantID, targetType, input, time.Now().UTC(), true)
	if err != nil {
		return nil, err
	}
	out := &TargetPreview{Status: scopedom.StatusActive, ApprovalsRequired: d.approvals, StepUpRequired: !d.request && !input.Actor.system()}
	if d.approvals > 0 {
		out.Status = scopedom.StatusPending
	}
	out.NeedsFullAccess = d.fullAccess
	out.DiscoveryLeftOff = input.Discovery == nil && d.discovery != nil && !*d.discovery
	return out, nil
}

// ApproveTarget records the actor's approval of a pending entry. The route
// requires attack_surface:scope:approve and step-up. It reports whether the
// entry took effect.
func (s *Service) ApproveTarget(ctx context.Context, targetID, tenantID string, actor Actor) (*scopedom.Target, bool, error) {
	t, err := s.changeableTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, false, err
	}
	if !actor.CanApprove || actor.system() {
		return nil, false, ErrWideningNeedsApprove
	}
	now := time.Now().UTC()
	before := ledgerEntryOf(t, now)
	effective, err := t.Approve(actor.UserID, now)
	if err != nil {
		return nil, false, err
	}
	// An approved replacement retires the entry it replaces in the same
	// transaction (replace.go).
	if err := s.commitEntryUpdate(ctx, before, t); err != nil {
		return nil, false, err
	}
	if effective {
		if !t.IsProgramEntry() { // not every administrator may know a private program
			s.notifyWidened(ctx, t, "Scope entry approved and in effect", "scope.entry_approved")
		}
		s.scheduleJoin(t.TenantID())
	}
	s.logger.Info("scope target approved", "id", logSafe(targetID), "effective", effective)
	return t, effective, nil
}

// RejectTarget declines a pending entry. The route requires
// attack_surface:scope:approve.
func (s *Service) RejectTarget(ctx context.Context, targetID, tenantID string, actor Actor) (*scopedom.Target, error) {
	t, err := s.changeableTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}
	if !actor.CanApprove || actor.system() {
		return nil, ErrWideningNeedsApprove
	}
	if err := t.Reject(actor.UserID, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := s.targetRepo.Update(ctx, t); err != nil {
		return nil, fmt.Errorf("failed to reject scope target: %w", err)
	}
	s.logger.Info("scope target rejected", "id", logSafe(targetID))
	return t, nil
}

// EffectiveApprovals answers the settings view: the approval count a
// non-intrusive widening needs now, and the number of administrators.
func (s *Service) EffectiveApprovals(ctx context.Context, tenantID string) (approvals, admins int, err error) {
	id, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	p, err := s.loadPolicy(ctx, id)
	if err != nil {
		return 0, 0, err
	}
	return p.approvals(scopedom.TierActive, false), p.admins, nil
}

// ExpireTargets marks entries past their expiry as expired (the sweep).
func (s *Service) ExpireTargets(ctx context.Context) (int64, error) {
	exp, ok := s.targetRepo.(interface {
		ExpireOld(ctx context.Context) (int64, error)
	})
	if !ok {
		return 0, nil
	}
	return exp.ExpireOld(ctx)
}

// notifyWidened tells every administrator that scope grew.
func (s *Service) notifyWidened(ctx context.Context, t *scopedom.Target, title, code string) {
	s.NotifyAdminsMsg(ctx, t.TenantID(), title, entryText(t), entryMessage(code, t))
}

// targetTypeMessage is a scope entry kind as a nested message.
func targetTypeMessage(tt scopedom.TargetType) *notificationdom.Message {
	return notificationdom.Msg("scope.target_type." + scopeCodeSegment(tt.String()))
}

// scopeCodeSegment keeps a value usable as one message-code segment.
func scopeCodeSegment(v string) string {
	if v == "" {
		return "other"
	}
	for _, r := range v {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return "other"
		}
	}
	return v
}

// entryMessage is a scope entry's notice as a message code: the entry kind
// and its deepest probe tier and its expiry as nested messages, and its pattern. extra are more key, value pairs.
func entryMessage(code string, t *scopedom.Target, extra ...any) *notificationdom.Message {
	m := notificationdom.Msg(code, "pattern", t.Pattern(),
		"target_type", targetTypeMessage(t.TargetType()),
		"max_tier", notificationdom.Msg("scope.tier."+scopeCodeSegment(t.MaxTier().String())))
	if e := t.ExpiresAt(); e != nil {
		m.Params["expiry"] = notificationdom.Msg("scope.expiry.until", "expires_at", e.UTC().Format(time.RFC3339))
	} else {
		m.Params["expiry"] = notificationdom.Msg("scope.expiry.permanent")
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if k, ok := extra[i].(string); ok {
			m.Params[k] = extra[i+1]
		}
	}
	return m
}

func describeExpiry(t *scopedom.Target) string {
	if t.ExpiresAt() == nil {
		return "permanent"
	}
	return "until " + t.ExpiresAt().UTC().Format(noticeTimeLayout)
}

// noticeTimeLayout is how notice text writes a time: "6 Jan 2027 14:00 UTC".
const noticeTimeLayout = "2 Jan 2006 15:04 UTC"

// noticeDateLayout is how notice text writes a date: "6 Jan 2027".
const noticeDateLayout = "2 Jan 2006"

// entryText is a scope entry in the plain words of notice text: "IP address
// 192.0.2.10 (permanent, up to safe active probes)".
func entryText(t *scopedom.Target) string {
	return fmt.Sprintf("%s %s (%s, up to %s)", t.TargetType().Label(), t.Pattern(), describeExpiry(t), t.MaxTier().Label())
}

// NotifyAdmins delivers an in-app notification to every active owner and
// administrator of the tenant. Best effort: the change already happened and
// is audited.
func (s *Service) NotifyAdmins(ctx context.Context, tenantID shared.ID, title, body string) {
	s.NotifyAdminsMsg(ctx, tenantID, title, body, nil)
}

// NotifyAdminsMsg is NotifyAdmins with the notice's language-neutral form.
func (s *Service) NotifyAdminsMsg(ctx context.Context, tenantID shared.ID, title, body string, msg *notificationdom.Message) {
	if s.admins == nil || s.inApp == nil {
		return
	}
	ids, err := s.admins.ActiveAdminIDs(ctx, tenantID)
	if err != nil {
		s.logger.Warn("scope notice: list administrators", "error", logger.SanitizeError(err))
		return
	}
	for _, id := range ids {
		uid := id
		if err := s.inApp.Notify(ctx, notificationdom.NotificationParams{
			TenantID: tenantID, Audience: notificationdom.AudienceUser, AudienceID: &uid,
			NotificationType: notificationdom.TypeScopeChange, Title: title, Body: body, Message: msg, Severity: "high",
			ResourceType: "scope", URL: "/scope",
		}); err != nil {
			s.logger.Warn("scope notice: in-app notification", "error", logger.SanitizeError(err))
		}
	}
}
