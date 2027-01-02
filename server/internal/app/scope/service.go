// Package scope implements the application service for the scope bounded context — orchestrates pkg/domain/scope entities and cross-cutting concerns (audit, notifications, RBAC).
package scope

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Service handles scope configuration business operations.
type Service struct {
	targetRepo    scopedom.TargetRepository
	exclusionRepo scopedom.ExclusionRepository
	assetRepo     asset.Repository
	logger        *logger.Logger

	// Entry policy (entries.go): settings, administrators, notices, step-up.
	settings SettingsReader
	admins   AdminDirectory
	inApp    InAppNotifier
	stepUp   shared.RecentAuthGate
	// Approvers (approvers.go): who may approve, the authenticator check
	// for an owner's own approval, approval emails and channels.
	approvers  ApproverDirectory
	totp       TOTPVerifier
	mail       ApprovalMailer
	channels   ChannelNotifier
	webBaseURL string
	// auditor records the system decisions (attestation.go).
	auditor SystemAuditor
	// governance is the scan approval mode source (entries.go).
	governance GovernanceSource
	// guardrails are the platform's scope guardrails (nil: the defaults).
	guardrails *scopedom.Guardrails
	// programExcl lists program exclusions for the authority check (RFC-065).
	programExcl ProgramExclusionReader
	// programs names the programs of a scope snapshot (snapshot.go).
	programs ProgramLister
	// letters are the authorization letters letter entries name (letters.go).
	letters scopedom.LetterRepository
	// Coverage of the inventory (GetStats): counted in SQL over the
	// caller's data scope.
	coverage  CoverageCounter
	dataScope DataScopeResolver
	// recorded reads the addresses of excluded names (derived_addresses.go).
	recorded RecordedAddressReader
	derived  derivedCache // the last read of recorded, per tenant
	// others reads the other names of assets (other_names.go).
	others OtherNameReader
	// exclusionMatches backs the bulk exclusion preview (bulk_exclusions.go).
	exclusionMatches ExclusionMatchCounter
	// entryImpact backs the bulk entry change preview (entry_impact.go).
	entryImpact EntryImpactCounter
	// effects closes and reopens findings after exclusion changes (effects.go).
	effects *Effects
	// The scope join after a committed change (join.go).
	joiner  ScopeJoiner
	visible VisibleAssetCounter
	// ledger is the job signer's scope ledger (ledger.go); nil: none.
	ledger LedgerFeed

	// zones: the scan zones a pattern replacement reports on (replace.go).
	zones ZoneLister
	// ciTrustLinks links CI trusts to the entries they manage (ci_trust.go).
	ciTrustLinks scopedom.CITrustLinkRepository
	// ledgerTemplates lists the approved template versions for snapshots.
	ledgerTemplates LedgerTemplateSource
	// providers keeps the provider addresses card's decisions
	// (provider_addresses.go).
	providers ProviderAddressStore
}

// NewService creates a new Service.
func NewService(
	targetRepo scopedom.TargetRepository,
	exclusionRepo scopedom.ExclusionRepository,
	assetRepo asset.Repository,
	log *logger.Logger,
) *Service {
	return &Service{
		targetRepo:    targetRepo,
		exclusionRepo: exclusionRepo,
		assetRepo:     assetRepo,
		logger:        log.With("service", "scope"),
	}
}

// =============================================================================
// Target Operations
// =============================================================================

// CreateTargetInput represents the input for creating a scope target.
type CreateTargetInput struct {
	TenantID    string   `validate:"required,uuid"`
	TargetType  string   `validate:"required"`
	Pattern     string   `validate:"required,max=500"`
	Description string   `validate:"max=1000"`
	Priority    int      `validate:"min=0,max=100"`
	Tags        []string `validate:"max=20,dive,max=50"`
	CreatedBy   string   `validate:"max=200"`

	// Entry fields (RFC-054 §6.1).
	Reason        string `validate:"max=1000"`
	ExpiresAt     *time.Time
	ExpiresInDays *int
	MaxTier       string `validate:"omitempty,oneof=t0 t1 t2 T0 T1 T2"`
	// Actor is the caller (zero: a system path, effective at once).
	Actor Actor
	// Origin is the creating path (empty: manual, request or system from
	// the actor).
	Origin scopedom.Origin
	// Discovery: discovery from the entry (nil: on). It runs only for a
	// permanent domain entry (research/53 SC1).
	Discovery *bool
	// AuthorizationSource: ownership (default), self_attestation or
	// authorization_letter; all follow the organization's approval policy.
	// Program entries are created only by the programs service (RFC-065).
	AuthorizationSource string
	// LetterID names the letter of an authorization_letter entry: the
	// tenant's, valid now (RFC-065 §13).
	LetterID string

	// batch: one of several entries added in one request (CreateTargets),
	// which tells the administrators once for the whole batch.
	batch bool
	// inactive: the entry starts inactive (a CI trust's entry waiting for its
	// first verified run, ci_trust.go).
	inactive bool
}

// CreateTarget creates a scope entry: effective at once, pending approval,
// or a member's pending request (entries.go).
func (s *Service) CreateTarget(ctx context.Context, input CreateTargetInput) (*scopedom.Target, error) {
	s.logger.Info("creating scope target", "type", logSafe(input.TargetType), "pattern", logSafe(input.Pattern))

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
		// One spelling per repository pattern, so duplicates are found.
		input.Pattern = scopedom.NormalizeRepositoryPattern(input.Pattern)
	}
	source, err := scopedom.ParseGeneralSource(input.AuthorizationSource)
	if err != nil {
		return nil, err
	}
	if err := scopedom.ValidatePattern(targetType, input.Pattern); err != nil {
		return nil, err // wraps shared.ErrValidation
	}

	if err := s.targetDuplicate(ctx, tenantID, targetType, input.Pattern); err != nil {
		return nil, err
	}

	g := s.guardrailsFor(tenantID)
	if err := g.CheckPattern(targetType, input.Pattern); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	d, err := s.decideNewEntry(ctx, tenantID, targetType, input, now, false)
	if err != nil {
		return nil, err
	}
	target, err := scopedom.NewEntry(tenantID, targetType, input.Pattern, input.Description, input.CreatedBy, scopedom.EntryOptions{
		Reason: input.Reason, ExpiresAt: d.expiresAt, MaxTier: d.tier, ApprovalsRequired: d.approvals,
		IntrusivePermanent: d.intrusivePermanent, Now: now,
	})
	if err != nil {
		return nil, err
	}

	// Apply optional settings
	if input.Priority > 0 {
		if err := target.UpdatePriority(input.Priority); err != nil {
			return nil, err
		}
	}
	if len(input.Tags) > 0 {
		target.UpdateTags(input.Tags)
	}
	target.SetOrigin(entryOrigin(input.Origin, input.Actor, d.request))
	var ref *shared.ID
	if source == scopedom.AuthLetter {
		if ref, err = s.letterRef(ctx, tenantID, input.LetterID); err != nil {
			return nil, err
		}
	}
	if err := target.SetAuthorization(source, ref); err != nil {
		return nil, err
	}
	if d.discovery != nil {
		target.SetDiscovery(*d.discovery)
	}
	if input.inactive && target.IsActive() {
		target.Deactivate()
	}

	if err := s.commitEntry(ctx, nil, target, false, func() error {
		if err := s.targetRepo.Create(ctx, target); err != nil {
			return fmt.Errorf("failed to create scope target: %w", err)
		}
		return nil
	}); err != nil {
		// A concurrent create won the unique key: name the row it made.
		if errors.Is(err, scopedom.ErrTargetAlreadyExists) {
			if dup := s.targetDuplicate(ctx, tenantID, targetType, input.Pattern); dup != nil {
				return nil, dup
			}
		}
		return nil, err
	}

	switch {
	case target.IsPending():
		s.notifyRequested(ctx, target)
	case !input.Actor.system() && !input.batch:
		s.notifyWidened(ctx, target, "Scope entry added", "scope.entry_added")
	}
	if target.IsActive() {
		s.scheduleJoin(tenantID)
	}
	s.logger.Info("scope target created", "id", target.ID().String(), "pattern", logSafe(input.Pattern), "status", target.Status().String())
	return target, nil
}

// targetDuplicate refuses a new entry whose pattern the tenant already has
// (no port or protocol limit), naming the existing entry so the caller can
// act on it. The lookup is the tenant's own rows only.
func (s *Service) targetDuplicate(ctx context.Context, tenantID shared.ID, targetType scopedom.TargetType, pattern string) error {
	existing, err := s.targetRepo.FindByPattern(ctx, tenantID, targetType, pattern)
	if err != nil {
		return fmt.Errorf("failed to check target existence: %w", err)
	}
	if existing != nil {
		return scopedom.NewTargetDuplicate(*existing)
	}
	return nil
}

// exclusionDuplicate is targetDuplicate for exclusions.
func (s *Service) exclusionDuplicate(ctx context.Context, tenantID shared.ID, exclusionType scopedom.ExclusionType, pattern string) error {
	existing, err := s.exclusionRepo.FindByPattern(ctx, tenantID, exclusionType, pattern)
	if err != nil {
		return fmt.Errorf("failed to check exclusion existence: %w", err)
	}
	if existing != nil {
		return scopedom.NewExclusionDuplicate(*existing)
	}
	return nil
}

// GetTarget retrieves a scope target by tenant ID and ID.
func (s *Service) GetTarget(ctx context.Context, tenantID string, targetID string) (*scopedom.Target, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(targetID)
	if err != nil {
		return nil, shared.ErrNotFound
	}
	return s.targetRepo.GetByID(ctx, parsedTenantID, parsedID)
}

// UpdateTargetInput represents the input for updating a scope target.
type UpdateTargetInput struct {
	Description *string  `validate:"omitempty,max=1000"`
	Priority    *int     `validate:"omitempty,min=0,max=100"`
	Tags        []string `validate:"omitempty,max=20,dive,max=50"`

	// Entry fields (RFC-054 §6.1). A later or removed expiry, or a higher
	// tier, widens: it needs step-up, and in Strict the approval permission;
	// it sends the entry back to review when approvals are required.
	Reason        *string `validate:"omitempty,max=1000"`
	ExpiresAt     *time.Time
	ExpiresInDays *int
	ClearExpiry   bool
	MaxTier       *string `validate:"omitempty,oneof=t0 t1 t2 T0 T1 T2"`
	// Discovery switches discovery on or off. Turning it on widens what is
	// discovered (names under the entry join the inventory): step-up (and
	// in Strict the approval permission), and every administrator is told;
	// it does not send the entry back to review (discovery is passive).
	Discovery *bool
	Actor     Actor
}

// changesEntry reports whether the update touches the entry fields (expiry,
// tier, reason, discovery): a program entry takes those from its program.
func (in UpdateTargetInput) changesEntry() bool {
	return in.Reason != nil || in.ExpiresAt != nil || in.ExpiresInDays != nil || in.ClearExpiry ||
		in.MaxTier != nil || in.Discovery != nil
}

// UpdateTarget updates an existing scope target.
func (s *Service) UpdateTarget(ctx context.Context, targetID string, tenantID string, input UpdateTargetInput) (*scopedom.Target, error) {
	target, access, err := s.correctableTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}
	if target.IsProgramEntry() && input.changesEntry() {
		return nil, scopedom.ErrProgramManaged
	}
	// A superseded entry keeps its history; only its notes change.
	if target.IsSuperseded() && input.changesEntry() {
		return nil, scopedom.ErrEntrySuperseded
	}
	if input.changesEntry() {
		if err := s.refuseCITrustManaged(ctx, target); err != nil {
			return nil, err
		}
	}
	before := ledgerEntryOf(target, time.Now())
	discovered := target.Discovery()

	if input.Description != nil {
		target.UpdateDescription(*input.Description)
	}
	if input.Priority != nil {
		if err := target.UpdatePriority(*input.Priority); err != nil {
			return nil, err
		}
	}
	if input.Tags != nil {
		target.UpdateTags(input.Tags)
	}
	discoveryOn, err := s.applyDiscovery(ctx, target, input)
	if err != nil {
		return nil, err
	}
	widened, err := s.applyEntryUpdate(ctx, target, input)
	if err != nil {
		return nil, err
	}
	if err := s.checkUpdatedReach(ctx, target, access, discovered); err != nil {
		return nil, err
	}

	if err := s.commitEntry(ctx, before, target, false, func() error {
		if err := s.targetRepo.Update(ctx, target); err != nil {
			return fmt.Errorf("failed to update scope target: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if widened {
		if target.IsPending() {
			s.notifyRequested(ctx, target)
		} else if !input.Actor.system() {
			s.notifyWidened(ctx, target, "Scope entry widened", "scope.entry_widened")
		}
	} else if discoveryOn && !input.Actor.system() {
		s.notifyWidened(ctx, target, "Discovery turned on for a scope entry", "scope.discovery_on")
	}

	if target.IsActive() {
		s.scheduleJoin(target.TenantID())
	}
	s.logger.Info("scope target updated", "id", logSafe(targetID), "widened", widened)
	return target, nil
}

// applyDiscovery applies a discovery switch and reports whether it went from
// off to on (a widening: step-up, and in Strict approvers only).
func (s *Service) applyDiscovery(ctx context.Context, t *scopedom.Target, in UpdateTargetInput) (bool, error) {
	if in.Discovery == nil || *in.Discovery == t.DiscoverySetting() {
		return false, nil
	}
	if !*in.Discovery {
		t.SetDiscovery(false) // narrowing
		return false, nil
	}
	if !in.Actor.system() && !in.Actor.mayWiden(s.entriesNeedApproval(ctx, t.TenantID())) {
		return false, ErrWideningNeedsApprove
	}
	if err := s.requireStepUp(ctx, in.Actor); err != nil {
		return false, err
	}
	t.SetDiscovery(true)
	return true, nil
}

// applyEntryUpdate applies the entry fields of an update and reports whether
// the change widened the entry. Nothing is changed when the caller may not
// make the change.
func (s *Service) applyEntryUpdate(ctx context.Context, t *scopedom.Target, in UpdateTargetInput) (bool, error) {
	now := time.Now().UTC()
	tier := t.MaxTier()
	if in.MaxTier != nil {
		parsed, err := scopedom.ParseTier(*in.MaxTier)
		if err != nil {
			return false, err
		}
		tier = parsed
	}
	expiryChange := in.ClearExpiry || in.ExpiresAt != nil || in.ExpiresInDays != nil
	next := t.ExpiresAt()
	var pol *policy
	if expiryChange || tier == scopedom.TierIntrusive {
		p, err := s.loadPolicy(ctx, t.TenantID())
		if err != nil {
			return false, err
		}
		pol = &p
	}
	if expiryChange {
		next = nil
		if !in.ClearExpiry {
			var err error
			if next, err = resolveExpiry(*pol, tier, now, in.ExpiresAt, in.ExpiresInDays); err != nil {
				return false, err
			}
		}
	}
	if tier == scopedom.TierIntrusive {
		// The organization's t2 bound (RFC-054 §12.4) applies to the
		// expiry the entry will have, also when only the tier is raised.
		if next == nil && !pol.intrusivePermanent() {
			return false, scopedom.ErrIntrusiveNeeds
		}
		if maxDays, _ := pol.settings.T2Max(); next != nil && !pol.intrusivePermanent() &&
			tier > t.MaxTier() && next.After(now.Add(time.Duration(maxDays)*24*time.Hour+time.Minute)) {
			return false, fmt.Errorf("%w: at most %d days", scopedom.ErrIntrusiveTooLong, maxDays)
		}
	}
	// A higher tier, a later or removed expiry, or renewing an expired entry
	// widens.
	widen := tier > t.MaxTier() ||
		(expiryChange && (t.ExtendsExpiry(next) || t.Status() == scopedom.StatusExpired || t.ExpiredAt(now)))
	if widen {
		if t.Status() == scopedom.StatusRejected {
			return false, scopedom.ErrEntryRejected
		}
		if !in.Actor.system() && !in.Actor.mayWiden(s.entriesNeedApproval(ctx, t.TenantID())) {
			return false, ErrWideningNeedsApprove
		}
		if err := s.requireStepUp(ctx, in.Actor); err != nil {
			return false, err
		}
	}
	if in.Reason != nil {
		if err := t.SetReason(*in.Reason, now); err != nil {
			return false, err
		}
	}
	t.SetMaxTier(tier, now)
	if expiryChange {
		t.SetExpiry(next, now)
	}
	if !widen {
		return false, nil
	}
	if t.Status() == scopedom.StatusInactive {
		// Widening the fields of a deactivated entry does not activate it;
		// activating it later is its own widening.
		return true, nil
	}
	p, err := s.loadPolicy(ctx, t.TenantID())
	if err != nil {
		return false, err
	}
	approvals := 0
	if !in.Actor.system() {
		approvals, _, err = s.approvalsFor(ctx, t.TenantID(), in.Actor, targetReach(t), p.approvals(t.MaxTier(), false))
		if err != nil {
			return false, err
		}
	}
	t.Widen(in.Actor.UserID, approvals, now)
	return true, nil
}

// DeleteTarget deletes a scope target by ID with atomic tenant verification.
func (s *Service) DeleteTarget(ctx context.Context, targetID string, tenantID string) error {
	parsedID, err := shared.IDFromString(targetID)
	if err != nil {
		return shared.ErrNotFound
	}

	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	target, _, err := s.correctableTarget(ctx, tenantID, targetID)
	if err != nil {
		return err
	}
	if err := s.refuseCITrustManaged(ctx, target); err != nil {
		return err
	}
	if s.ciTrustLinks != nil {
		// A trust that linked this person's entry does not add it again.
		if err := s.ciTrustLinks.MarkTargetRemoved(ctx, parsedTenantID, parsedID, time.Now().UTC()); err != nil {
			return err
		}
	}
	if err := s.commitEntry(ctx, ledgerEntryOf(target, time.Now()), target, true, func() error {
		return s.targetRepo.Delete(ctx, parsedTenantID, parsedID)
	}); err != nil {
		return err
	}

	s.logger.Info("scope target deleted", "id", targetID)
	return nil
}

// ListTargetsInput represents the input for listing scope targets.
type ListTargetsInput struct {
	TenantID    string   `validate:"omitempty,uuid"`
	TargetTypes []string `validate:"max=20"`
	Statuses    []string `validate:"max=5"`
	Tags        []string `validate:"max=20,dive,max=50"`
	Search      string   `validate:"max=255"`
	Page        int      `validate:"min=0"`
	PerPage     int      `validate:"min=0,max=100"`
	// ExcludeProgramIDs: entries of these programs are not listed.
	ExcludeProgramIDs []string
	// Provider keeps only the entries on this provider's shared addresses
	// (ProviderEntryIDs); empty: no such filter.
	Provider string `validate:"max=100"`
}

// ListTargets retrieves scope targets with filtering and pagination.
func (s *Service) ListTargets(ctx context.Context, input ListTargetsInput) (pagination.Result[*scopedom.Target], error) {
	filter := scopedom.TargetFilter{}

	if input.TenantID != "" {
		filter.TenantID = &input.TenantID
	}

	if len(input.TargetTypes) > 0 {
		types := make([]scopedom.TargetType, 0, len(input.TargetTypes))
		for _, t := range input.TargetTypes {
			if parsed, err := scopedom.ParseTargetType(t); err == nil {
				types = append(types, parsed)
			}
		}
		filter.TargetTypes = types
	}

	if len(input.Statuses) > 0 {
		statuses := make([]scopedom.Status, 0, len(input.Statuses))
		for _, st := range input.Statuses {
			statuses = append(statuses, scopedom.Status(st))
		}
		filter.Statuses = statuses
	}

	if len(input.Tags) > 0 {
		filter.Tags = input.Tags
	}

	if input.Search != "" {
		filter.Search = &input.Search
	}
	filter.ExcludeProgramIDs = input.ExcludeProgramIDs
	if input.Provider != "" {
		ids, err := s.ProviderEntryIDs(ctx, input.TenantID, input.Provider)
		if err != nil {
			return pagination.Result[*scopedom.Target]{}, err
		}
		filter.IDs = ids
		if filter.IDs == nil {
			filter.IDs = []string{}
		}
	}

	page := pagination.New(input.Page, input.PerPage)
	return s.targetRepo.List(ctx, filter, page)
}

// CountTargetsByStatus counts the tenant's targets per stored status, without
// the entries of the programs in excludeProgramIDs (those the caller may not see).
func (s *Service) CountTargetsByStatus(ctx context.Context, tenantID string, excludeProgramIDs []string) (map[scopedom.Status]int64, error) {
	if _, err := shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	return s.targetRepo.CountByStatus(ctx, scopedom.TargetFilter{TenantID: &tenantID, ExcludeProgramIDs: excludeProgramIDs})
}

// HasTargets reports whether the tenant has a scope target in any status,
// leaving out the entries of excludeProgramIDs.
func (s *Service) HasTargets(ctx context.Context, tenantID string, excludeProgramIDs []string) (bool, error) {
	if _, err := shared.IDFromString(tenantID); err != nil {
		return false, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	return s.targetRepo.HasAny(ctx, scopedom.TargetFilter{TenantID: &tenantID, ExcludeProgramIDs: excludeProgramIDs})
}

// CountExclusionsByStatus counts the tenant's exclusions per stored status.
func (s *Service) CountExclusionsByStatus(ctx context.Context, tenantID string) (map[scopedom.Status]int64, error) {
	if _, err := shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	return s.exclusionRepo.CountByStatus(ctx, scopedom.ExclusionFilter{TenantID: &tenantID})
}

// ListActiveTargets retrieves the tenant's scope targets in effect: active
// and not past their expiry. The repository filters on both; re-checking
// here keeps an expired or pending entry from ever reaching a matcher,
// whatever the repository returns.
func (s *Service) ListActiveTargets(ctx context.Context, tenantID string) ([]*scopedom.Target, error) {
	parsedID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	all, err := s.targetRepo.ListActive(ctx, parsedID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := all[:0:0]
	for _, t := range all {
		if t != nil && t.InEffect(now) {
			out = append(out, t)
		}
	}
	return out, nil
}

// ActivateTarget activates a scope target. Activation widens: an approver
// re-authenticates and the entry needs the tenant's approvals; anyone else
// may not activate (they request a new entry). An expired entry is renewed
// with a new expiry instead.
func (s *Service) ActivateTarget(ctx context.Context, targetID string, tenantID string, actor Actor) (*scopedom.Target, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	target, err := s.changeableTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	switch {
	case target.IsSuperseded():
		return nil, scopedom.ErrEntrySuperseded
	case target.Status() == scopedom.StatusRejected:
		return nil, scopedom.ErrEntryRejected
	case target.Status() == scopedom.StatusExpired || target.ExpiredAt(now):
		return nil, scopedom.ErrEntryExpired
	case target.Status() == scopedom.StatusActive:
		return target, nil // nothing to widen
	case target.IsProgramEntry():
		return nil, scopedom.ErrProgramManaged
	case target.IsPending() && s.entriesNeedApproval(ctx, parsedTenantID):
		return target, nil // it waits for its approvals
	}
	// A legacy row the platform no longer accepts (a retired type, a
	// wildcard, a public suffix) never comes back into effect.
	if target.TargetType().Retired() {
		return nil, scopedom.ErrTargetTypeRetired
	}
	if err := scopedom.ValidatePattern(target.TargetType(), target.Pattern()); err != nil {
		return nil, err
	}
	g := s.guardrailsFor(parsedTenantID)
	if err := g.CheckPattern(target.TargetType(), target.Pattern()); err != nil {
		return nil, err
	}
	// An entry a CI trust manages is put into effect by its first verified
	// run, never by hand.
	if err := s.refuseCITrustManaged(ctx, target); err != nil {
		return nil, err
	}
	// A pending entry left from a time the organization required approvals
	// (it no longer does, RFC-073 §6) is put into effect like a new entry:
	// the caller's scope:write and step-up, no second person. Nothing puts
	// it into effect without a person asking.
	before := ledgerEntryOf(target, now)
	if err := s.widenEntry(ctx, target, actor, now); err != nil {
		return nil, err
	}

	if err := s.commitEntryUpdate(ctx, before, target); err != nil {
		return nil, err
	}
	if target.IsPending() {
		s.notifyRequested(ctx, target)
	} else if !actor.system() {
		s.notifyWidened(ctx, target, "Scope entry activated", "scope.entry_activated")
	}

	if target.IsActive() {
		s.scheduleJoin(parsedTenantID)
	}
	s.logger.Info("scope target activated", "id", logSafe(targetID), "status", target.Status().String())
	return target, nil
}

// DeactivateTarget deactivates a scope target.
func (s *Service) DeactivateTarget(ctx context.Context, targetID string, tenantID string) (*scopedom.Target, error) {
	target, access, err := s.correctableTarget(ctx, tenantID, targetID)
	if err != nil {
		return nil, err
	}
	// Turned off it would no longer be their request: they could neither turn
	// it on nor delete it, and could not ask for it again.
	if access == ChangeOwnPending {
		return nil, ErrRequestIsDeleted
	}

	if target.IsSuperseded() {
		return nil, scopedom.ErrEntrySuperseded
	}
	if err := s.refuseCITrustManaged(ctx, target); err != nil {
		return nil, err
	}
	before := ledgerEntryOf(target, time.Now())
	target.Deactivate()

	if err := s.commitEntry(ctx, before, target, false, func() error {
		if err := s.targetRepo.Update(ctx, target); err != nil {
			return fmt.Errorf("failed to deactivate scope target: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.logger.Info("scope target deactivated", "id", targetID)
	return target, nil
}

// =============================================================================
// Exclusion Operations
// =============================================================================

// CreateExclusionInput represents the input for creating a scope exclusion.
type CreateExclusionInput struct {
	TenantID      string     `validate:"required,uuid"`
	ExclusionType string     `validate:"required"`
	Pattern       string     `validate:"required,max=500"`
	Reason        string     `validate:"required,max=1000"`
	ExpiresAt     *time.Time `validate:"omitempty"`
	CreatedBy     string     `validate:"max=200"`
	// PathPrefix and Methods make a `path` exclusion's web rule (RFC-056):
	// the pattern is then a host pattern.
	PathPrefix *string
	Methods    []string
	// Origin is the creating path (empty: manual).
	Origin scopedom.Origin
	// Kind is why it is out of scope (empty: do_not_scan, exclusion_kind.go).
	Kind string
	// ConfirmCritical: the caller confirmed closing critical-tier findings
	// (critical_closures.go).
	ConfirmCritical bool
}

// entryOrigin is the origin a new entry records: the path's own when it
// names one, else a member's request, a system write, or a manual add.
func entryOrigin(given scopedom.Origin, actor Actor, request bool) scopedom.Origin {
	switch {
	case given.Valid():
		return given
	case request:
		return scopedom.OriginRequest
	case actor.system():
		return scopedom.OriginSystem
	}
	return scopedom.OriginManual
}

// CreateExclusion creates a new scope exclusion.
func (s *Service) CreateExclusion(ctx context.Context, input CreateExclusionInput) (*scopedom.Exclusion, error) {
	s.logger.Info("creating scope exclusion", "type", logSafe(input.ExclusionType), "pattern", logSafe(input.Pattern))

	tenantID, err := shared.IDFromString(input.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	exclusionType, err := scopedom.ParseExclusionType(input.ExclusionType)
	if err != nil {
		return nil, err // wraps shared.ErrValidation
	}

	web, err := webRuleFor(exclusionType, input.Pattern, input.PathPrefix, input.Methods)
	if err != nil {
		return nil, err
	}
	pattern := input.Pattern
	if web != nil {
		pattern = scopedom.PathRulePattern(pattern, web.PathPrefix)
	}
	if exclusionType == scopedom.ExclusionTypeRepository {
		pattern = scopedom.NormalizeRepositoryPattern(pattern)
	}
	kind, err := scopedom.ParseExclusionKind(input.Kind)
	if err != nil {
		return nil, err
	}
	if kind.ClosesFindings() && !scopedom.ExclusionTypeNamesAssets(exclusionType) {
		return nil, scopedom.ErrInvalidExclusionKind
	}
	exclusion, err := scopedom.NewExclusion(tenantID, exclusionType, pattern, input.Reason, input.ExpiresAt, input.CreatedBy)
	if err != nil {
		return nil, err
	}
	exclusion.SetKind(kind)
	waits, err := s.checkClosingReach(ctx, tenantID, kind, exclusionType, exclusion.Pattern(), input.ExpiresAt == nil)
	if err != nil {
		return nil, err
	}
	if kind.ClosesFindings() && input.ExpiresAt == nil {
		if err := s.checkCriticalClosures(ctx, tenantID, []BulkExclusionItem{
			{ExclusionType: string(exclusionType), Pattern: exclusion.Pattern()},
		}, input.ConfirmCritical); err != nil {
			return nil, err
		}
	}
	if err := s.exclusionDuplicate(ctx, tenantID, exclusionType, exclusion.Pattern()); err != nil {
		return nil, err
	}
	exclusion.SetWeb(web)
	exclusion.SetOrigin(input.Origin)
	// In Off and On (RFC-073 §6) the creator's scope:write is enough: the
	// exclusion is in effect at once, recorded as approved by its creator.
	// In Strict it waits for an exclusion approver other than the creator, and
	// in every mode one that closes findings where its creator does not see
	// every asset it matches.
	if !waits && !s.entriesNeedApproval(ctx, tenantID) {
		if err := exclusion.TakeEffect(input.CreatedBy); err != nil {
			return nil, err
		}
	}

	if err := s.commitExclusion(ctx, nil, exclusion, false, input.CreatedBy, func() error {
		if err := s.exclusionRepo.Create(ctx, exclusion); err != nil {
			return fmt.Errorf("failed to create scope exclusion: %w", err)
		}
		return nil
	}); err != nil {
		// A concurrent create won the unique key: name the row it made.
		if errors.Is(err, scopedom.ErrExclusionAlreadyExists) {
			if dup := s.exclusionDuplicate(ctx, tenantID, exclusionType, exclusion.Pattern()); dup != nil {
				return nil, dup
			}
		}
		return nil, err
	}

	if exclusion.IsPending() {
		s.notifyExclusionWaits(ctx, exclusion)
	}
	s.logger.Info("scope exclusion created", "id", exclusion.ID().String(), "pattern", logSafe(input.Pattern))
	return exclusion, nil
}

// GetExclusion retrieves a scope exclusion by tenant ID and ID.
func (s *Service) GetExclusion(ctx context.Context, tenantID string, exclusionID string) (*scopedom.Exclusion, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return nil, shared.ErrNotFound
	}
	return s.exclusionRepo.GetByID(ctx, parsedTenantID, parsedID)
}

// UpdateExclusionInput represents the input for updating a scope exclusion.
type UpdateExclusionInput struct {
	Reason    *string    `validate:"omitempty,max=1000"`
	ExpiresAt *time.Time `validate:"omitempty"`
	// Kind changes why it is out of scope (effects.go closes or reopens
	// findings to match; scanning does not change).
	Kind *string
	// Reviewer is the caller; shortening the window of an exclusion in
	// effect needs Reviewer.CanApprove and someone other than the requester.
	Reviewer scopedom.Reviewer
	// ConfirmCritical: the caller confirmed closing critical-tier findings
	// (critical_closures.go).
	ConfirmCritical bool
}

// UpdateExclusion updates an existing scope exclusion.
func (s *Service) UpdateExclusion(ctx context.Context, exclusionID string, tenantID string, input UpdateExclusionInput) (*scopedom.Exclusion, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	exclusion, err := s.changeableExclusion(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}
	before := ledgerExclusionOf(exclusion, time.Now())
	needsReview := s.entriesNeedApproval(ctx, parsedTenantID)
	closedBefore := exclusion.Kind().ClosesFindings() && exclusion.ExpiresAt() == nil

	if input.ExpiresAt != nil && exclusion.ShortensWindow(input.ExpiresAt) {
		if err := exclusion.AuthorizeReduction(input.Reviewer, needsReview); err != nil {
			return nil, err
		}
		// Shortening an exclusion in effect widens scope: step-up (RFC-054 §6.2).
		if exclusion.InEffect() {
			if err := s.requireStepUp(ctx, Actor{UserID: input.Reviewer.UserID}); err != nil {
				return nil, err
			}
		}
	}
	if input.Kind != nil {
		kind, err := scopedom.ParseExclusionKind(*input.Kind)
		if err != nil {
			return nil, err
		}
		if kind.ClosesFindings() && !scopedom.ExclusionTypeNamesAssets(exclusion.ExclusionType()) {
			return nil, scopedom.ErrInvalidExclusionKind
		}
		// In Strict, an approved exclusion turned into one that closes
		// findings needs a second person (research/320 D8).
		if err := exclusion.AuthorizeKindChange(input.Reviewer, kind, needsReview); err != nil {
			return nil, err
		}
		exclusion.SetKind(kind)
	}
	if input.Reason != nil {
		exclusion.UpdateReason(*input.Reason)
	}
	if input.ExpiresAt != nil {
		// A later end keeps the exclusion in effect: it only adds
		// protection (the caller audits it and tells the approvers).
		exclusion.UpdateExpiresAt(input.ExpiresAt)
	}
	if input.Kind != nil || input.ExpiresAt != nil {
		if err := s.checkClosingChange(ctx, exclusion); err != nil {
			return nil, err
		}
		// Turned into a rule that closes findings (a closing kind, no end
		// date): critical-tier findings it would close need a confirm.
		if !closedBefore && exclusion.Kind().ClosesFindings() && exclusion.ExpiresAt() == nil {
			if err := s.checkCriticalClosures(ctx, parsedTenantID, []BulkExclusionItem{
				{ExclusionType: string(exclusion.ExclusionType()), Pattern: exclusion.Pattern()},
			}, input.ConfirmCritical); err != nil {
				return nil, err
			}
		}
	}

	if err := s.commitExclusion(ctx, before, exclusion, false, input.Reviewer.UserID, func() error {
		if err := s.exclusionRepo.Update(ctx, exclusion); err != nil {
			return fmt.Errorf("failed to update scope exclusion: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.scheduleJoin(parsedTenantID) // a shorter exclusion may let a name join
	s.logger.Info("scope exclusion updated", "id", logSafe(exclusionID))
	return exclusion, nil
}

// DeleteExclusion deletes a scope exclusion by ID with atomic tenant
// verification. In Strict, deleting an exclusion in effect needs the approval
// permission and someone other than the requester (AuthorizeReduction).
func (s *Service) DeleteExclusion(ctx context.Context, exclusionID string, tenantID string, reviewer scopedom.Reviewer) error {
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return shared.ErrNotFound
	}

	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	exclusion, err := s.removableExclusion(ctx, parsedTenantID, parsedID)
	if err != nil {
		return err
	}
	if err := exclusion.AuthorizeReduction(reviewer, s.entriesNeedApproval(ctx, parsedTenantID)); err != nil {
		return err
	}

	if err := s.commitExclusion(ctx, ledgerExclusionOf(exclusion, time.Now()), exclusion, true, reviewer.UserID, func() error {
		return s.exclusionRepo.Delete(ctx, exclusion)
	}); err != nil {
		return err
	}

	s.scheduleJoin(parsedTenantID)
	s.logger.Info("scope exclusion deleted", "id", logSafe(exclusionID))
	return nil
}

// ListExclusionsInput represents the input for listing scope exclusions.
type ListExclusionsInput struct {
	TenantID       string   `validate:"omitempty,uuid"`
	ExclusionTypes []string `validate:"max=20"`
	Statuses       []string `validate:"max=5"`
	IsApproved     *bool
	Search         string `validate:"max=255"`
	Page           int    `validate:"min=0"`
	PerPage        int    `validate:"min=0,max=100"`
	Kinds          []string
	// EndsWithinDays keeps what ends within so many days (0: no filter).
	EndsWithinDays int
	// CoveredOnly keeps what another exclusion in effect makes redundant.
	CoveredOnly bool
	Sort        string
}

// ListExclusions retrieves scope exclusions with filtering and pagination.
func (s *Service) ListExclusions(ctx context.Context, input ListExclusionsInput) (pagination.Result[*scopedom.Exclusion], error) {
	filter := scopedom.ExclusionFilter{}

	if input.TenantID != "" {
		filter.TenantID = &input.TenantID
	}

	if len(input.ExclusionTypes) > 0 {
		types := make([]scopedom.ExclusionType, 0, len(input.ExclusionTypes))
		for _, t := range input.ExclusionTypes {
			if parsed, err := scopedom.ParseExclusionType(t); err == nil {
				types = append(types, parsed)
			}
		}
		filter.ExclusionTypes = types
	}

	if len(input.Statuses) > 0 {
		statuses := make([]scopedom.Status, 0, len(input.Statuses))
		for _, st := range input.Statuses {
			statuses = append(statuses, scopedom.Status(st))
		}
		filter.Statuses = statuses
	}

	if input.IsApproved != nil {
		filter.IsApproved = input.IsApproved
	}

	if input.Search != "" {
		filter.Search = &input.Search
	}
	if err := s.listFilter(ctx, input, &filter); err != nil {
		return pagination.Result[*scopedom.Exclusion]{}, err
	}

	page := pagination.New(input.Page, input.PerPage)
	return s.exclusionRepo.List(ctx, filter, page)
}

// ListActiveExclusions retrieves all active scope exclusions for a tenant.
func (s *Service) ListActiveExclusions(ctx context.Context, tenantID string) ([]*scopedom.Exclusion, error) {
	parsedID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	return s.effectiveExclusions(ctx, parsedID)
}

// ApproveExclusion approves a pending scope exclusion and puts it into effect.
// The route requires attack_surface:scope:exclusions:approve; the requester
// cannot approve their own exclusion. One that would close critical-tier
// findings now is refused until confirmCritical (critical_closures.go).
func (s *Service) ApproveExclusion(ctx context.Context, exclusionID string, tenantID string, approvedBy string, confirmCritical bool) (*scopedom.Exclusion, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	exclusion, err := s.changeableExclusion(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}

	before := ledgerExclusionOf(exclusion, time.Now())
	if err := exclusion.Approve(approvedBy); err != nil {
		return nil, err
	}
	if err := s.checkTakesEffect(ctx, exclusion, confirmCritical); err != nil {
		return nil, err
	}

	if err := s.commitExclusion(ctx, before, exclusion, false, approvedBy, func() error {
		if err := s.exclusionRepo.Update(ctx, exclusion); err != nil {
			return fmt.Errorf("failed to approve scope exclusion: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.logger.Info("scope exclusion approved", "id", logSafe(exclusionID), "approvedBy", logSafe(approvedBy))
	return exclusion, nil
}

// RejectExclusion declines a pending scope exclusion; it never takes effect.
// The route requires attack_surface:scope:exclusions:approve.
func (s *Service) RejectExclusion(ctx context.Context, exclusionID string, tenantID string, rejectedBy string) (*scopedom.Exclusion, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	exclusion, err := s.changeableExclusion(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}

	if err := exclusion.Reject(rejectedBy); err != nil {
		return nil, err
	}

	if err := s.exclusionRepo.Update(ctx, exclusion); err != nil {
		return nil, fmt.Errorf("failed to reject scope exclusion: %w", err)
	}

	s.logger.Info("scope exclusion rejected", "id", logSafe(exclusionID), "rejectedBy", logSafe(rejectedBy))
	return exclusion, nil
}

// ActivateExclusion puts an approved scope exclusion back into effect. A
// pending exclusion left from a time the organization required approvals
// (it no longer does, RFC-073 §6) takes effect as a new one would, recorded
// as approved by the caller (by). One that would close critical-tier findings
// now is refused until confirmCritical, like a new one.
func (s *Service) ActivateExclusion(ctx context.Context, exclusionID string, tenantID string, by string, confirmCritical bool) (*scopedom.Exclusion, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	exclusion, err := s.changeableExclusion(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}

	before, wasInEffect := ledgerExclusionOf(exclusion, time.Now()), exclusion.InEffect()
	if exclusion.IsPending() && !exclusion.IsApproved() && !s.entriesNeedApproval(ctx, parsedTenantID) {
		if err := exclusion.TakeEffect(by); err != nil {
			return nil, err
		}
	} else if err := exclusion.Activate(); err != nil {
		return nil, err
	}
	// Back in effect, a closing exclusion closes the findings of what it
	// matches now: the caller's data scope must reach all of it (D9).
	if err := s.checkClosingChange(ctx, exclusion); err != nil {
		return nil, err
	}
	if !wasInEffect {
		if err := s.checkTakesEffect(ctx, exclusion, confirmCritical); err != nil {
			return nil, err
		}
	}

	if err := s.commitExclusion(ctx, before, exclusion, false, "", func() error {
		if err := s.exclusionRepo.Update(ctx, exclusion); err != nil {
			return fmt.Errorf("failed to activate scope exclusion: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.logger.Info("scope exclusion activated", "id", logSafe(exclusionID))
	return exclusion, nil
}

// DeactivateExclusion takes a scope exclusion out of effect. In Strict that
// needs the approval permission and someone other than the requester
// (AuthorizeReduction).
func (s *Service) DeactivateExclusion(ctx context.Context, exclusionID string, tenantID string, reviewer scopedom.Reviewer) (*scopedom.Exclusion, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	parsedID, err := shared.IDFromString(exclusionID)
	if err != nil {
		return nil, shared.ErrNotFound
	}

	exclusion, err := s.changeableExclusion(ctx, parsedTenantID, parsedID)
	if err != nil {
		return nil, err
	}

	if err := exclusion.AuthorizeReduction(reviewer, s.entriesNeedApproval(ctx, parsedTenantID)); err != nil {
		return nil, err
	}
	before := ledgerExclusionOf(exclusion, time.Now())
	if err := exclusion.Deactivate(); err != nil {
		return nil, err
	}

	if err := s.commitExclusion(ctx, before, exclusion, false, reviewer.UserID, func() error {
		if err := s.exclusionRepo.Update(ctx, exclusion); err != nil {
			return fmt.Errorf("failed to deactivate scope exclusion: %w", err)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	s.scheduleJoin(parsedTenantID)
	s.logger.Info("scope exclusion deactivated", "id", logSafe(exclusionID))
	return exclusion, nil
}

// ExpireOldExclusions marks expired exclusions as expired.
func (s *Service) ExpireOldExclusions(ctx context.Context) error {
	if err := s.exclusionRepo.ExpireOld(ctx); err != nil {
		return fmt.Errorf("failed to expire old exclusions: %w", err)
	}
	s.logger.Info("expired old exclusions")
	return nil
}

// =============================================================================
// Stats & Coverage Operations
// =============================================================================

// GetStats retrieves scope configuration statistics for a tenant.
func (s *Service) GetStats(ctx context.Context, tenantID string) (*scopedom.Stats, error) {
	targetFilter := scopedom.TargetFilter{TenantID: &tenantID}
	exclusionFilter := scopedom.ExclusionFilter{TenantID: &tenantID}

	totalTargets, err := s.targetRepo.Count(ctx, targetFilter)
	if err != nil {
		return nil, fmt.Errorf("failed to count targets: %w", err)
	}

	activeTargetFilter := scopedom.TargetFilter{
		TenantID: &tenantID,
		Statuses: []scopedom.Status{scopedom.StatusActive},
	}
	activeTargets, err := s.targetRepo.Count(ctx, activeTargetFilter)
	if err != nil {
		return nil, fmt.Errorf("failed to count active targets: %w", err)
	}

	totalExclusions, err := s.exclusionRepo.Count(ctx, exclusionFilter)
	if err != nil {
		return nil, fmt.Errorf("failed to count exclusions: %w", err)
	}

	activeExclusionFilter := scopedom.ExclusionFilter{
		TenantID: &tenantID,
		Statuses: []scopedom.Status{scopedom.StatusActive},
	}
	activeExclusions, err := s.exclusionRepo.Count(ctx, activeExclusionFilter)
	if err != nil {
		return nil, fmt.Errorf("failed to count active exclusions: %w", err)
	}

	inventory, scoped, err := s.inventoryCoverage(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	return &scopedom.Stats{
		TotalTargets:     totalTargets,
		ActiveTargets:    activeTargets,
		TotalExclusions:  totalExclusions,
		ActiveExclusions: activeExclusions,
		Coverage:         inventory.Percent(),
		Inventory:        inventory,
		Scoped:           scoped,
	}, nil
}

// CoverageCounter counts the scope coverage of the internet-facing
// inventory in the database (*postgres.ScopeCoverageRepository).
type CoverageCounter interface {
	CountCoverage(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (scopedom.InventoryCoverage, error)
}

// DataScopeResolver resolves the caller's Layer 2 data scope
// (*datascope.Enforcer); nil means unrestricted.
type DataScopeResolver interface {
	Resolve(ctx context.Context, tenantID shared.ID) (*shared.DataScope, error)
}

// SetCoverage wires the coverage count and the caller's data scope. Without
// a counter the coverage is reported as zero; without a resolver the count
// is refused (fail closed), so a restricted caller never sees tenant-wide
// numbers.
func (s *Service) SetCoverage(c CoverageCounter, ds DataScopeResolver) {
	s.coverage, s.dataScope = c, ds
}

// inventoryCoverage counts, in SQL and over the caller's data scope only,
// the internet-facing inventory and the part of it the active scope targets
// cover (research/53 S-3, SC8). The flag says the count is limited to
// the assets the caller may see.
func (s *Service) inventoryCoverage(ctx context.Context, tenantID string) (scopedom.InventoryCoverage, bool, error) {
	if s.coverage == nil {
		return scopedom.InventoryCoverage{}, false, nil
	}
	if s.dataScope == nil {
		return scopedom.InventoryCoverage{}, false, fmt.Errorf("scope coverage: the data scope is not configured")
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return scopedom.InventoryCoverage{}, false, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	ds, err := s.dataScope.Resolve(ctx, tid)
	if err != nil {
		return scopedom.InventoryCoverage{}, false, fmt.Errorf("resolve data scope: %w", err)
	}
	out, err := s.coverage.CountCoverage(ctx, tid, ds)
	return out, ds.Restricted(), err
}

// repositoryMatchKeys are the repository properties that name the repository
// besides its asset name.
var repositoryMatchKeys = []string{"full_name", "web_url", "clone_url"}

// AssetMatchValues returns the values a scope target or exclusion is tested
// against for an asset: its name and, for a repository, its URLs.
func AssetMatchValues(assetType, name string, props map[string]any) []string {
	values := []string{name}
	if assetType != asset.AssetTypeRepository.String() || props == nil {
		return values
	}
	for _, key := range repositoryMatchKeys {
		if val, ok := props[key].(string); ok && val != "" {
			values = append(values, val)
		}
	}
	return values
}

// AssetExclusionValues is AssetMatchValues plus the addresses the asset is
// known to resolve to (asset.IPAddresses: ip_addresses and every synonym of
// it), less shared front ends (PropagatingAddresses). A scanner handed the
// asset's name reaches those addresses, so an exclusion of a dedicated one
// excludes the asset. It is used for exclusions only, never to put an asset
// in scope.
func AssetExclusionValues(assetType, name string, props map[string]any) []string {
	values := AssetMatchValues(assetType, name, props)
	return append(values, PropagatingAddresses(asset.IPAddresses(props))...)
}

// PropagatingAddresses are the resolved addresses through which an exclusion
// of an address reaches the names that resolve to it: all of them except
// shared front ends (edgeaddr.SharedFrontEnd: inside a range a CDN, edge,
// hosting or shared cloud provider publishes). Such an address serves every
// customer of the provider, so excluding it stops jobs that target the
// address itself (bare, host:port, URL, or inside a range) and never every
// name the organization serves through that provider (owner decision
// 2026-10-30). Anything not proven shared propagates (fail closed). A name
// behind a shared front end is still port-capped to the web ports by the
// active-scan gate.
func PropagatingAddresses(addrs []string) []string {
	c := edgeaddr.Default()
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if _, shared := c.SharedFrontEnd(a); !shared {
			out = append(out, a)
		}
	}
	return out
}

// effectiveExclusions returns the tenant's exclusions that are in effect:
// approved, active and unexpired. The repository already filters on that;
// re-checking here keeps a pending or rejected exclusion from ever reaching a
// matcher, whatever the repository implementation returns.
func (s *Service) effectiveExclusions(ctx context.Context, tenantID shared.ID) ([]*scopedom.Exclusion, error) {
	all, err := s.exclusionRepo.ListActive(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := all[:0:0]
	for _, e := range all {
		if e != nil && e.IsActive() {
			out = append(out, e)
		}
	}
	return out, nil
}

// isAssetExcluded checks if any asset value matches any exclusion.
func (s *Service) isAssetExcluded(assetValues []string, exclusions []*scopedom.Exclusion) bool {
	for _, raw := range assetValues {
		for _, av := range exclusionMatchForms(raw) {
			v := scopedom.ParseExclusionValue(av)
			for _, exclusion := range exclusions {
				if exclusion.MatchesValue(v) {
					return true
				}
			}
		}
	}
	return false
}

// exclusionMatchForms returns the value itself plus the host it names when it
// is a URL ("https://host:8443/path") or a host:port. An exclusion names a
// host; without this a scan target written as a URL or with a port slipped past
// a domain/IP/CIDR exclusion of that same host. Matching more forms can only
// exclude more, never less (fail closed).
func exclusionMatchForms(value string) []string { return scopedom.ExclusionForms(value) }

// ExclusionCandidate is a minimal asset projection used to test scope
// exclusions from the scan target-selection path without importing the full
// asset entity. Values holds every matchable string for the asset (its name,
// and for repositories its URLs); an empty entry is ignored.
type ExclusionCandidate struct {
	ID     shared.ID
	Values []string
}

// ExcludedTargets returns the set of candidate IDs that match an ACTIVE scope
// exclusion for the tenant, by a value or by another name of the asset a value
// names (other_names.go), the targets a scan must skip. Unlike
// FilterExcludedTargets it reports a failed lookup as an error, so the scan
// path can refuse to dispatch rather than scan something the tenant excluded
// (fail closed, RFC-023 D17).
func (s *Service) ExcludedTargets(ctx context.Context, tenantID string, candidates []ExclusionCandidate) (map[shared.ID]bool, error) {
	excluded := make(map[shared.ID]bool)
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	exclusions, err := s.effectiveExclusions(ctx, parsedTenantID)
	if err != nil {
		return nil, fmt.Errorf("list active scope exclusions: %w", err)
	}
	if len(exclusions) == 0 {
		return excluded, nil
	}
	var rest []string
	for _, c := range candidates {
		if s.isAssetExcluded(c.Values, exclusions) {
			excluded[c.ID] = true
			continue
		}
		rest = append(rest, c.Values...)
	}
	byOther, err := s.excludedByOtherName(ctx, parsedTenantID, exclusions, rest)
	if err != nil {
		return nil, err
	}
	if len(byOther) == 0 {
		return excluded, nil
	}
	for _, c := range candidates {
		for _, v := range c.Values {
			if _, hit := byOther[v]; hit {
				excluded[c.ID] = true
			}
		}
	}
	return excluded, nil
}

// ExcludedAddressSet returns the addresses the tenant's ACTIVE exclusions of
// an address kind (address, range, CIDR) cover, as one set, so the scan
// target gate can cut a range target around them instead of dropping it. A
// pattern that is not an address set is left out here: it still excludes by
// the exact-match rule of ExcludedTargets. A failed lookup is an error (fail
// closed).
func (s *Service) ExcludedAddressSet(ctx context.Context, tenantID string) (ipset.Set, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return ipset.Set{}, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	exclusions, err := s.effectiveExclusions(ctx, parsedTenantID)
	if err != nil {
		return ipset.Set{}, fmt.Errorf("list active scope exclusions: %w", err)
	}
	ranges := make([]ipset.Range, 0, len(exclusions))
	for _, e := range exclusions {
		switch e.ExclusionType() {
		case scopedom.ExclusionTypeIPAddress, scopedom.ExclusionTypeIPRange, scopedom.ExclusionTypeCIDR:
			if r, ok := ipset.Parse(e.Pattern()); ok {
				ranges = append(ranges, r)
			}
		}
	}
	return ipset.Of(ranges...), nil
}

// InScopeAddressSet returns the addresses the tenant's scope entries in
// effect of an address kind (address, range, CIDR) cover, as one set: the
// scan target gate cuts a large range target to it (RFC-151), so its
// out-of-scope parts are never dispatched. It only narrows what is sent:
// every piece still passes the ownership gate. Only this tenant's entries
// count. A failed lookup is an error (fail closed).
func (s *Service) InScopeAddressSet(ctx context.Context, tenantID string) (ipset.Set, error) {
	targets, err := s.ListActiveTargets(ctx, tenantID)
	if err != nil {
		return ipset.Set{}, fmt.Errorf("list active scope entries: %w", err)
	}
	ranges := make([]ipset.Range, 0, len(targets))
	for _, t := range targets {
		switch t.TargetType() {
		case scopedom.TargetTypeIPAddress, scopedom.TargetTypeIPRange, scopedom.TargetTypeCIDR:
			if r, ok := ipset.Parse(t.Pattern()); ok {
				ranges = append(ranges, r)
			}
		}
	}
	return ipset.Of(ranges...), nil
}

// FilterExcludedTargets returns the set of candidate asset IDs that match an
// ACTIVE scope exclusion for the tenant — the assets a scan must skip.
//
// FAIL-OPEN by contract: an invalid tenant id, an exclusion-lookup error, or no
// active exclusions all yield an EMPTY set (nothing excluded). Scan dispatch
// uses ExcludedTargets instead, which fails closed.
func (s *Service) FilterExcludedTargets(ctx context.Context, tenantID string, candidates []ExclusionCandidate) map[shared.ID]bool {
	excluded := make(map[shared.ID]bool)

	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		s.logger.Warn("scope exclusion check skipped: invalid tenant id", "error", err)
		return excluded
	}

	exclusions, err := s.effectiveExclusions(ctx, parsedTenantID)
	if err != nil {
		s.logger.Warn("scope exclusion lookup failed; scanning all assets (fail-open)",
			"tenant_id", parsedTenantID.String(), "error", err)
		return excluded
	}
	if len(exclusions) == 0 {
		return excluded
	}

	for _, c := range candidates {
		if s.isAssetExcluded(c.Values, exclusions) {
			excluded[c.ID] = true
		}
	}
	return excluded
}

// CheckScope checks if an asset value is in scope.
func (s *Service) CheckScope(ctx context.Context, tenantID string, assetType string, value string) (*scopedom.MatchResult, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	// Get active targets
	targets, err := s.targetRepo.ListActive(ctx, parsedTenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to list active targets: %w", err)
	}

	// Get active exclusions
	exclusions, err := s.effectiveExclusions(ctx, parsedTenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to list active exclusions: %w", err)
	}

	result := &scopedom.MatchResult{
		InScope:             false,
		Excluded:            false,
		MatchedTargetIDs:    []shared.ID{},
		MatchedExclusionIDs: []shared.ID{},
	}

	// Check targets
	for _, target := range targets {
		if target.Matches(value) {
			result.InScope = true
			result.MatchedTargetIDs = append(result.MatchedTargetIDs, target.ID())
		}
	}

	// Check exclusions only if in scope
	if result.InScope {
		for _, exclusion := range exclusions {
			if exclusion.Matches(value) {
				result.Excluded = true
				result.MatchedExclusionIDs = append(result.MatchedExclusionIDs, exclusion.ID())
			}
		}
	}

	return result, nil
}

// =============================================================================
// Pattern Conflict Detection
// =============================================================================

// CheckPatternOverlaps checks if a new target pattern overlaps with existing patterns.
// Returns a list of warning messages describing the overlaps (non-blocking).
// Entries of hiddenPrograms, which the caller's list does not show, are left out.
func (s *Service) CheckPatternOverlaps(ctx context.Context, tenantID string, targetType string, pattern string, hiddenPrograms ...string) ([]string, error) {
	parsedTenantID, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}

	parsedTargetType, err := scopedom.ParseTargetType(targetType)
	if err != nil {
		return nil, err // wraps shared.ErrValidation
	}

	// Get all active targets for this tenant
	activeTargets, err := s.targetRepo.ListActive(ctx, parsedTenantID)
	if err != nil {
		return nil, fmt.Errorf("failed to list active targets: %w", err)
	}

	warnings := make([]string, 0)

	for _, existing := range activeTargets {
		if existing.TargetType() != parsedTargetType {
			continue
		}
		if inPrograms(existing, hiddenPrograms) {
			continue
		}

		if existing.Pattern() == pattern {
			continue // Exact duplicate handled by FindByPattern check
		}

		// Check bidirectional: does the new pattern match the existing one, or vice versa?
		newMatchesExisting := scopedom.MatchesPattern(parsedTargetType, pattern, existing.Pattern())
		existingMatchesNew := scopedom.MatchesPattern(parsedTargetType, existing.Pattern(), pattern)

		switch {
		case newMatchesExisting && existingMatchesNew:
			warnings = append(warnings, fmt.Sprintf("Pattern %q is equivalent to existing pattern %q", pattern, existing.Pattern()))
		case newMatchesExisting:
			warnings = append(warnings, fmt.Sprintf("Pattern %q is a superset of existing pattern %q", pattern, existing.Pattern()))
		case existingMatchesNew:
			warnings = append(warnings, fmt.Sprintf("Pattern %q is a subset of existing pattern %q", pattern, existing.Pattern()))
		}
	}

	return warnings, nil
}

// logSafe strips CR and LF so a request-derived value cannot forge log lines.
// strings.ReplaceAll of "\n" and "\r" is the sanitizer CodeQL's
// go/log-injection query recognizes.
func logSafe(v string) string {
	v = strings.ReplaceAll(v, "\n", "")
	return strings.ReplaceAll(v, "\r", "")
}
