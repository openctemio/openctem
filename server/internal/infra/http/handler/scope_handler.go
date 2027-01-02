package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/internal/safego"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// ScopeHandler handles scope configuration HTTP requests.
type ScopeHandler struct {
	service   *scope.Service
	audit     *auditsvc.AuditService
	validator *validator.Validator
	logger    *logger.Logger
	settings  ScopeSettingsStore
	dryRun    ScopeDryRunner
	coverage  ScopeCoverage
	// proofPolicy is the platform's proof requirement (read-only view).
	proofPolicy ScopeProofPolicy
	// notDecided is the Not decided mode per sensor kind (read-only view).
	notDecided  NotDecidedReader
	actors      MemberNamer
	sweeper     DiscoverySweeper
	waitStarter ScopeWaitStarter
	programs    HiddenPrograms
	effects     ScopeEffectReader
	// reach is the sensor of private ranges.
	reach ScopeReach
}

// HiddenPrograms lists the private programs whose entries the caller may
// not see, and those the caller may not know about (*bountyprogram.Service,
// RFC-065 §15.3). Both are required: a source that lacks one does not compile.
type HiddenPrograms interface {
	HiddenProgramIDs(ctx context.Context, tenantID, actor shared.ID) ([]shared.ID, error)
	UnknownProgramIDs(ctx context.Context, tenantID, actor shared.ID) ([]shared.ID, error)
}

// SetHiddenPrograms wires the private-program filter of the scope views.
func (h *ScopeHandler) SetHiddenPrograms(p HiddenPrograms) { h.programs = p }

// hiddenProgramIDs is the caller's hidden programs; an error refuses the
// request (fail closed).
func (h *ScopeHandler) hiddenProgramIDs(r *http.Request) ([]string, error) {
	if h.programs == nil {
		return nil, nil
	}
	tid, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		return nil, err
	}
	uid, _ := shared.IDFromString(middleware.GetUserID(r.Context()))
	ids, err := h.programs.HiddenProgramIDs(r.Context(), tid, uid)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out, nil
}

// ScopeDeclared reports whether the caller's organization has a scope entry
// they may see, as the total of GET /scope/targets counts it
// (AttentionScopeReader).
func (h *ScopeHandler) ScopeDeclared(r *http.Request) (bool, error) {
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		return false, err
	}
	return h.service.HasTargets(r.Context(), middleware.MustGetTenantID(r.Context()), hidden)
}

// withoutUnknownPrograms is the request's context for a scope answer: the
// entries of a private program the caller does not belong to count as none.
func (h *ScopeHandler) withoutUnknownPrograms(ctx context.Context, tenantID shared.ID) (context.Context, error) {
	if h.programs == nil {
		return ctx, nil
	}
	user, _ := shared.IDFromString(middleware.GetUserID(ctx))
	unknown, err := h.programs.UnknownProgramIDs(ctx, tenantID, user)
	if err != nil {
		return nil, err
	}
	return scopeauth.WithoutPrograms(ctx, unknown), nil
}

// ScopeWaitStarter starts the scans saved to start when their scope is
// approved (*scan.Service).
type ScopeWaitStarter interface {
	StartScansAwaitingScope(ctx context.Context, tenantID shared.ID)
}

// SetScopeWaitStarter starts waiting scans when an entry comes into effect.
func (h *ScopeHandler) SetScopeWaitStarter(s ScopeWaitStarter) { h.waitStarter = s }

// scopeWaitTimeout bounds one pass over the waiting scans of a tenant.
const scopeWaitTimeout = 2 * time.Minute

// DiscoverySweeper starts a discovery sweep for a tenant (*easm.SweepService).
type DiscoverySweeper interface {
	SweepForSeed(tenantID shared.ID)
}

// SetSweeper starts discovery at once when an entry that discovers comes into
// effect, so its first names arrive in minutes instead of at the next run.
func (h *ScopeHandler) SetSweeper(s DiscoverySweeper) { h.sweeper = s }

// discover runs what follows an entry coming into effect: the scans waiting
// for scope are started (each re-checked at its start), and a discovery
// sweep when the entry discovers.
func (h *ScopeHandler) discover(tenantID string, t *scopedom.Target) {
	h.startWaits(tenantID, t)
	h.sweepSeed(tenantID, t)
}

// startWaits starts, in the background, the scans waiting for scope once an
// entry is in effect; each is checked again by its trigger.
func (h *ScopeHandler) startWaits(tenantID string, t *scopedom.Target) {
	if h.waitStarter != nil && t != nil && t.IsActive() {
		if id, err := shared.IDFromString(tenantID); err == nil {
			safego.Go(safego.With(h.logger, "tenant_id", tenantID), "scope_start_waiting_scans", func() {
				ctx, cancel := context.WithTimeout(context.Background(), scopeWaitTimeout)
				defer cancel()
				h.waitStarter.StartScansAwaitingScope(ctx, id)
			})
		}
	}
}

// sweepSeed starts a sweep when the entry discovers and is in effect.
func (h *ScopeHandler) sweepSeed(tenantID string, t *scopedom.Target) {
	if h.sweeper == nil || t == nil || !t.IsActive() || !t.Discovery() {
		return
	}
	if id, err := shared.IDFromString(tenantID); err == nil {
		h.sweeper.SweepForSeed(id)
	}
}

// SetActorNamer names the people on scope responses (members of the
// tenant only). Without it the references carry ids alone.
func (h *ScopeHandler) SetActorNamer(n MemberNamer) { h.actors = n }

// targetOut is the response for one entry, with people named.
func (h *ScopeHandler) targetOut(r *http.Request, t *scopedom.Target) ScopeTargetResponse {
	out := toScopeTargetResponse(t)
	resolveActors(r.Context(), h.actors, h.logger, middleware.MustGetTenantID(r.Context()), targetActorRefs(&out))
	h.addApprovalStatus(r, []*ScopeTargetResponse{&out}, []*scopedom.Target{t})
	h.addAttestationStatus(r, []*ScopeTargetResponse{&out}, []*scopedom.Target{t})
	h.addCITrustLinks(r, []*ScopeTargetResponse{&out}, []*scopedom.Target{t})
	h.addTargetAccess(r, []*ScopeTargetResponse{&out}, []*scopedom.Target{t})
	h.addSensorStates(r, []*ScopeTargetResponse{&out}, []*scopedom.Target{t})
	return out
}

// ScopeManagedByResponse is a CI trust configuration that claims an entry,
// with the evidence of the first verified pipeline run under it.
type ScopeManagedByResponse struct {
	TrustConfigID string `json:"trust_config_id"`
	TrustName     string `json:"trust_name"`
	// SeenAt: a verified pipeline ran under the trust's pattern (the
	// repository is shown on the trust, filtered by data scope).
	SeenAt *time.Time `json:"seen_at,omitempty"`
}

// addCITrustLinks names the CI trusts that claim each entry (best effort:
// the entries are answered without them on a read error).
func (h *ScopeHandler) addCITrustLinks(r *http.Request, outs []*ScopeTargetResponse, targets []*scopedom.Target) {
	ids := make([]shared.ID, 0, len(targets))
	for _, t := range targets {
		if t.TargetType() == scopedom.TargetTypeRepository {
			ids = append(ids, t.ID())
		}
	}
	if len(ids) == 0 {
		return
	}
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		return
	}
	links, err := h.service.CITrustLinksFor(r.Context(), tenantID, ids)
	if err != nil {
		h.logger.Warn("scope: ci trust links", "error", logger.SanitizeError(err))
		return
	}
	for i, t := range targets {
		if i >= len(outs) {
			break
		}
		for _, l := range links[t.ID().String()] {
			outs[i].ManagedBy = append(outs[i].ManagedBy, ScopeManagedByResponse{TrustConfigID: l.TrustConfigID.String(),
				TrustName: l.TrustName, SeenAt: l.SeenAt})
		}
	}
}

// exclusionOut is the response for one exclusion, with people named.
func (h *ScopeHandler) exclusionOut(r *http.Request, e *scopedom.Exclusion) ScopeExclusionResponse {
	out := toScopeExclusionResponse(e)
	resolveActors(r.Context(), h.actors, h.logger, middleware.MustGetTenantID(r.Context()), exclusionActorRefs(&out))
	h.addExclusionAccess(r, []*ScopeExclusionResponse{&out}, []*scopedom.Exclusion{e})
	out.Approval = h.exclusionApproval(r, []*scopedom.Exclusion{e})
	return out
}

// NewScopeHandler creates a new scope handler.
func NewScopeHandler(svc *scope.Service, v *validator.Validator, log *logger.Logger) *ScopeHandler {
	return &ScopeHandler{
		service:   svc,
		validator: v,
		logger:    log,
	}
}

// SetAuditService records every change to scope targets and exclusions in
// the tenant's audit log, with the state before and after (RFC-040 §5.11).
func (h *ScopeHandler) SetAuditService(svc *auditsvc.AuditService) {
	h.audit = svc
}

// notifyExclusionReduced tells every administrator that an exclusion in
// effect was taken away or shortened: scope grew (RFC-054 §7).
func (h *ScopeHandler) notifyExclusionReduced(tenantID string, e *scopedom.Exclusion, title, action string) {
	id, err := shared.IDFromString(tenantID)
	if err != nil || e == nil {
		return
	}
	h.service.NotifyAdminsMsg(context.Background(), id, title, e.ExclusionType().String()+" "+e.Pattern(),
		exclusionReducedMessage(action, e.ExclusionType().String(), e.Pattern()))
}

// notifyExclusionExtended tells the administrators and the exclusion
// approvers that an exclusion in effect got a later end (it stays in effect
// without a new review).
func (h *ScopeHandler) notifyExclusionExtended(tenantID string, before, after *scopedom.Exclusion) {
	id, err := shared.IDFromString(tenantID)
	if err != nil || before == nil || after == nil || before.ExpiresAt() == nil || after.ExpiresAt() == nil {
		return
	}
	from, until := before.ExpiresAt().UTC().Format(time.RFC3339), after.ExpiresAt().UTC().Format(time.RFC3339)
	h.service.NotifyExclusionApprovers(context.Background(), id, "Scope exclusion extended",
		after.ExclusionType().String()+" "+after.Pattern()+": until "+until+" (was "+from+")",
		exclusionExtendedMessage(after.ExclusionType().String(), after.Pattern(), from, until))
}

// joinedOut is targetOut for a change that can confirm waiting names: it
// runs the scope join at once and reports how many names the entry
// confirmed that the caller may see (RFC-054 §4.3). A failed run is logged
// and retried in the background; the change itself is committed.
func (h *ScopeHandler) joinedOut(r *http.Request, t *scopedom.Target) ScopeTargetResponse {
	out := h.targetOut(r, t)
	fb, err := h.service.JoinNow(r.Context(), middleware.MustGetTenantID(r.Context()), t)
	if err != nil {
		h.logger.Warn("scope join after a scope entry change failed; retried in the background", "error", logger.SanitizeError(err))
		return out
	}
	out.Join = toScopeJoinResponse(fb)
	return out
}

// ScopeJoinResponse is what the scope join did for an entry: the names
// waiting for review it confirmed (counted over the caller's data scope) and
// the asset-list filter that shows them.
type ScopeJoinResponse struct {
	ConfirmedCount int `json:"confirmed_count"`
	// AssetsFilter is the GET /assets query that lists them (covered_by).
	AssetsFilter *ScopeJoinAssetsFilter `json:"assets_filter,omitempty"`
}

// ScopeJoinAssetsFilter is the asset-list filter of a join result.
type ScopeJoinAssetsFilter struct {
	CoveredBy string `json:"covered_by"`
}

func toScopeJoinResponse(fb *scope.JoinFeedback) *ScopeJoinResponse {
	if fb == nil {
		return nil
	}
	out := &ScopeJoinResponse{ConfirmedCount: fb.ConfirmedCount}
	if fb.ConfirmedCount > 0 && fb.CoveredBy != "" {
		out.AssetsFilter = &ScopeJoinAssetsFilter{CoveredBy: fb.CoveredBy}
	}
	return out
}

// PreviewScopeEntryRequest is a scope entry being composed.
type PreviewScopeEntryRequest struct {
	TargetType string `json:"target_type" validate:"required"`
	Pattern    string `json:"pattern" validate:"required,max=500"`
}

// ScopeEntryPreviewResponse says what adding the entry would do.
type ScopeEntryPreviewResponse struct {
	// WouldConfirm: names waiting for review the entry would confirm, if it
	// were permanent and in effect, counted over the caller's data scope.
	WouldConfirm int `json:"would_confirm"`
	// AssetsEntering: known assets the caller may see that the entry, once
	// in effect, would bring into scope (no entry in effect covers them
	// today; excluded and internal assets stay out). Absent when it could not
	// be counted in time.
	AssetsEntering *int `json:"assets_entering,omitempty"`
	// NeedsFullAccess: the entry would wait for approval by somebody with
	// access to all assets.
	NeedsFullAccess bool `json:"needs_full_access,omitempty"`
	// DiscoveryLeftOff: the entry would find no further names, because the
	// caller's data scope is limited; with discovery on it would wait.
	DiscoveryLeftOff bool `json:"discovery_left_off,omitempty"`
}

// PreviewTarget handles POST /api/v1/scope/targets/preview
// @Summary      Preview a scope entry
// @Description  What adding a permanent scope entry would do: the discovered names waiting for review it would confirm, and the known assets it would bring into scope once in effect, both counted over the caller's data scope. Exclusions, tombstones, rejected names and a person's decision still win. Nothing is written. Shares the scope check rate limit.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      PreviewScopeEntryRequest  true  "The entry"
// @Success      200   {object}  ScopeEntryPreviewResponse
// @Failure      400   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/preview [post]
func (h *ScopeHandler) PreviewTarget(w http.ResponseWriter, r *http.Request) {
	var req PreviewScopeEntryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	tenantID := middleware.MustGetTenantID(r.Context())
	fb, err := h.service.PreviewJoin(r.Context(), tenantID, req.TargetType, req.Pattern)
	if err != nil {
		h.handleServiceError(w, "Scope entry", err)
		return
	}
	out := ScopeEntryPreviewResponse{WouldConfirm: fb.ConfirmedCount}
	// The asset count is extra: when it cannot be counted (in time, or the
	// data scope does not resolve) the preview says nothing rather than a
	// guess, and the rest of it still answers.
	if n, err := h.service.EntryPatternImpact(r.Context(), tenantID, req.TargetType, req.Pattern); err == nil {
		out.AssetsEntering = &n
	} else if !errors.Is(err, scope.ErrImpactNotCounted) {
		h.logger.Warn("scope entry preview: assets not counted", "error", logger.SanitizeError(err))
	}
	// A refusal (a duplicate, a guardrail) is answered when the entry is
	// added; here it leaves the two answers out.
	if p, err := h.service.PreviewTarget(r.Context(), scope.CreateTargetInput{TenantID: tenantID, TargetType: req.TargetType,
		Pattern: req.Pattern, Actor: scopeActor(r)}); err == nil {
		out.NeedsFullAccess, out.DiscoveryLeftOff = p.NeedsFullAccess, p.DiscoveryLeftOff
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (h *ScopeHandler) auditTarget(r *http.Request, action audit.Action, id string, before, after *scopedom.Target) {
	h.auditTargetBatch(r, action, id, before, after, "")
}

// auditTargetBatch audits one entry's change; batchID (when set) ties the
// entries of one bulk change together.
func (h *ScopeHandler) auditTargetBatch(r *http.Request, action audit.Action, id string, before, after *scopedom.Target, batchID string) {
	name := ""
	var b, a map[string]any
	if before != nil {
		b, name = auditSnapshot(toScopeTargetResponse(before)), before.Pattern()
	}
	if after != nil {
		a, name = auditSnapshot(toScopeTargetResponse(after)), after.Pattern()
		// A government or military name the organization's own verified
		// domain let in: the audit names the domain proof that lifted the rule.
		if domain, ok := scopedom.PlatformNamePolicy().GovernmentLiftedByDomain(after.TenantID(), after.Pattern()); ok && a != nil {
			a["government_rule_lifted_by_verified_domain"] = domain
		}
	}
	event := auditsvc.NewSuccessEvent(action, audit.ResourceTypeScopeTarget, id).WithResourceName(name)
	if b != nil || a != nil {
		changes := audit.NewChanges()
		changes.Before, changes.After = b, a
		event = event.WithChanges(changes)
	}
	if batchID != "" {
		event = event.WithMetadata("batch_id", batchID)
	}
	logRequestChange(h.audit, h.logger, r, event)
}

func (h *ScopeHandler) auditExclusion(r *http.Request, action audit.Action, id string, before, after *scopedom.Exclusion) {
	name := ""
	var b, a map[string]any
	if before != nil {
		b, name = auditSnapshot(toScopeExclusionResponse(before)), before.Pattern()
	}
	if after != nil {
		a, name = auditSnapshot(toScopeExclusionResponse(after)), after.Pattern()
	}
	auditResourceChange(h.audit, h.logger, r, action, audit.ResourceTypeScopeExclusion, id, name, b, a)
}

// listedTarget reads an entry the caller's list shows: an entry of a private
// program they are not a member of is not found.
func (h *ScopeHandler) listedTarget(r *http.Request, tenantID, id string) (*scopedom.Target, error) {
	t, err := h.service.GetTarget(r.Context(), tenantID, id)
	if err != nil || t.ProgramID() == nil {
		return t, err
	}
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		return nil, err
	}
	if hiddenProgramEntry(t, hidden) {
		return nil, scopedom.ErrTargetNotFound
	}
	return t, nil
}

// listedDuplicate is the refusal of an entry that already exists. When the
// existing one is not in the caller's list, it does not name it.
func (h *ScopeHandler) listedDuplicate(r *http.Request, err error) error {
	var dup *scopedom.DuplicateError
	if !errors.As(err, &dup) || !errors.Is(err, scopedom.ErrTargetAlreadyExists) {
		return err
	}
	if _, listErr := h.listedTarget(r, middleware.MustGetTenantID(r.Context()), dup.Existing.ID.String()); listErr != nil {
		return scopedom.ErrTargetAlreadyExists
	}
	return err
}

// addTargetAccess and addExclusionAccess tell the caller which entries they
// may change, so a client can say why a control is off. An access that cannot
// be decided reads as none: the change would be refused too.
func (h *ScopeHandler) addTargetAccess(r *http.Request, outs []*ScopeTargetResponse, targets []*scopedom.Target) {
	access, err := h.service.TargetChangeAccess(r.Context(), middleware.MustGetTenantID(r.Context()), targets)
	if err != nil {
		h.logger.Warn("scope entry change access", "error", logger.SanitizeError(err))
	}
	for i := range outs {
		outs[i].ChangeAccess = string(scope.ChangeNone)
		if err == nil {
			outs[i].ChangeAccess = string(access[i])
		}
	}
	h.addDiscoveryOff(r, outs, targets)
}

// What a target answer says where discovery is off for one exact name.
const (
	DiscoveryOffAskAdministrator = "ask_administrator"
	DiscoveryOffCanTurnOn        = "can_turn_on"
)

// addDiscoveryOff says for each exact name without discovery whether the
// caller can turn it on. When that cannot be decided they are sent to an
// administrator.
func (h *ScopeHandler) addDiscoveryOff(r *http.Request, outs []*ScopeTargetResponse, targets []*scopedom.Target) {
	said := ""
	for i, t := range targets {
		if !scope.FindsNoFurtherNames(t) {
			continue
		}
		if said == "" {
			said = DiscoveryOffAskAdministrator
			all, err := h.service.SeesAllAssets(r.Context(), middleware.MustGetTenantID(r.Context()))
			if err != nil {
				h.logger.Warn("scope entry discovery", "error", logger.SanitizeError(err))
			} else if all {
				said = DiscoveryOffCanTurnOn
			}
		}
		outs[i].DiscoveryOff = said
	}
}

func (h *ScopeHandler) addExclusionAccess(r *http.Request, outs []*ScopeExclusionResponse, exclusions []*scopedom.Exclusion) {
	access, err := h.service.ExclusionChangeAccess(r.Context(), middleware.MustGetTenantID(r.Context()), exclusions)
	if err != nil {
		h.logger.Warn("scope exclusion change access", "error", logger.SanitizeError(err))
	}
	waits, werr := h.service.ExclusionsNeedFullAccess(r.Context(), middleware.MustGetTenantID(r.Context()), exclusions)
	if werr != nil {
		h.logger.Warn("scope exclusion approval", "error", logger.SanitizeError(werr))
	}
	caller := middleware.GetUserID(r.Context())
	for i := range outs {
		if werr == nil {
			outs[i].NeedsFullAccess, outs[i].NeedsConfirm = waits[i].Waits, waits[i].Confirm
			outs[i].HiddenAddress = waits[i].HiddenAddress && exclusions[i].CreatedBy() == caller
		}
		outs[i].ChangeAccess = string(scope.ChangeNone)
		if err == nil {
			outs[i].ChangeAccess = string(access[i])
		}
	}
}

// targetBefore and exclusionBefore read the state a change starts from.
// A failed read answers the request (the change would fail the same way).
func (h *ScopeHandler) targetBefore(w http.ResponseWriter, r *http.Request, tenantID, id string) (*scopedom.Target, bool) {
	t, err := h.listedTarget(r, tenantID, id)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return nil, false
	}
	return t, true
}

func (h *ScopeHandler) exclusionBefore(w http.ResponseWriter, r *http.Request, tenantID, id string) (*scopedom.Exclusion, bool) {
	e, err := h.service.GetExclusion(r.Context(), tenantID, id)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return nil, false
	}
	return e, true
}

// =============================================================================
// Response Types
// =============================================================================

// ScopeTargetResponse represents a scope entry in API responses (RFC-054 §6.1).
type ScopeTargetResponse struct {
	ID         string `json:"id"`
	TenantID   string `json:"tenant_id"`
	TargetType string `json:"target_type"`
	Pattern    string `json:"pattern"`
	// Ports and Protocol limit the entry to a service (empty: none).
	Ports    string `json:"ports,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	// Covers: name, domain_and_subdomains, addresses or pattern.
	Covers string `json:"covers"`
	// Edge: the entry is a provider's shared address space (wholly inside a
	// published CDN or edge range) or a name under a provider's host suffix.
	// A label only: the entry still authorizes what it covers until the
	// organization adds it to out of scope.
	Edge        *EdgeLabel `json:"edge,omitempty"`
	Description string     `json:"description,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Priority    int        `json:"priority"`
	// Status: active, pending, inactive, rejected, expired or superseded
	// (its pattern was replaced, see SupersededByID).
	Status string `json:"status"`
	// InEffect: the entry authorizes probes now (active, not expired).
	InEffect          bool                    `json:"in_effect"`
	ExpiresAt         *time.Time              `json:"expires_at,omitempty"`
	MaxTier           string                  `json:"max_tier"`
	ApprovalsRequired int                     `json:"approvals_required"`
	Approvals         []ScopeApprovalResponse `json:"approvals"`
	ApprovedAt        *time.Time              `json:"approved_at,omitempty"`
	RejectedBy        *ActorRef               `json:"rejected_by,omitempty"`
	RejectedAt        *time.Time              `json:"rejected_at,omitempty"`
	Tags              []string                `json:"tags,omitempty"`
	// CreatedBy is the requester: whoever created or last widened the entry.
	// They cannot approve it.
	CreatedBy *ActorRef `json:"created_by,omitempty"`
	// Origin is how the entry came to exist: manual, request, import,
	// review_rule, refusal_fix, seed, seed_migration, system, program,
	// confirmed_asset, connector or ci_trust.
	Origin string `json:"origin"`
	// ManagedBy lists the CI trust configurations that claim this entry. An
	// entry with origin ci_trust and at least one of them is changed through
	// the trust (409 CI_TRUST_MANAGED here).
	ManagedBy []ScopeManagedByResponse `json:"managed_by,omitempty"`
	// AuthorizationSource: ownership, program, authorization_letter or
	// self_attestation. ProgramID is set for a program entry.
	AuthorizationSource string  `json:"authorization_source"`
	ProgramID           *string `json:"program_id,omitempty"`
	LetterID            *string `json:"letter_id,omitempty"`
	// Discovery: names under the entry are discovered (Certificate
	// Transparency) and join the inventory; only a permanent domain entry
	// discovers.
	Discovery bool `json:"discovery"`
	// DiscoveryOff is set where the entry names one hostname and finds no
	// further names: ask_administrator (the caller's data scope is limited)
	// or can_turn_on.
	DiscoveryOff string    `json:"discovery_off,omitempty" enums:"ask_administrator,can_turn_on"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	// SupersedesID is the entry this one replaces (a pattern replacement);
	// SupersededByID the entry that replaced this one.
	SupersedesID   *string `json:"supersedes_id,omitempty"`
	SupersededByID *string `json:"superseded_by_id,omitempty"`
	// Join is set on a change that came into effect or changed an entry in
	// effect: the names waiting for review the entry confirmed.
	Join *ScopeJoinResponse `json:"join,omitempty"`
	// Approval is set on a pending entry: how many approvals it still
	// needs and who can give them.
	Approval *ScopeApprovalStatusResponse `json:"approval,omitempty"`
	// Attestation is set on an active t2 entry that is attested.
	Attestation *ScopeAttestationResponse `json:"attestation,omitempty"`
	// ChangeAccess is what the caller's view of the assets lets them do to
	// the entry, permissions aside: all, own_pending (correct or withdraw
	// their own request while it waits for approval) or none (it needs access
	// to all assets).
	ChangeAccess string `json:"change_access,omitempty" enums:"all,own_pending,none"`
	// Sensor says whether a sensor reaches the entry's private address or
	// range: not_needed (not private, or one does), missing, on_approval
	// (the chosen sensor joins when the entry is approved) or too_wide (no
	// scan zone can hold the range in one piece). The answer to a request
	// that names a sensor is also applied or failed.
	Sensor string `json:"sensor,omitempty" enums:"not_needed,missing,on_approval,too_wide,applied,failed"`
	// SensorChoice is the waiting choice (sensor: on_approval).
	SensorChoice *ScopeSensorChoice `json:"sensor_choice,omitempty"`
}

// ScopeApprovalResponse is one approval of a scope entry.
type ScopeApprovalResponse struct {
	UserID     string    `json:"user_id"`
	Approver   *ActorRef `json:"approver"`
	ApprovedAt time.Time `json:"approved_at"`
	// SelfApproved: an owner approved their own entry because no other
	// approver existed; Reason says why.
	SelfApproved bool   `json:"self_approved,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

// ScopeExclusionResponse represents a scope exclusion in API responses.
type ScopeExclusionResponse struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"tenant_id"`
	ExclusionType string     `json:"exclusion_type"`
	Pattern       string     `json:"pattern"`
	Reason        string     `json:"reason"`
	Status        string     `json:"status"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	ApprovedBy    *ActorRef  `json:"approved_by,omitempty"`
	ApprovedAt    *time.Time `json:"approved_at,omitempty"`
	RejectedBy    *ActorRef  `json:"rejected_by,omitempty"`
	RejectedAt    *time.Time `json:"rejected_at,omitempty"`
	// InEffect is true only for an approved, active, unexpired exclusion —
	// the ones scans actually skip.
	InEffect  bool      `json:"in_effect"`
	CreatedBy *ActorRef `json:"created_by,omitempty"`
	// Origin is how the exclusion came to exist (as for entries).
	Origin string `json:"origin"`
	// Kind is why it is out of scope: do_not_scan (findings stay open),
	// not_ours or retired (permanent and in effect: the findings of what it
	// matches are closed as out of scope).
	Kind      string    `json:"kind" enums:"do_not_scan,not_ours,retired"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Path exclusions only: the path prefix, the methods blocked
	// (empty: all), the testing mode set and the one in force now.
	HostPattern      string     `json:"host_pattern,omitempty"`
	PathPrefix       string     `json:"path_prefix,omitempty"`
	Methods          []string   `json:"methods,omitempty"`
	Testing          string     `json:"testing,omitempty" enums:"blocked,read_only,allowed"`
	TestingEffective string     `json:"testing_effective,omitempty" enums:"blocked,read_only,allowed"`
	TestingUntil     *time.Time `json:"testing_until,omitempty"`
	TestingChangedBy string     `json:"testing_changed_by,omitempty"`
	TestingChangedAt *time.Time `json:"testing_changed_at,omitempty"`
	// ChangeAccess is what the caller's view of the assets lets them do to
	// the exclusion, permissions aside: all, own_pending (they requested it and
	// may remove it while it waits), or none (it needs access to all assets).
	ChangeAccess string `json:"change_access,omitempty" enums:"all,own_pending,none"`
	// NeedsFullAccess: it waits for approval by somebody with access to all
	// assets, because it would close findings and whoever requested it does
	// not see every asset it matches.
	NeedsFullAccess bool `json:"needs_full_access,omitempty"`
	// HiddenAddress: it waits because it also covers an asset on an address of
	// the name that its requester cannot see. Told to the requester only.
	HiddenAddress bool `json:"hidden_address,omitempty"`
	// NeedsConfirm: no approval is needed any more, but it would close findings
	// and waits until a person puts it into effect.
	NeedsConfirm bool `json:"needs_confirm,omitempty"`
	// Approval: who can approve it while it waits. Set in the answer to a
	// change of this one exclusion, not in the list.
	Approval *ExclusionApprovalResponse `json:"approval,omitempty"`
	// CoveredBy is the exclusion in effect that makes this one redundant
	// (list with include=overview or covered=true).
	CoveredBy *ExclusionCoverResponse `json:"covered_by,omitempty"`
}

// CreateTargetResponseWithWarnings wraps a target response with overlap warnings.
type CreateTargetResponseWithWarnings struct {
	ScopeTargetResponse
	Warnings []string `json:"warnings,omitempty"`
}

// ScopeStatsResponse represents scope statistics in API responses.
type ScopeStatsResponse struct {
	TotalTargets     int64 `json:"total_targets"`
	ActiveTargets    int64 `json:"active_targets"`
	TotalExclusions  int64 `json:"total_exclusions"`
	ActiveExclusions int64 `json:"active_exclusions"`
	// Coverage is the percentage of the internet-facing inventory that the
	// active scope targets cover (in_scope of internet_facing), counted over
	// the assets the caller may see.
	Coverage float64 `json:"coverage"`
	// InventoryInternetFacing counts the caller-visible inventory domains,
	// subdomains, public addresses, services and applications.
	InventoryInternetFacing int64 `json:"inventory_internet_facing"`
	// InventoryInScope is the part of it an active scope target covers and
	// no exclusion removes.
	InventoryInScope int64 `json:"inventory_in_scope"`
	// InventoryExcluded is the part of it an active exclusion removes.
	InventoryExcluded int64 `json:"inventory_excluded"`
	// InventoryNotCovered is the part of it no active scope target covers and
	// no exclusion removes (found, but neither in nor out of scope).
	InventoryNotCovered int64 `json:"inventory_not_covered"`
	// InventoryInternal counts internal names and private addresses
	// (zone-gated), left out of both.
	InventoryInternal int64 `json:"inventory_internal"`
	// Scoped is true when the inventory figures and the coverage count only
	// the caller's part of the organization.
	Scoped bool `json:"scoped"`
}

// =============================================================================
// Request Types
// =============================================================================

// CreateScopeTargetRequest represents the request to create a scope target.
type CreateScopeTargetRequest struct {
	TargetType  string   `json:"target_type" validate:"required"`
	Pattern     string   `json:"pattern" validate:"required,max=500"`
	Description string   `json:"description" validate:"max=1000"`
	Priority    int      `json:"priority" validate:"min=0,max=100"`
	Tags        []string `json:"tags" validate:"max=20,dive,max=50"`
	// Reason is the authority statement; required for a one-off entry, a
	// request and a t2 entry.
	Reason string `json:"reason" validate:"max=1000"`
	// ExpiresInDays or ExpiresAt makes the entry expire: 1..one_off_max_days
	// for t0/t1, 1..t2_max_days for t2 (the service checks the bound).
	ExpiresInDays *int       `json:"expires_in_days" validate:"omitempty,min=1,max=365"`
	ExpiresAt     *time.Time `json:"expires_at"`
	// MaxTier: t0, t1 or t2 (default: the organization's default_max_tier).
	MaxTier string `json:"max_tier" validate:"omitempty,oneof=t0 t1 t2"`
	// Origin: refusal_fix when the entry fixes a refused scan target (the
	// one origin a client may name; the server sets every other).
	Origin string `json:"origin" validate:"omitempty,oneof=refusal_fix"`
	// Discovery: discover names under the entry (default true; runs only
	// for a permanent domain entry).
	Discovery *bool `json:"discovery"`
	// AuthorizationSource: why the entry authorizes probes, ownership
	// (default) or self_attestation. Program entries come from Programs
	// (400 PROGRAM_ENTRY_VIA_PROGRAMS).
	AuthorizationSource string `json:"authorization_source" validate:"omitempty,max=40"`
	// LetterID names the letter of an authorization_letter entry.
	LetterID string `json:"letter_id" validate:"omitempty,uuid"`
	// SensorID names the sensor that reaches a private address or range
	// that no sensor reaches yet. Needs sensors:zones:write.
	SensorID string `json:"sensor_id" validate:"omitempty,uuid"`
}

// UpdateScopeTargetRequest represents the request to update a scope target.
// A later or removed expiry, or a higher tier, widens the entry.
type UpdateScopeTargetRequest struct {
	Description   *string    `json:"description" validate:"omitempty,max=1000"`
	Priority      *int       `json:"priority" validate:"omitempty,min=0,max=100"`
	Tags          []string   `json:"tags" validate:"omitempty,max=20,dive,max=50"`
	Reason        *string    `json:"reason" validate:"omitempty,max=1000"`
	ExpiresInDays *int       `json:"expires_in_days" validate:"omitempty,min=1,max=365"`
	ExpiresAt     *time.Time `json:"expires_at"`
	ClearExpiry   bool       `json:"clear_expiry"`
	MaxTier       *string    `json:"max_tier" validate:"omitempty,oneof=t0 t1 t2"`
	// Discovery: turning it on widens (approvers, step-up).
	Discovery *bool `json:"discovery"`
}

// CreateScopeExclusionRequest represents the request to create a scope exclusion.
type CreateScopeExclusionRequest struct {
	ExclusionType string     `json:"exclusion_type" validate:"required"`
	Pattern       string     `json:"pattern" validate:"required,max=500"`
	Reason        string     `json:"reason" validate:"required,max=1000"`
	ExpiresAt     *time.Time `json:"expires_at"`
	// PathPrefix and Methods: a `path` exclusion's web rule. The
	// pattern is then a host pattern ("*", "*.example.com", a host or an
	// origin URL); methods empty blocks every method.
	PathPrefix *string  `json:"path_prefix,omitempty" validate:"omitempty,max=500"`
	Methods    []string `json:"methods,omitempty" validate:"omitempty,max=7"`
	// Kind: why it is out of scope (default do_not_scan).
	Kind string `json:"kind,omitempty" validate:"omitempty,oneof=do_not_scan not_ours retired"`
	// ConfirmCritical confirms closing open critical, P0 or KEV findings
	// (else 409 EXCLUSION_CLOSES_CRITICAL_FINDINGS).
	ConfirmCritical bool `json:"confirm_critical,omitempty"`
}

// ConfirmExclusionRequest is the optional body of putting an exclusion into
// effect (approve, activate).
type ConfirmExclusionRequest struct {
	// ConfirmCritical confirms closing open critical, P0 or KEV findings
	// (else 409 EXCLUSION_CLOSES_CRITICAL_FINDINGS).
	ConfirmCritical bool `json:"confirm_critical,omitempty"`
}

// decodeConfirmExclusion reads the optional confirm; no body is no confirm.
func decodeConfirmExclusion(w http.ResponseWriter, r *http.Request) (confirmed, ok bool) {
	var req ConfirmExclusionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false, false
	}
	return req.ConfirmCritical, true
}

// SetExclusionTestingRequest sets how a path exclusion may be tested.
type SetExclusionTestingRequest struct {
	Testing      string     `json:"testing" validate:"required,oneof=blocked read_only allowed"`
	TestingUntil *time.Time `json:"testing_until,omitempty"`
}

// UpdateScopeExclusionRequest represents the request to update a scope exclusion.
type UpdateScopeExclusionRequest struct {
	Reason    *string    `json:"reason" validate:"omitempty,max=1000"`
	ExpiresAt *time.Time `json:"expires_at"`
	Kind      *string    `json:"kind,omitempty" validate:"omitempty,oneof=do_not_scan not_ours retired"`
	// ConfirmCritical confirms closing open critical, P0 or KEV findings
	// when the change makes the exclusion close findings.
	ConfirmCritical bool `json:"confirm_critical,omitempty"`
}

// BulkDeleteTargetsRequest represents bulk delete targets request.
type BulkDeleteTargetsRequest struct {
	TargetIDs []string `json:"target_ids" validate:"required,min=1,max=100,dive,uuid"`
}

// BulkDeleteExclusionsRequest represents bulk delete exclusions request.
type BulkDeleteExclusionsRequest struct {
	// Up to 200, as many as one bulk create adds, so its undo is one call.
	ExclusionIDs []string `json:"exclusion_ids" validate:"required,min=1,max=200,dive,uuid"`
}

// BulkOperationResponse represents the response for bulk operations.
type ScopeBulkOperationResponse struct {
	Success       bool              `json:"success"`
	AffectedCount int               `json:"affected_count"`
	FailedIDs     []string          `json:"failed_ids,omitempty"`
	Errors        map[string]string `json:"errors,omitempty"`
}

// =============================================================================
// Conversion Functions
// =============================================================================

func toScopeTargetResponse(t *scopedom.Target) ScopeTargetResponse {
	var programID *string
	if pid := t.ProgramID(); pid != nil {
		v := pid.String()
		programID = &v
	}
	var letterID *string
	if lid := t.LetterID(); lid != nil {
		v := lid.String()
		letterID = &v
	}
	return ScopeTargetResponse{
		ProgramID:           programID,
		LetterID:            letterID,
		ID:                  t.ID().String(),
		TenantID:            t.TenantID().String(),
		TargetType:          t.TargetType().String(),
		Pattern:             t.Pattern(),
		Ports:               t.Constraint().Ports,
		Protocol:            t.Constraint().Protocol,
		Covers:              t.Covers(),
		Edge:                scopeEntryEdgeLabel(t.TargetType(), t.Pattern()),
		Description:         t.Description(),
		Reason:              t.Reason(),
		Priority:            t.Priority(),
		Status:              t.Status().String(),
		InEffect:            t.InEffect(time.Now()),
		ExpiresAt:           t.ExpiresAt(),
		MaxTier:             t.MaxTier().String(),
		ApprovalsRequired:   t.ApprovalsRequired(),
		Approvals:           approvalsResponse(t.Approvals()),
		ApprovedAt:          t.ApprovedAt(),
		RejectedBy:          actorRef(t.RejectedBy()),
		RejectedAt:          t.RejectedAt(),
		Tags:                t.Tags(),
		CreatedBy:           actorRef(t.CreatedBy()),
		Origin:              string(t.Origin()),
		AuthorizationSource: string(t.AuthorizationSource()),
		Discovery:           t.Discovery(),
		CreatedAt:           t.CreatedAt(),
		UpdatedAt:           t.UpdatedAt(),
		SupersedesID:        idStringPtr(t.Supersedes()),
		SupersededByID:      idStringPtr(t.SupersededBy()),
	}
}

func idStringPtr(id *shared.ID) *string {
	if id == nil {
		return nil
	}
	v := id.String()
	return &v
}

func approvalsResponse(list []scopedom.Approval) []ScopeApprovalResponse {
	out := make([]ScopeApprovalResponse, 0, len(list))
	for _, a := range list {
		out = append(out, ScopeApprovalResponse{UserID: a.UserID, Approver: actorRef(a.UserID), ApprovedAt: a.ApprovedAt,
			SelfApproved: a.Self, Reason: a.Reason})
	}
	return out
}

// ScopeCriticalClosuresDetails is the details of a 409
// EXCLUSION_CLOSES_CRITICAL_FINDINGS: how many open critical, P0 or KEV
// findings the exclusion would close; resend with confirm_critical.
type ScopeCriticalClosuresDetails struct {
	CriticalFindings int `json:"critical_findings"`
}

// writeScopeEntryError answers the errors of the scope entry path (step-up
// and the coded entry errors, RFC-054 §6.1) and reports whether it did. Every
// route that creates or widens a scope entry answers them the same way.
func writeScopeEntryError(w http.ResponseWriter, err error) bool {
	if middleware.WriteStepUpError(w, err, authapp.StepUpWindow) {
		return true
	}
	// A duplicate names the caller's own existing row (the lookup is
	// tenant-scoped), so the client can open, approve or reactivate it.
	var dup *scopedom.DuplicateError
	if errors.As(err, &dup) {
		apierror.New(http.StatusConflict, apierror.Code(dup.Code()), dup.Message()).
			WithDetails(ScopeDuplicateDetails{ID: dup.Existing.ID.String(), Status: dup.Existing.Status.String()}).
			WriteJSON(w)
		return true
	}
	// Closing critical-tier findings needs the caller's confirm: the count
	// lets the client ask for it (research/438).
	var crit *scope.CriticalClosuresError
	if errors.As(err, &crit) {
		apierror.New(http.StatusConflict, apierror.Code(scope.CodeClosesCriticalFindings),
			"This would close critical, P0 or KEV findings as out of scope; confirm to continue").
			WithDetails(ScopeCriticalClosuresDetails{CriticalFindings: crit.Count}).
			WriteJSON(w)
		return true
	}
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code == "" {
		return false
	}
	if de.Code == "STEP_UP_UNAVAILABLE" {
		apierror.New(http.StatusForbidden, middleware.CodeStepUpUnavailable, de.Message).WriteJSON(w)
		return true
	}
	status := http.StatusBadRequest
	switch {
	case errors.Is(err, scopedom.ErrReminderTooSoon):
		status = http.StatusTooManyRequests
	case errors.Is(err, shared.ErrForbidden):
		status = http.StatusForbidden
	case errors.Is(err, shared.ErrConflict):
		status = http.StatusConflict
	case errors.Is(err, shared.ErrQueryTimeout):
		status = http.StatusServiceUnavailable
	}
	apierror.New(status, apierror.Code(de.Code), de.Message).WriteJSON(w)
	return true
}

// ScopeDuplicateDetails is the details of a SCOPE_ENTRY_EXISTS or
// SCOPE_EXCLUSION_EXISTS conflict: the caller's existing row.
type ScopeDuplicateDetails struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// scopeActor is the caller as a scope actor.
func scopeActor(r *http.Request) scope.Actor {
	ctx := r.Context()
	return scope.Actor{UserID: middleware.GetUserID(ctx), CanApprove: middleware.HasPermission(ctx, permission.ScopeApprove.String())}
}

func toScopeExclusionResponse(e *scopedom.Exclusion) ScopeExclusionResponse {
	resp := ScopeExclusionResponse{
		ID:            e.ID().String(),
		TenantID:      e.TenantID().String(),
		ExclusionType: e.ExclusionType().String(),
		Pattern:       e.Pattern(),
		Reason:        e.Reason(),
		Status:        e.Status().String(),
		ExpiresAt:     e.ExpiresAt(),
		ApprovedBy:    actorRef(e.ApprovedBy()),
		ApprovedAt:    e.ApprovedAt(),
		RejectedBy:    actorRef(e.RejectedBy()),
		RejectedAt:    e.RejectedAt(),
		InEffect:      e.IsActive(),
		CreatedBy:     actorRef(e.CreatedBy()),
		Origin:        string(e.Origin()),
		Kind:          e.Kind().String(),
		CreatedAt:     e.CreatedAt(),
		UpdatedAt:     e.UpdatedAt(),
	}
	if web := e.Web(); web != nil {
		resp.HostPattern, resp.PathPrefix, resp.Methods = e.HostPattern(), web.PathPrefix, web.Methods
		resp.Testing, resp.TestingEffective = string(web.Testing), string(web.EffectiveTesting(time.Now()))
		resp.TestingUntil, resp.TestingChangedBy, resp.TestingChangedAt = web.TestingUntil, web.TestingChangedBy, web.TestingChangedAt
	}
	return resp
}

// =============================================================================
// Error Handling
// =============================================================================

func (h *ScopeHandler) handleValidationError(w http.ResponseWriter, err error) {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		apiErrors := make([]apierror.ValidationError, len(validationErrors))
		for i, ve := range validationErrors {
			apiErrors[i] = apierror.ValidationError{
				Field:   ve.Field,
				Message: ve.Message,
			}
		}
		apierror.ValidationFailed("Validation failed", apiErrors).WriteJSON(w)
		return
	}
	apierror.BadRequest("Validation error").WriteJSON(w)
}

func (h *ScopeHandler) handleServiceError(w http.ResponseWriter, resource string, err error) {
	if writeScopeEntryError(w, err) {
		return
	}
	switch {
	case errors.Is(err, shared.ErrNotFound),
		errors.Is(err, scopedom.ErrTargetNotFound),
		errors.Is(err, scopedom.ErrExclusionNotFound):
		apierror.NotFound(resource).WriteJSON(w)
	case errors.Is(err, shared.ErrAlreadyExists),
		errors.Is(err, scopedom.ErrTargetAlreadyExists),
		errors.Is(err, scopedom.ErrExclusionAlreadyExists):
		apierror.Conflict(resource + " already exists").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, scopedom.ErrExclusionReduceNeedsApprover):
		apierror.Forbidden("Removing or shortening an approved scope exclusion needs the exclusion approval permission").WriteJSON(w)
	case errors.Is(err, scopedom.ErrExclusionSelfReduce):
		apierror.Forbidden("You cannot remove or shorten a scope exclusion you requested; another approver must").WriteJSON(w)
	case errors.Is(err, scopedom.ErrExclusionSelfApproval):
		apierror.Forbidden("You cannot approve a scope exclusion you requested").WriteJSON(w)
	case errors.Is(err, scopedom.ErrExclusionNotPending):
		apierror.Conflict("Scope exclusion is not awaiting approval").WriteJSON(w)
	case errors.Is(err, scopedom.ErrExclusionNotApproved):
		apierror.Conflict("Scope exclusion has not been approved").WriteJSON(w)
	case errors.Is(err, scopedom.ErrExclusionRejected):
		apierror.Conflict("Scope exclusion was rejected").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		apierror.Forbidden("Access denied").WriteJSON(w)
	default:
		h.logger.Error("service error", "error", err)
		apierror.InternalError(err).WriteJSON(w)
	}
}

// =============================================================================
// Target Handlers
// =============================================================================

// ListTargets handles GET /api/v1/scope/targets
// @Summary      List scope targets
// @Description  Get a paginated list of scope targets for the current tenant
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        types     query     string  false  "Filter by target types (comma-separated)"
// @Param        statuses  query     string  false  "Filter by statuses (comma-separated)"
// @Param        tags      query     string  false  "Filter by tags (comma-separated)"
// @Param        search    query     string  false  "Search by pattern"
// @Param        provider  query     string  false  "Only entries on this provider's shared addresses (GET /scope/targets/providers)"
// @Param        include   query     string  false  "status_counts: also count every entry the caller may see per status (status_counts), whatever the filters"
// @Param        page      query     int     false  "Page number" default(1)
// @Param        per_page  query     int     false  "Items per page" default(20)
// @Success      200  {object}  ScopeTargetListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets [get]
func (h *ScopeHandler) ListTargets(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	query := r.URL.Query()

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := scope.ListTargetsInput{
		TenantID:    tenantID,
		TargetTypes: parseQueryArray(query.Get("types")),
		Statuses:    parseQueryArray(query.Get("statuses")),
		Tags:        parseQueryArray(query.Get("tags")),
		Search:      query.Get("search"),
		Provider:    strings.TrimSpace(query.Get("provider")),
		Page:        paging.Page,
		PerPage:     paging.PerPage,
	}
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	input.ExcludeProgramIDs = hidden

	result, err := h.service.ListTargets(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}

	responses := make([]ScopeTargetResponse, len(result.Data))
	refs := []*ActorRef{}
	for i, target := range result.Data {
		responses[i] = toScopeTargetResponse(target)
		refs = append(refs, targetActorRefs(&responses[i])...)
	}
	resolveActors(r.Context(), h.actors, h.logger, middleware.MustGetTenantID(r.Context()), refs)
	outs := make([]*ScopeTargetResponse, len(responses))
	for i := range responses {
		outs[i] = &responses[i]
	}
	h.addApprovalStatus(r, outs, result.Data)
	h.addAttestationStatus(r, outs, result.Data)
	h.addCITrustLinks(r, outs, result.Data)
	h.addTargetAccess(r, outs, result.Data)
	h.addSensorStates(r, outs, result.Data)

	response := ScopeTargetListResponse{ListResponse: ListResponse[ScopeTargetResponse]{
		Data:       responses,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    result.PerPage,
		TotalPages: result.TotalPages,
		Links:      NewPaginationLinks(r, result.Page, result.PerPage, result.TotalPages),
	}}
	if wantsStatusCounts(r) {
		counts, err := h.service.CountTargetsByStatus(r.Context(), tenantID, hidden)
		if err != nil {
			h.handleServiceError(w, "Scope target", err)
			return
		}
		response.StatusCounts = statusCountsJSON(counts)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// CreateTarget handles POST /api/v1/scope/targets
// @Summary      Create scope target
// @Description  Create a scope entry. Under the Off and On scan approval modes any caller with attack_surface:scope:write needs a recent re-authentication (403 STEP_UP_REQUIRED) and the entry is active at once. Under Strict, with attack_surface:scope:approve it needs a recent re-authentication and is active at once or pending the organization's approvals; without it, it is a pending request for a one-off entry of one name or address, with a reason
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      CreateScopeTargetRequest  true  "Scope target data"
// @Success      201   {object}  ScopeTargetResponse
// @Failure      400   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets [post]
func (h *ScopeHandler) CreateTarget(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateScopeTargetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	sensorID, ok := h.chosenSensor(w, r, req.SensorID)
	if !ok {
		return
	}

	input := scope.CreateTargetInput{
		TenantID:      tenantID,
		TargetType:    req.TargetType,
		Pattern:       req.Pattern,
		Description:   req.Description,
		Priority:      req.Priority,
		Tags:          req.Tags,
		CreatedBy:     userID,
		Reason:        req.Reason,
		ExpiresAt:     req.ExpiresAt,
		ExpiresInDays: req.ExpiresInDays,
		MaxTier:       req.MaxTier,
		Actor:         scopeActor(r),
		Origin:        scopedom.Origin(req.Origin),
		Discovery:     req.Discovery,

		AuthorizationSource: req.AuthorizationSource,
		LetterID:            req.LetterID,
	}

	target, err := h.service.CreateTarget(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, "Scope target", h.listedDuplicate(r, err))
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetCreated, target.ID().String(), nil, target)
	// The sensor first: scans that wait for this entry start with it.
	states := h.chooseSensor(r, sensorID, []*scopedom.Target{target})
	h.discover(tenantID, target)
	out := h.joinedOut(r, target)
	if s, ok := states[target.ID().String()]; ok {
		out.Sensor = string(s)
	}

	// Check for pattern overlaps (non-blocking warnings)
	var warnings []string
	hidden, overlapErr := h.hiddenProgramIDs(r)
	if overlapErr == nil {
		warnings, overlapErr = h.service.CheckPatternOverlaps(r.Context(), tenantID, req.TargetType, req.Pattern, hidden...)
	}
	if overlapErr != nil {
		h.logger.Warn("failed to check pattern overlaps", "error", overlapErr)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)

	if len(warnings) > 0 {
		json.NewEncoder(w).Encode(CreateTargetResponseWithWarnings{
			ScopeTargetResponse: out,
			Warnings:            warnings,
		})
	} else {
		json.NewEncoder(w).Encode(out)
	}
}

// GetTarget handles GET /api/v1/scope/targets/{id}
// @Summary      Get scope target
// @Description  Get a single scope target by ID
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Target ID"
// @Success      200  {object}  ScopeTargetResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id} [get]
func (h *ScopeHandler) GetTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	target, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.targetOut(r, target))
}

// UpdateTarget handles PUT /api/v1/scope/targets/{id}
// @Summary      Update scope target
// @Description  Update a scope entry. A later or removed expiry, or a higher tier, widens it: that needs a recent re-authentication (403 STEP_UP_REQUIRED), and under Strict attack_surface:scope:approve; it sends the entry back to pending when the organization requires approvals
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id    path      string                    true  "Target ID"
// @Param        body  body      UpdateScopeTargetRequest  true  "Update data"
// @Success      200   {object}  ScopeTargetResponse
// @Failure      400   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id} [put]
func (h *ScopeHandler) UpdateTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	var req UpdateScopeTargetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := scope.UpdateTargetInput{
		Description:   req.Description,
		Priority:      req.Priority,
		Tags:          req.Tags,
		Reason:        req.Reason,
		ExpiresAt:     req.ExpiresAt,
		ExpiresInDays: req.ExpiresInDays,
		ClearExpiry:   req.ClearExpiry,
		MaxTier:       req.MaxTier,
		Discovery:     req.Discovery,
		Actor:         scopeActor(r),
	}

	before, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}
	target, err := h.service.UpdateTarget(r.Context(), targetID, tenantID, input)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetUpdated, targetID, before, target)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.joinedOut(r, target))
}

// DeleteTarget handles DELETE /api/v1/scope/targets/{id}
// @Summary      Delete scope target
// @Description  Delete a scope target
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Target ID"
// @Success      204  "No Content"
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id} [delete]
func (h *ScopeHandler) DeleteTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	before, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}
	if err := h.service.DeleteTarget(r.Context(), targetID, tenantID); err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetDeleted, targetID, before, nil)

	w.WriteHeader(http.StatusNoContent)
}

// ActivateTarget handles POST /api/v1/scope/targets/{id}/activate
// @Summary      Activate scope target
// @Description  Activate a scope entry. Widening: needs a recent re-authentication; under Strict also attack_surface:scope:approve, then the organization's approvals
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Target ID"
// @Success      200  {object}  ScopeTargetResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id}/activate [post]
func (h *ScopeHandler) ActivateTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	before, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}
	target, err := h.service.ActivateTarget(r.Context(), targetID, tenantID, scopeActor(r))
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetActivated, targetID, before, target)
	h.startWaits(tenantID, target)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.joinedOut(r, target))
}

// DeactivateTarget handles POST /api/v1/scope/targets/{id}/deactivate
// @Summary      Deactivate scope target
// @Description  Deactivate a scope target
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Target ID"
// @Success      200  {object}  ScopeTargetResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id}/deactivate [post]
func (h *ScopeHandler) DeactivateTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	before, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}
	target, err := h.service.DeactivateTarget(r.Context(), targetID, tenantID)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetDeactivated, targetID, before, target)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.targetOut(r, target))
}

// =============================================================================
// Exclusion Handlers
// =============================================================================

// ListExclusions handles GET /api/v1/scope/exclusions
// @Summary      List scope exclusions
// @Description  Get a paginated list of scope exclusions for the current tenant. With include=overview, overview says how many end within 30 days and how many another exclusion in effect makes redundant (the same reason, everything it names, for at least as long), and each such row names it in covered_by.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        types        query     string  false  "Filter by exclusion types (comma-separated)"
// @Param        statuses     query     string  false  "Filter by statuses (comma-separated)"
// @Param        is_approved  query     bool    false  "Filter by approval status"
// @Param        search       query     string  false  "Search by pattern"
// @Param        include      query     string  false  "status_counts: also count every exclusion per status (status_counts), whatever the filters; overview: also overview and covered_by"
// @Param        kinds        query     string  false  "Filter by reason (comma-separated): do_not_scan, not_ours, retired"
// @Param        ends_within_days  query  int   false  "Only what has not ended and ends within so many days (1 to 366)"
// @Param        covered      query     bool    false  "true: only what another exclusion in effect makes redundant"
// @Param        sort         query     string  false  "created_at, expires_at or pattern, with - for descending (default -created_at); one without an end date comes last"
// @Param        page         query     int     false  "Page number" default(1)
// @Param        per_page     query     int     false  "Items per page" default(20)
// @Success      200  {object}  ScopeExclusionListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/exclusions [get]
func (h *ScopeHandler) ListExclusions(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	query := r.URL.Query()

	paging, ok := listPage(w, r, 20)
	if !ok {
		return
	}
	input := scope.ListExclusionsInput{
		TenantID:       tenantID,
		ExclusionTypes: parseQueryArray(query.Get("types")),
		Statuses:       parseQueryArray(query.Get("statuses")),
		IsApproved:     parseQueryBoolPtr(query.Get("is_approved")),
		Search:         query.Get("search"),
		Page:           paging.Page,
		PerPage:        paging.PerPage,
		Kinds:          parseQueryArray(query.Get("kinds")),
		EndsWithinDays: parseQueryInt(query.Get("ends_within_days"), 0),
		CoveredOnly:    query.Get("covered") == queryParamTrue,
		Sort:           query.Get("sort"),
	}

	result, err := h.service.ListExclusions(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}

	responses := make([]ScopeExclusionResponse, len(result.Data))
	refs := []*ActorRef{}
	for i, exclusion := range result.Data {
		responses[i] = toScopeExclusionResponse(exclusion)
		refs = append(refs, exclusionActorRefs(&responses[i])...)
	}
	resolveActors(r.Context(), h.actors, h.logger, middleware.MustGetTenantID(r.Context()), refs)

	outs := make([]*ScopeExclusionResponse, len(responses))
	for i := range responses {
		outs[i] = &responses[i]
	}
	h.addExclusionAccess(r, outs, result.Data)

	response := ScopeExclusionListResponse{ListResponse: ListResponse[ScopeExclusionResponse]{
		Data:       responses,
		Total:      result.Total,
		Page:       result.Page,
		PerPage:    result.PerPage,
		TotalPages: result.TotalPages,
		Links:      NewPaginationLinks(r, result.Page, result.PerPage, result.TotalPages),
	}}
	if wantsStatusCounts(r) {
		counts, err := h.service.CountExclusionsByStatus(r.Context(), tenantID)
		if err != nil {
			h.handleServiceError(w, "Scope exclusion", err)
			return
		}
		response.StatusCounts = statusCountsJSON(counts)
	}
	if input.CoveredOnly || wantsInclude(r, "overview") {
		if err := h.addExclusionOverview(r, &response); err != nil {
			h.handleServiceError(w, "Scope exclusion", err)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// CreateExclusion handles POST /api/v1/scope/exclusions
// @Summary      Create scope exclusion
// @Description  Create a scope exclusion. Under the Off and On scan approval modes it is in effect at once (approved_by is its creator). Under Strict it is created pending and does not affect scanning until another user approves it (attack_surface:scope:exclusions:approve).
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      CreateScopeExclusionRequest  true  "Scope exclusion data"
// @Success      201   {object}  ScopeExclusionResponse
// @Failure      400   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Failure      503   {object}  apierror.Error  "SCOPE_EXCLUSION_MATCH_TIMEOUT: counting the matching assets ran out of time; nothing was saved"
// @Security     BearerAuth
// @Router       /scope/exclusions [post]
func (h *ScopeHandler) CreateExclusion(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	var req CreateScopeExclusionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := scope.CreateExclusionInput{
		TenantID:        tenantID,
		ExclusionType:   req.ExclusionType,
		Pattern:         req.Pattern,
		Reason:          req.Reason,
		ExpiresAt:       req.ExpiresAt,
		CreatedBy:       userID,
		PathPrefix:      req.PathPrefix,
		Methods:         req.Methods,
		Kind:            req.Kind,
		ConfirmCritical: req.ConfirmCritical,
	}

	exclusion, err := h.service.CreateExclusion(r.Context(), input)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionCreated, exclusion.ID().String(), nil, exclusion)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// GetExclusion handles GET /api/v1/scope/exclusions/{id}
// @Summary      Get scope exclusion
// @Description  Get a single scope exclusion by ID
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Exclusion ID"
// @Success      200  {object}  ScopeExclusionResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/exclusions/{id} [get]
func (h *ScopeHandler) GetExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	exclusion, err := h.service.GetExclusion(r.Context(), tenantID, exclusionID)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// UpdateExclusion handles PUT /api/v1/scope/exclusions/{id}
// @Summary      Update scope exclusion
// @Description  Update an existing scope exclusion
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id    path      string                       true  "Exclusion ID"
// @Param        body  body      UpdateScopeExclusionRequest  true  "Update data"
// @Success      200   {object}  ScopeExclusionResponse
// @Failure      400   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Failure      403  {object}  apierror.Error "Strict: takes an exclusion in effect out of effect or shortens it without the approval permission, or by its requester"
// @Failure      503   {object}  apierror.Error  "SCOPE_EXCLUSION_MATCH_TIMEOUT: counting the matching assets ran out of time; nothing was saved"
// @Router       /scope/exclusions/{id} [put]
func (h *ScopeHandler) UpdateExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	var req UpdateScopeExclusionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	input := scope.UpdateExclusionInput{
		Reason:          req.Reason,
		ExpiresAt:       req.ExpiresAt,
		Kind:            req.Kind,
		Reviewer:        exclusionReviewer(r),
		ConfirmCritical: req.ConfirmCritical,
	}

	before, ok := h.exclusionBefore(w, r, tenantID, exclusionID)
	if !ok {
		return
	}
	exclusion, err := h.service.UpdateExclusion(r.Context(), exclusionID, tenantID, input)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionUpdated, exclusionID, before, exclusion)
	if req.ExpiresAt != nil && before.InEffect() && before.ShortensWindow(req.ExpiresAt) {
		h.notifyExclusionReduced(tenantID, before, "Scope exclusion shortened", "shortened")
	}
	// A later end keeps the exclusion in effect without a new review: the
	// audit record above has both windows, and the approvers are told.
	if req.ExpiresAt != nil && before.InEffect() && before.ExtendsWindow(req.ExpiresAt) {
		h.notifyExclusionExtended(tenantID, before, exclusion)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// exclusionReviewer is the caller as the exclusion rules see them: their id
// and whether they hold the exclusion approval permission (owner and admin
// hold every permission).
func exclusionReviewer(r *http.Request) scopedom.Reviewer {
	return scopedom.Reviewer{
		UserID:     middleware.GetUserID(r.Context()),
		CanApprove: middleware.HasPermission(r.Context(), permission.ScopeExclusionsApprove.String()),
	}
}

// DeleteExclusion handles DELETE /api/v1/scope/exclusions/{id}
// @Summary      Delete scope exclusion
// @Description  Delete a scope exclusion
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Exclusion ID"
// @Success      204  "No Content"
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Failure      403  {object}  apierror.Error "Strict: takes an exclusion in effect out of effect or shortens it without the approval permission, or by its requester"
// @Router       /scope/exclusions/{id} [delete]
func (h *ScopeHandler) DeleteExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	before, ok := h.exclusionBefore(w, r, tenantID, exclusionID)
	if !ok {
		return
	}
	if err := h.service.DeleteExclusion(r.Context(), exclusionID, tenantID, exclusionReviewer(r)); err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionDeleted, exclusionID, before, nil)
	if before.InEffect() {
		h.notifyExclusionReduced(tenantID, before, "Scope exclusion removed", "removed")
	}

	w.WriteHeader(http.StatusNoContent)
}

// ApproveExclusion handles POST /api/v1/scope/exclusions/{id}/approve
// @Summary      Approve scope exclusion
// @Description  Approve a pending scope exclusion; it takes effect immediately. Requires attack_surface:scope:exclusions:approve. The requester cannot approve their own exclusion. 409 EXCLUSION_CLOSES_CRITICAL_FINDINGS when it would close open critical, P0 or KEV findings now (details critical_findings); resend with confirm_critical.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Exclusion ID"
// @Param        request  body  ConfirmExclusionRequest  false  "Confirm"
// @Success      200  {object}  ScopeExclusionResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error "The caller requested this exclusion (separation of duties)"
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error "Already approved, or rejected"
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/exclusions/{id}/approve [post]
func (h *ScopeHandler) ApproveExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	confirmed, ok := decodeConfirmExclusion(w, r)
	if !ok {
		return
	}
	before, ok := h.exclusionBefore(w, r, tenantID, exclusionID)
	if !ok {
		return
	}
	exclusion, err := h.service.ApproveExclusion(r.Context(), exclusionID, tenantID, userID, confirmed)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionApproved, exclusionID, before, exclusion)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// RejectExclusion handles POST /api/v1/scope/exclusions/{id}/reject
// @Summary      Reject scope exclusion
// @Description  Reject a pending scope exclusion; it never takes effect. Requires attack_surface:scope:exclusions:approve.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Exclusion ID"
// @Success      200  {object}  ScopeExclusionResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error "Not awaiting approval"
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/exclusions/{id}/reject [post]
func (h *ScopeHandler) RejectExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetUserID(r.Context())

	before, ok := h.exclusionBefore(w, r, tenantID, exclusionID)
	if !ok {
		return
	}
	exclusion, err := h.service.RejectExclusion(r.Context(), exclusionID, tenantID, userID)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionRejected, exclusionID, before, exclusion)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// ActivateExclusion handles POST /api/v1/scope/exclusions/{id}/activate
// @Summary      Activate scope exclusion
// @Description  Put an approved scope exclusion back into effect. A pending or rejected exclusion cannot be activated (409). 409 EXCLUSION_CLOSES_CRITICAL_FINDINGS when it would close open critical, P0 or KEV findings now (details critical_findings); resend with confirm_critical.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Exclusion ID"
// @Param        request  body  ConfirmExclusionRequest  false  "Confirm"
// @Success      200  {object}  ScopeExclusionResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Failure      409  {object}  apierror.Error "Not approved, or rejected"
// @Router       /scope/exclusions/{id}/activate [post]
func (h *ScopeHandler) ActivateExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	confirmed, ok := decodeConfirmExclusion(w, r)
	if !ok {
		return
	}
	before, ok := h.exclusionBefore(w, r, tenantID, exclusionID)
	if !ok {
		return
	}
	exclusion, err := h.service.ActivateExclusion(r.Context(), exclusionID, tenantID, middleware.GetUserID(r.Context()), confirmed)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionActivated, exclusionID, before, exclusion)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// DeactivateExclusion handles POST /api/v1/scope/exclusions/{id}/deactivate
// @Summary      Deactivate scope exclusion
// @Description  Deactivate a scope exclusion
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id   path      string  true  "Exclusion ID"
// @Success      200  {object}  ScopeExclusionResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Failure      403  {object}  apierror.Error "Strict: takes an exclusion in effect out of effect or shortens it without the approval permission, or by its requester"
// @Router       /scope/exclusions/{id}/deactivate [post]
func (h *ScopeHandler) DeactivateExclusion(w http.ResponseWriter, r *http.Request) {
	exclusionID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())

	before, ok := h.exclusionBefore(w, r, tenantID, exclusionID)
	if !ok {
		return
	}
	exclusion, err := h.service.DeactivateExclusion(r.Context(), exclusionID, tenantID, exclusionReviewer(r))
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	h.auditExclusion(r, audit.ActionScopeExclusionDeactivated, exclusionID, before, exclusion)
	if before.InEffect() {
		h.notifyExclusionReduced(tenantID, before, "Scope exclusion deactivated", "deactivated")
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(h.exclusionOut(r, exclusion))
}

// =============================================================================
// Stats & Check Handlers
// =============================================================================

// GetStats handles GET /api/v1/scope/stats
// @Summary      Get scope statistics
// @Description  Aggregate counts of scope targets and exclusions, and the share of the internet-facing inventory (domains, subdomains, public addresses, services, applications in the inventory) that the active scope targets cover, the part active exclusions remove and the part neither covers nor removes. The inventory counts include only the assets the caller may see.
// @Tags         Scope
// @Produce      json
// @Success      200  {object}  ScopeStatsResponse
// @Failure      401  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/stats [get]
func (h *ScopeHandler) GetStats(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	stats, err := h.service.GetStats(r.Context(), tenantID)
	if err != nil {
		h.handleServiceError(w, "Scope stats", err)
		return
	}

	response := ScopeStatsResponse{
		TotalTargets:     stats.TotalTargets,
		ActiveTargets:    stats.ActiveTargets,
		TotalExclusions:  stats.TotalExclusions,
		ActiveExclusions: stats.ActiveExclusions,
		Coverage:         stats.Coverage,

		InventoryInternetFacing: stats.Inventory.InternetFacing,
		InventoryInScope:        stats.Inventory.InScope,
		InventoryExcluded:       stats.Inventory.Excluded,
		InventoryNotCovered:     stats.Inventory.NotCovered(),
		InventoryInternal:       stats.Inventory.Internal,
		Scoped:                  stats.Scoped,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// ScopeDryRunner runs the active-probe gate without dispatching
// (*scan.Service).
type ScopeDryRunner interface {
	DryRun(ctx context.Context, in scansvc.DryRunInput) (*scansvc.DryRunOutcome, error)
}

// ScopeCoverage names what covers each target (*easm.ActiveGate).
type ScopeCoverage interface {
	CoverOf(ctx context.Context, tenantID shared.ID, targets []string) (map[string]scopeauth.Via, error)
}

// SetDryRun wires POST /scope/check (RFC-054 §6.4).
func (h *ScopeHandler) SetDryRun(r ScopeDryRunner, c ScopeCoverage) { h.dryRun, h.coverage = r, c }

// CheckScopeRequest asks what the gate would do with each target and
// inventory asset (at least one, at most 200 together).
type CheckScopeRequest struct {
	Targets []string `json:"targets" validate:"omitempty,max=200,dive,min=1,max=500"`
	// AssetIDs are inventory assets, checked by their name as a scan of them
	// would be. An id the caller may not see answers out_of_data_scope.
	AssetIDs []string `json:"asset_ids" validate:"omitempty,max=200,dive,uuid"`
	// SensorPreference: auto (default), tenant or platform.
	SensorPreference string `json:"sensor_preference" validate:"omitempty,oneof=auto tenant platform"`
	// Tier: 0 passive, 1 safe active (default), 2 intrusive.
	Tier *int `json:"tier" validate:"omitempty,min=0,max=2"`
	// ScannerName, when tier is not given, checks at the tier a scan with
	// that scanner probes at: the tier its create and trigger check, so the
	// preview of an intrusive scanner shows the targets they would refuse.
	ScannerName string `json:"scanner_name" validate:"omitempty,max=100"`
	// ScanZoneID is the scan zone the scan picked: the targets are checked
	// inside that zone alone, as a trigger of such a scan routes them (a
	// target several sites' zones hold is then not ambiguous). Empty is
	// Automatic routing. A zone that is not the organization's refuses every
	// target as outside the zone.
	ScanZoneID string `json:"scan_zone_id" validate:"omitempty,uuid"`
}

// scopeViaInternal: a private address the organization owns without an entry.
const scopeViaInternal = "internal"

// ScopeCheckVia is what authorizes an allowed target.
type ScopeCheckVia struct {
	// Kind: scope_target (the active entry that authorizes it), internal
	// (a private target, zone-gated) or undecided (no entry covers a public
	// target: the Not decided setting lets the job through). Only active
	// entries authorize: seed and verified_domain are never sent (kept in
	// the enum for old clients).
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`
	Pattern string `json:"pattern,omitempty"`
	// Proof: verified or asserted.
	Proof string `json:"proof,omitempty"`
}

// ScopeCheckZone is the scan zone an allowed private target routes to.
type ScopeCheckZone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ScopeCheckResult is the gate's answer for one target.
type ScopeCheckResult struct {
	// Target is the typed target or the asset's name; for an asset the
	// caller may not see, its id.
	Target string `json:"target"`
	// AssetID is set for an asset_ids entry.
	AssetID string            `json:"asset_id,omitempty"`
	Allowed bool              `json:"allowed"`
	Via     *ScopeCheckVia    `json:"via,omitempty"`
	Zone    *ScopeCheckZone   `json:"zone,omitempty"`
	Code    string            `json:"code,omitempty"`
	Message string            `json:"message,omitempty"`
	Rule    *scopedom.RuleRef `json:"rule,omitempty"`
	Fixes   []scopedom.Fix    `json:"fixes,omitempty"`
	// Resolved is never set: the platform does not tell what a name
	// resolves to (its answer may come from its own network). Kept so
	// older clients keep decoding the result.
	Resolved []string `json:"resolved,omitempty"`
	// Remedies: for a refused target, what a scan form can do about it,
	// best first (run_on_tenant_sensor, verify_domain, lower_intensity,
	// remove). remove is always last; the first is the primary action.
	Remedies []scopedom.Remedy `json:"remedies,omitempty"`
}

// ScopeCheckRouting says where a scan of these targets would run and why.
type ScopeCheckRouting struct {
	// Preference: auto, tenant or platform (as sent).
	Preference string `json:"preference" enums:"auto,tenant,platform"`
	// RunsOn: tenant (the organization's own sensors), platform, or waits
	// (no sensor can take the job now).
	RunsOn string `json:"runs_on" enums:"tenant,platform,waits"`
	// Reason: platform_needs_proof, tenant_first, tenant_busy,
	// internal_targets, no_tenant_sensor or platform_sensors.
	Reason string `json:"reason" enums:"platform_needs_proof,tenant_first,tenant_busy,internal_targets,no_tenant_sensor,platform_sensors"`
	// Sensor: the organization's own sensor that would take the job (never
	// a platform sensor).
	Sensor *ScopeCheckSensor `json:"sensor,omitempty"`
}

// ScopeCheckSensor names one of the organization's sensors.
type ScopeCheckSensor struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CheckScopeResponse lists the answers in input order.
type CheckScopeResponse struct {
	Results []ScopeCheckResult `json:"results"`
	// Tier is the probe tier the targets were checked at (0 passive, 1 safe
	// active, 2 intrusive): the request tier, else the scanner tier. A client
	// compares it with a pending entry tier to say what still blocks.
	Tier int `json:"tier"`
	// Routing: where the scan would run and why.
	Routing ScopeCheckRouting `json:"routing"`
}

// CheckScope handles POST /api/v1/scope/check
// @Summary      Dry run of the active-probe gate
// @Description  For each target and inventory asset, what a scan by the caller would do now, at the given tier or the tier of scanner_name (default safe active): allowed with what authorizes it, or refused with a code, the caller's own rule that refused it and the fixes the caller may take. Runs the act scope, the target validator, exclusions, ownership and scope authority, the platform guardrails, zones and the proof requirement; dispatches, logs and audits nothing. An asset is checked by its name; one outside the caller's data scope, or not the organization's, answers out_of_data_scope with its id only. At most 200 targets and assets together.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      CheckScopeRequest  true  "Targets"
// @Success      200   {object}  CheckScopeResponse
// @Failure      400   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/check [post]
func (h *ScopeHandler) CheckScope(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	var req CheckScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	if n := len(req.Targets) + len(req.AssetIDs); n == 0 || n > scansvc.MaxDryRunTargets {
		apierror.BadRequest(fmt.Sprintf("send 1 to %d targets and asset_ids together", scansvc.MaxDryRunTargets)).WriteJSON(w)
		return
	}
	assetIDs := make([]shared.ID, 0, len(req.AssetIDs))
	for _, raw := range req.AssetIDs {
		id, err := shared.IDFromString(raw)
		if err != nil {
			apierror.BadRequest("asset_ids must be UUIDs").WriteJSON(w)
			return
		}
		assetIDs = append(assetIDs, id)
	}
	if h.dryRun == nil || h.coverage == nil {
		apierror.InternalServerError("the scope check is not available").WriteJSON(w)
		return
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.Unauthorized("Invalid tenant ID").WriteJSON(w)
		return
	}
	tier := 1
	switch {
	case req.Tier != nil:
		tier = *req.Tier
	case req.ScannerName != "":
		tier = int(scansvc.ProbeTier(req.ScannerName))
	}
	var pinnedZone *shared.ID
	if req.ScanZoneID != "" {
		zid, err := shared.IDFromString(req.ScanZoneID)
		if err != nil {
			apierror.BadRequest("scan_zone_id must be a UUID").WriteJSON(w)
			return
		}
		pinnedZone = &zid
	}
	// A caller who may read scope but not start scans gets the scope
	// decision alone: no zone routing, so nothing is resolved for them and
	// no answer tells whether a name resolves. Fail closed: only a caller
	// who holds a scan permission gets the routed answer.
	scopeOnly := !scanCaller(ctx)
	if ctx, err = h.withoutUnknownPrograms(ctx, tid); err != nil {
		h.handleServiceError(w, "Scope check", err)
		return
	}
	outcome, err := h.dryRun.DryRun(ctx, scansvc.DryRunInput{TenantID: tid, Targets: req.Targets, AssetIDs: assetIDs,
		SensorPreference: req.SensorPreference, Tier: tier, Tool: req.ScannerName, ZoneID: pinnedZone, ScopeOnly: scopeOnly})
	if err != nil {
		h.handleServiceError(w, "Scope check", err)
		return
	}
	results := outcome.Results
	explain, err := h.service.NewExplainer(ctx, tenantID)
	if err != nil {
		h.logger.Error("scope check: explain", "error", logger.SanitizeError(err))
		apierror.InternalServerError("the scope check failed").WriteJSON(w)
		return
	}
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		h.handleServiceError(w, "Scope check", err)
		return
	}
	explain.HidePrograms(hidden)
	var allowed []string
	for _, res := range results {
		if res.Allowed {
			allowed = append(allowed, res.Target)
		}
	}
	cover := map[string]scopeauth.Via{}
	if len(allowed) > 0 {
		if cover, err = h.coverage.CoverOf(ctx, tid, allowed); err != nil {
			h.logger.Error("scope check: coverage", "error", logger.SanitizeError(err))
			apierror.InternalServerError("the scope check failed").WriteJSON(w)
			return
		}
	}
	has := func(p string) bool { return middleware.HasPermission(ctx, p) }
	out := CheckScopeResponse{Results: make([]ScopeCheckResult, 0, len(results)), Tier: tier, Routing: ScopeCheckRouting{
		Preference: outcome.Routing.Preference, RunsOn: outcome.Routing.RunsOn, Reason: outcome.Routing.Reason}}
	if outcome.Routing.SensorID != "" {
		out.Routing.Sensor = &ScopeCheckSensor{ID: outcome.Routing.SensorID, Name: outcome.Routing.SensorName}
	}
	for _, res := range results {
		item := ScopeCheckResult{Target: res.Target, AssetID: res.AssetID, Allowed: res.Allowed}
		if res.Allowed {
			if v, ok := cover[res.Target]; ok && explain.Hidden(v.ID) {
				// Covered by an entry the caller's list does not show.
				item.Via = &ScopeCheckVia{Kind: v.Kind}
			} else if ok {
				item.Via = &ScopeCheckVia{Kind: v.Kind, ID: v.ID, Pattern: v.Pattern, Proof: v.Proof}
			} else {
				item.Via = uncoveredVia(res.Target)
			}
			if res.ZoneID != "" {
				item.Zone = &ScopeCheckZone{ID: res.ZoneID, Name: res.ZoneName}
			}
			out.Results = append(out.Results, item)
			continue
		}
		code := res.Code
		var rule *scopedom.RuleRef
		switch code {
		case scopedom.RefusalNoEntry:
			code, rule = explain.Uncovered(res.Target)
		case scopedom.RefusalExcluded:
			if rule = res.Rule; rule == nil {
				rule = explain.Exclusion(res.Target)
			}
		case scopedom.RefusalDenyList:
			rule = &scopedom.RuleRef{Kind: scopedom.RulePlatformPolicy}
		case scopedom.RefusalTierExceeds:
			rule = explain.Ceiling(res.Target)
		}
		ref := scopedom.NewRefusal(res.Target, code, rule, explain.OneOffDays()).WithSensor(res.SensorID)
		if code == scopedom.RefusalTierExceeds {
			ref = scopedom.NewTierRefusal(res.Target, rule, scopedom.Tier(min(max(tier, 0), int(scopedom.TierIntrusive))), explain.OneOffDays())
		}
		if ref.Message == "" || (code == scopedom.RefusalProofRequired && res.Reason != "") {
			// The dry run says why this proof is needed (platform sensors
			// only, or no sensor of the organization can take the job).
			ref.Message = res.Reason
		}
		item.Code, item.Message, item.Rule = ref.Code, ref.Message, ref.Rule
		item.Fixes = scopedom.FilterFixes(ref.Fixes, has)
		out.Results = append(out.Results, item)
	}
	lower, err := h.lowerTiers(ctx, tid, req, tier, out.Results, scopeOnly)
	if err != nil {
		h.handleServiceError(w, "Scope check", err)
		return
	}
	for i := range out.Results {
		item := &out.Results[i]
		if item.Allowed {
			continue
		}
		in := scopedom.RemedyInput{Code: item.Code, Fixes: item.Fixes, Preference: outcome.Routing.Preference,
			TenantSensor: outcome.Routing.TenantSensor}
		if lt, ok := lower[item.Target]; ok && item.AssetID == "" {
			in.LowerTier = &lt
		}
		item.Remedies = scopedom.RankRemedies(in)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// uncoveredVia says why a target no entry covers was let through: private
// and internal names go by their scan zone; a public name or address is
// Not decided. Anything else (an identifier) gets no reason.
func uncoveredVia(target string) *ScopeCheckVia {
	switch {
	case scopedom.InternalName(target):
		return &ScopeCheckVia{Kind: scopeViaInternal}
	case scopedom.NeedsAuthority(target):
		return &ScopeCheckVia{Kind: "undecided"}
	}
	return nil
}

// scanCaller reports whether the caller may create or start scans: only
// then does the scope check route targets over scan zones (which resolves
// names). Anyone else reads the scope decision alone.
func scanCaller(ctx context.Context) bool {
	return middleware.HasPermission(ctx, permission.ScansWrite.String()) ||
		middleware.HasPermission(ctx, permission.ScansExecute.String())
}

// lowerTiers finds, for the typed targets refused only for their probe tier,
// the highest lower tier at which the same gate lets them through: the
// scan's intensity could be lowered to that. Only when the client asked at
// an explicit tier (a workflow's intensity; a single scanner's tier is the
// scanner's own and cannot be lowered). The same dry run, for the same
// caller and tenant: it tells nothing a check at that tier would not.
func (h *ScopeHandler) lowerTiers(ctx context.Context, tenantID shared.ID, req CheckScopeRequest, tier int,
	results []ScopeCheckResult, scopeOnly bool,
) (map[string]int, error) {
	found := map[string]int{}
	if req.Tier == nil || tier <= int(scopedom.TierPassive) {
		return found, nil
	}
	var pending []string
	for _, r := range results {
		if !r.Allowed && r.AssetID == "" && scopedom.TierSensitive(r.Code) {
			pending = append(pending, r.Target)
		}
	}
	for lt := tier - 1; lt >= int(scopedom.TierPassive) && len(pending) > 0; lt-- {
		outcome, err := h.dryRun.DryRun(ctx, scansvc.DryRunInput{TenantID: tenantID, Targets: pending,
			SensorPreference: req.SensorPreference, Tier: lt, Tool: req.ScannerName, ScopeOnly: scopeOnly})
		if err != nil {
			return nil, err
		}
		allowed := make(map[string]bool, len(outcome.Results))
		for _, res := range outcome.Results {
			if res.Allowed {
				allowed[res.Target] = true
			}
		}
		left := pending[:0:0]
		for _, t := range pending {
			if allowed[t] {
				found[t] = lt
				continue
			}
			left = append(left, t)
		}
		pending = left
	}
	return found, nil
}

// BulkDeleteTargets handles POST /api/v1/scope/targets/bulk/delete
// @Summary      Bulk delete scope targets
// @Description  Delete multiple scope targets in a single operation
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      BulkDeleteTargetsRequest  true  "Target IDs to delete"
// @Success      200   {object}  ScopeBulkOperationResponse
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/bulk/delete [post]
func (h *ScopeHandler) BulkDeleteTargets(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	var req BulkDeleteTargetsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	result := h.bulkDeleteItems(r.Context(), req.TargetIDs, tenantID, func(ctx context.Context, id, tid string) error {
		before, err := h.listedTarget(r, tid, id)
		if err != nil {
			return err
		}
		if err := h.service.DeleteTarget(ctx, id, tid); err != nil {
			return err
		}
		h.auditTarget(r, audit.ActionScopeTargetDeleted, id, before, nil)
		return nil
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// BulkDeleteExclusions handles POST /api/v1/scope/exclusions/bulk/delete
// @Summary      Bulk delete scope exclusions
// @Description  Delete multiple scope exclusions in a single operation
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      BulkDeleteExclusionsRequest  true  "Exclusion IDs to delete"
// @Success      200   {object}  ScopeBulkOperationResponse
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/exclusions/bulk/delete [post]
func (h *ScopeHandler) BulkDeleteExclusions(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())

	var req BulkDeleteExclusionsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}

	result := h.bulkDeleteItems(r.Context(), req.ExclusionIDs, tenantID, func(ctx context.Context, id, tid string) error {
		before, err := h.service.GetExclusion(ctx, tid, id)
		if err != nil {
			return err
		}
		if err := h.service.DeleteExclusion(ctx, id, tid, exclusionReviewer(r)); err != nil {
			return err
		}
		h.auditExclusion(r, audit.ActionScopeExclusionDeleted, id, before, nil)
		return nil
	})

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// bulkDeleteItems is a helper for bulk delete operations.
func (h *ScopeHandler) bulkDeleteItems(
	ctx context.Context,
	ids []string,
	tenantID string,
	deleteFn func(ctx context.Context, id, tenantID string) error,
) ScopeBulkOperationResponse {
	var failedIDs []string
	errs := make(map[string]string)
	affected := 0

	for _, id := range ids {
		if err := deleteFn(ctx, id, tenantID); err != nil {
			failedIDs = append(failedIDs, id)
			errs[id] = err.Error()
			if errors.Is(err, scope.ErrEntryNeedsFullAccess) {
				errs[id] = scope.ErrEntryNeedsFullAccess.Message
			}
			if errors.Is(err, scopedom.ErrEntryChanged) {
				errs[id] = scopedom.ErrEntryChanged.Message
			}
		} else {
			affected++
		}
	}

	return ScopeBulkOperationResponse{
		Success:       len(failedIDs) == 0,
		AffectedCount: affected,
		FailedIDs:     failedIDs,
		Errors:        errs,
	}
}
