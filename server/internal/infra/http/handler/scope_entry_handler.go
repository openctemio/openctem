package handler

// Approving scope entries and the organization's scope settings (RFC-054
// §6.1, §6.3).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/attribution"
	"github.com/openctemio/openctem/server/pkg/domain/notification"

	"github.com/go-chi/chi/v5"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ScopeSettingsStore reads and writes the organization's scope settings
// (*tenant.TenantService).
type ScopeSettingsStore interface {
	GetScopeSettings(ctx context.Context, tenantID string) (*tenant.ScopeSettings, error)
	UpdateScopeSettings(ctx context.Context, tenantID string, ss tenant.ScopeSettings, actx auditapp.AuditContext) (*tenant.ScopeSettings, error)
	UpdateIntrusiveScopeSettings(ctx context.Context, tenantID string, in tenant.IntrusiveScopeSettings, reason string, actx auditapp.AuditContext) (*tenant.ScopeSettings, error)
}

// SetSettingsStore wires GET/PUT /scope/settings.
func (h *ScopeHandler) SetSettingsStore(s ScopeSettingsStore) { h.settings = s }

// ScopeProofPolicy is the platform's proof requirement (*scanpolicy.Service).
type ScopeProofPolicy interface {
	PlatformProofRequired(ctx context.Context) bool
}

// SetProofPolicy shows the platform's proof requirement in the settings
// (read-only; RFC-054 §8.1).
func (h *ScopeHandler) SetProofPolicy(p ScopeProofPolicy) { h.proofPolicy = p }

// ApproveTarget handles POST /api/v1/scope/targets/{id}/approve
// @Summary      Approve scope entry
// @Description  Record your approval of a pending scope entry. Needs attack_surface:scope:approve and a recent re-authentication (403 STEP_UP_REQUIRED). The requester cannot approve, and nobody approves twice; once the entry has its required approvals it is active. Audited; the administrators are notified when it takes effect.
// @Tags         Scope
// @Produce      json
// @Param        id   path      string  true  "Target ID"
// @Success      200  {object}  ScopeTargetResponse
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id}/approve [post]
func (h *ScopeHandler) ApproveTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())
	before, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}
	target, effective, err := h.service.ApproveTarget(r.Context(), targetID, tenantID, scopeActor(r))
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetApproved, targetID, before, target)
	if effective {
		// The sensor first: scans that wait for this entry start with it.
		h.sensorApproved(r, target)
	}
	out := h.targetOut(r, target)
	if effective {
		h.discover(tenantID, target)
		out = h.joinedOut(r, target)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// RejectTarget handles POST /api/v1/scope/targets/{id}/reject
// @Summary      Reject scope entry
// @Description  Decline a pending scope entry; it never takes effect. Needs attack_surface:scope:approve. Audited.
// @Tags         Scope
// @Produce      json
// @Param        id   path      string  true  "Target ID"
// @Success      200  {object}  ScopeTargetResponse
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id}/reject [post]
func (h *ScopeHandler) RejectTarget(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	tenantID := middleware.MustGetTenantID(r.Context())
	before, ok := h.targetBefore(w, r, tenantID, targetID)
	if !ok {
		return
	}
	target, err := h.service.RejectTarget(r.Context(), targetID, tenantID, scopeActor(r))
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return
	}
	h.auditTarget(r, audit.ActionScopeTargetRejected, targetID, before, target)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.targetOut(r, target))
}

// ScopeSettingsResponse is the organization's scope settings (RFC-054 §6.3).
type ScopeSettingsResponse struct {
	// ChangeAccess is whether the caller's data scope lets them change the
	// settings, permissions aside: all, or none (it needs access to all
	// assets). Read-only.
	ChangeAccess       string `json:"change_access" enums:"all,none"`
	AutoJoinDiscovered bool   `json:"auto_join_discovered"`
	// ConfirmAddsToScope: a person confirming an asset as the
	// organization's also adds its exact scope entry (default true). Never
	// in effect while scan approval is Strict.
	ConfirmAddsToScope bool `json:"confirm_adds_to_scope"`
	// ReviewBeforeInventory: discovered names outside every permanent entry
	// wait for review outside the inventory (default false: they join the
	// inventory as discovered, passive only).
	ReviewBeforeInventory bool `json:"review_before_inventory"`
	// UnclassifiedScans is the setting: what active scans may do to an
	// asset no scope entry covers and nobody excluded or rejected: off (passive only), low_impact (default) or full. The platform
	// guardrails apply in every mode.
	UnclassifiedScans string `json:"unclassified_scans" enums:"off,low_impact,full"`
	// UnclassifiedScansEffective is the mode in force: off under the
	// Strict scan approval mode, else the setting (read-only).
	UnclassifiedScansEffective string `json:"unclassified_scans_effective" enums:"off,low_impact,full"`
	// NotDecidedScans is what active scans really do to a Not decided asset,
	// by the kind of sensor that runs the job (read-only).
	NotDecidedScans *NotDecidedScansView `json:"not_decided_scans,omitempty"`
	// AddressAutoAdd is the setting for addresses in-scope names resolve
	// to: auto_strong (default: added automatically when the organization's
	// own network holds them, through the approval policy), ask or never.
	AddressAutoAdd string `json:"address_auto_add" enums:"auto_strong,ask,never"`
	// AddressAutoAddEffective is the mode in force: ask instead of
	// auto_strong under the Strict scan approval mode (read-only).
	AddressAutoAddEffective string `json:"address_auto_add_effective" enums:"auto_strong,ask,never"`
	// AutoCoverage is the organization's choice for automatic coverage:
	// true, false, or null for the default (on unless Strict).
	AutoCoverage *bool `json:"auto_coverage"`
	// AutoCoverageEffective: automatic coverage runs now (read-only).
	AutoCoverageEffective bool `json:"auto_coverage_effective"`
	// InfoCoverage: the info pass of continuous coverage (vuln.templates at
	// severity info, on a slower cadence) runs. Default true.
	InfoCoverage bool `json:"info_coverage"`
	// InfoCoverageDays is the interval of the info pass, 7..90 (default 30).
	InfoCoverageDays int `json:"info_coverage_days"`
	// PathDiscovery: path discovery of web services runs (default true):
	// candidate paths derived from the organization's own inventory, GET
	// and HEAD only, at most one run per origin per 30 days.
	PathDiscovery bool `json:"path_discovery"`
	// CIScopeRequiresProof: a CI trust's new repository entries wait
	// inactive for a verified pipeline run under them (opt-in, default off).
	CIScopeRequiresProof bool `json:"ci_scope_requires_proof"`
	// HoldProviderEntries: scope entries on a provider's shared addresses
	// authorize no active check until a person answers them on the Scope
	// page (default on).
	HoldProviderEntries bool `json:"hold_provider_entries"`
	// OneOffTargets: admins, admins_and_requests or disabled.
	OneOffTargets string `json:"one_off_targets"`
	OneOffMaxDays int    `json:"one_off_max_days"`
	// WideningApprovals: null is the default min(1, admins-1).
	WideningApprovals *int   `json:"widening_approvals"`
	DefaultMaxTier    string `json:"default_max_tier"`
	// MaxRangePrefix is the widest address range one scan target may name,
	// as an IPv4 prefix length (16 = a /16, the default; down to 8 = a /8 when
	// the organization opts in; IPv6 gets the same address count).
	MaxRangePrefix int `json:"max_range_prefix"`
	// Read-only: the approvals a widening needs now, and the administrators
	// that count.
	EffectiveWideningApprovals int `json:"effective_widening_approvals"`
	AdminCount                 int `json:"admin_count"`
	// ActiveProof is the platform's setting: platform_sensors (platform
	// sensors and intrusive probes need a verified domain) or off.
	// Read-only; no tenant setting changes it.
	ActiveProof string `json:"active_proof" enums:"off,platform_sensors"`
	// T2MaxDuration is the longest an intrusive (t2) entry may last: 7d,
	// 30d, 90d, 365d or permanent. Owner-only (PUT /scope/settings/intrusive).
	T2MaxDuration string `json:"t2_max_duration" enums:"7d,30d,90d,365d,permanent"`
	// T2MaxDays is the most expires_in_days a t2 entry may ask for.
	T2MaxDays int `json:"t2_max_days"`
	// T2PermanentAllowed: a t2 entry may be permanent.
	T2PermanentAllowed bool `json:"t2_permanent_allowed"`
	// T2AttestationDays: how often a long t2 entry is confirmed (30..180).
	// Owner-only.
	T2AttestationDays int `json:"t2_attestation_days"`
	// ApprovalPolicy is the organization's scan approval in force and
	// whether scope entries need approval under it (read-only).
	ApprovalPolicy ScopeApprovalPolicyView `json:"approval_policy"`
}

// ScopeApprovalPolicyView is scan approval governance as the scope page
// sees it.
type ScopeApprovalPolicyView struct {
	// ScanApproval: off, on or strict.
	ScanApproval string `json:"scan_approval" enums:"off,on,strict"`
	// Source: organization (the owner's choice) or platform (forced by the
	// platform administrator).
	Source string `json:"source" enums:"organization,platform"`
	// EntriesNeedApproval: widening a scope entry needs approval (Strict
	// only; in Off and On scans are what people approve).
	EntriesNeedApproval bool `json:"entries_need_approval"`
	// TierCeilings: an entry's max_tier limits the probes its targets get
	// (Strict only; in Off and On an entry covers every tier).
	TierCeilings bool `json:"tier_ceilings"`
}

// ScopeSettingsRequest replaces the settings. There is no field that turns
// scope off.
type ScopeSettingsRequest struct {
	AutoJoinDiscovered *bool `json:"auto_join_discovered"`
	ConfirmAddsToScope *bool `json:"confirm_adds_to_scope"`
	// ReviewBeforeInventory: omitted keeps the stored value.
	ReviewBeforeInventory *bool `json:"review_before_inventory"`
	// UnclassifiedScans: off, low_impact or full; omitted keeps the stored
	// value.
	UnclassifiedScans string `json:"unclassified_scans" validate:"omitempty,oneof=off low_impact full"`
	// AddressAutoAdd: auto_strong, ask or never; omitted keeps the stored
	// value.
	AddressAutoAdd string `json:"address_auto_add" validate:"omitempty,oneof=auto_strong ask never"`
	// AutoCoverage: true or false; omitted keeps the stored choice.
	AutoCoverage *bool `json:"auto_coverage"`
	// InfoCoverage: true or false; omitted keeps the stored choice.
	InfoCoverage *bool `json:"info_coverage"`
	// InfoCoverageDays: 7..90; omitted keeps the stored value.
	InfoCoverageDays int `json:"info_coverage_days" validate:"omitempty,min=7,max=90"`
	// PathDiscovery: true or false; omitted keeps the stored choice.
	PathDiscovery *bool `json:"path_discovery"`
	// CIScopeRequiresProof: true or false; omitted keeps the stored value.
	CIScopeRequiresProof *bool `json:"ci_scope_requires_proof"`
	// HoldProviderEntries: true or false; omitted keeps the stored value.
	HoldProviderEntries *bool  `json:"hold_provider_entries"`
	OneOffTargets       string `json:"one_off_targets" validate:"omitempty,oneof=admins admins_and_requests disabled"`
	OneOffMaxDays       int    `json:"one_off_max_days" validate:"omitempty,min=1,max=30"`
	WideningApprovals   *int   `json:"widening_approvals" validate:"omitempty,min=0,max=2"`
	DefaultMaxTier      string `json:"default_max_tier" validate:"omitempty,oneof=t0 t1"`
	// MaxRangePrefix: 8 to 24; omitted (0) keeps the stored value. A value
	// below 16 (wider than a /16) is an opt-in widening: step-up (route),
	// a high-severity audit and a notice to every administrator.
	MaxRangePrefix int `json:"max_range_prefix" validate:"omitempty,min=8,max=24"`
}

// NotDecidedScansView is the Not decided mode in force per kind of sensor.
type NotDecidedScansView struct {
	// OwnSensors: the organization's own sensors, and every sensor of a
	// self-hosted install.
	OwnSensors string `json:"own_sensors" enums:"off,full"`
	// PlatformSensors: the shared sensors of the hosted service; absent
	// where they are judged like the organization's own.
	PlatformSensors string `json:"platform_sensors,omitempty" enums:"off,low_impact,full"`
}

// NotDecidedReader is the gate's own answer (*easm.ActiveGate); the mode
// depends on the placement the context carries.
type NotDecidedReader interface {
	UnclassifiedMode(ctx context.Context, tenantID shared.ID) (string, error)
	OwnershipConfirmationManaged() bool
}

// SetNotDecidedReader shows the Not decided mode per sensor kind.
func (h *ScopeHandler) SetNotDecidedReader(r NotDecidedReader) { h.notDecided = r }

func (h *ScopeHandler) notDecidedScans(ctx context.Context, tenantID string) *NotDecidedScansView {
	if h.notDecided == nil {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil
	}
	in := func(p attribution.Placement) (string, bool) {
		m, err := h.notDecided.UnclassifiedMode(attribution.WithPlacement(ctx, p), tid)
		return m, err == nil
	}
	own, ok := in(attribution.PlacementTenant)
	if !ok {
		return nil
	}
	out := &NotDecidedScansView{OwnSensors: own}
	if h.notDecided.OwnershipConfirmationManaged() {
		if out.PlatformSensors, ok = in(attribution.PlacementPlatform); !ok {
			return nil
		}
	}
	return out
}

func (h *ScopeHandler) settingsResponse(ctx context.Context, tenantID string, ss tenant.ScopeSettings) (ScopeSettingsResponse, error) {
	approvals, admins, err := h.service.EffectiveApprovals(ctx, tenantID)
	if err != nil {
		return ScopeSettingsResponse{}, err
	}
	t2Days, t2Permanent := ss.T2Max()
	mode, source := h.service.ApprovalPolicy(ctx, tenantID)
	access := scopeapp.ChangeNone
	if all, err := h.service.SeesAllAssets(ctx, tenantID); err != nil {
		h.logger.Warn("scope settings: access", "error", logger.SanitizeError(err))
	} else if all {
		access = scopeapp.ChangeAll
	}
	return ScopeSettingsResponse{
		ChangeAccess:       string(access),
		AutoJoinDiscovered: !ss.AutoJoinDisabled, ConfirmAddsToScope: !ss.ConfirmAddsToScopeDisabled,
		ReviewBeforeInventory: ss.ReviewBeforeInventory,
		AutoCoverage:          ss.AutoCoverage, AutoCoverageEffective: ss.AutoCoverageOn(mode == scangov.ModeStrict),
		InfoCoverage: ss.InfoCoverageOn(), InfoCoverageDays: ss.InfoCoverageEvery(),
		PathDiscovery:        ss.PathDiscoveryOn(),
		CIScopeRequiresProof: ss.CIScopeRequiresProof,
		HoldProviderEntries:  ss.HoldsProviderEntries(),
		UnclassifiedScans:    ss.Unclassified(), UnclassifiedScansEffective: scangov.UnclassifiedMode(mode, ss.Unclassified()),
		AddressAutoAdd: ss.AddressMode(), AddressAutoAddEffective: ss.AddressModeIn(mode.Normalized() == scangov.ModeStrict),
		OneOffTargets: ss.OneOffPolicy(), OneOffMaxDays: ss.MaxDays(),
		WideningApprovals: ss.WideningApprovals, DefaultMaxTier: ss.Tier(),
		MaxRangePrefix:             ss.RangePrefix(),
		EffectiveWideningApprovals: approvals, AdminCount: admins,
		NotDecidedScans: h.notDecidedScans(ctx, tenantID),
		ActiveProof:     h.activeProofMode(ctx),
		T2MaxDuration:   ss.T2Duration(), T2MaxDays: t2Days, T2PermanentAllowed: t2Permanent,
		T2AttestationDays: ss.AttestationDays(),
		ApprovalPolicy: ScopeApprovalPolicyView{ScanApproval: string(mode), Source: source,
			EntriesNeedApproval: scangov.ScopeEntriesNeedApproval(mode), TierCeilings: scangov.TierCeilingsEnforced(mode)},
	}, nil
}

// activeProofMode is the platform's proof requirement as the settings show
// it (off without a policy).
func (h *ScopeHandler) activeProofMode(ctx context.Context) string {
	if h.proofPolicy != nil && h.proofPolicy.PlatformProofRequired(ctx) {
		return "platform_sensors"
	}
	return "off"
}

// GetSettings handles GET /api/v1/scope/settings
// @Summary      Scope settings
// @Description  The organization's scope knobs: auto-join of discovered names, who adds one-off entries, their maximum days, the widening approval count and the default tier, with the approval count in effect now.
// @Tags         Scope
// @Produce      json
// @Success      200  {object}  ScopeSettingsResponse
// @Failure      401  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/settings [get]
func (h *ScopeHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	if h.settings == nil {
		apierror.InternalServerError("scope settings are not available").WriteJSON(w)
		return
	}
	ss, err := h.settings.GetScopeSettings(r.Context(), tenantID)
	if err != nil {
		h.logger.Error("scope settings: read", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the settings").WriteJSON(w)
		return
	}
	resp, err := h.settingsResponse(r.Context(), tenantID, *ss)
	if err != nil {
		h.logger.Error("scope settings: approvals", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the settings").WriteJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// UpdateSettings handles PUT /api/v1/scope/settings
// @Summary      Change scope settings
// @Description  Replace the organization's scope knobs. Needs attack_surface:scope:approve, access to all assets (403 SCOPE_SETTINGS_NEED_FULL_ACCESS) and a recent re-authentication (403 STEP_UP_REQUIRED). Lowering the widening approvals needs an owner (403 for an administrator). An organization with two or more administrators cannot go below one approval, and intrusive entries always need one. Turning hold_provider_entries from on to off needs the critical re-authentication (403 STEP_UP_REQUIRED), the same as keeping a provider's entries scanning. Audited; every administrator is notified.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body body ScopeSettingsRequest true "Settings"
// @Success      200  {object}  ScopeSettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/settings [put]
func (h *ScopeHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	// The settings decide for the whole organization what joins the scope by
	// itself and who must approve, so they need access to all assets.
	if all, err := h.service.SeesAllAssets(ctx, tenantID); err != nil || !all {
		if err == nil {
			err = scopeapp.ErrSettingsNeedFullAccess
		}
		h.handleServiceError(w, "Scope settings", err)
		return
	}
	if h.settings == nil {
		apierror.InternalServerError("scope settings are not available").WriteJSON(w)
		return
	}
	var req ScopeSettingsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	ss := tenant.ScopeSettings{
		AutoJoinDisabled:           req.AutoJoinDiscovered != nil && !*req.AutoJoinDiscovered,
		ConfirmAddsToScopeDisabled: req.ConfirmAddsToScope != nil && !*req.ConfirmAddsToScope,
		OneOffTargets:              req.OneOffTargets, OneOffMaxDays: req.OneOffMaxDays,
		WideningApprovals: req.WideningApprovals, DefaultMaxTier: req.DefaultMaxTier,
		UnclassifiedScans: req.UnclassifiedScans, AutoCoverage: req.AutoCoverage,
		AddressAutoAdd: req.AddressAutoAdd, MaxRangePrefix: req.MaxRangePrefix, PathDiscovery: req.PathDiscovery,
		InfoCoverage: req.InfoCoverage, InfoCoverageDays: req.InfoCoverageDays,
	}
	if req.ReviewBeforeInventory != nil {
		ss.ReviewBeforeInventory = *req.ReviewBeforeInventory
	}
	if req.CIScopeRequiresProof != nil {
		ss.CIScopeRequiresProof = *req.CIScopeRequiresProof
	}
	if req.HoldProviderEntries != nil {
		ss.HoldProviderEntries = req.HoldProviderEntries
	}
	// A client that does not know confirm_adds_to_scope,
	// review_before_inventory or unclassified_scans keeps the stored value
	// instead of resetting it.
	if req.ConfirmAddsToScope == nil || req.ReviewBeforeInventory == nil || req.UnclassifiedScans == "" || req.AutoCoverage == nil ||
		req.CIScopeRequiresProof == nil || req.HoldProviderEntries == nil || req.AddressAutoAdd == "" || req.MaxRangePrefix == 0 || req.PathDiscovery == nil || req.InfoCoverage == nil || req.InfoCoverageDays == 0 {
		before, err := h.settings.GetScopeSettings(ctx, tenantID)
		if err != nil {
			h.logger.Error("scope settings: read", "error", logger.SanitizeError(err))
			apierror.InternalServerError("failed to read the settings").WriteJSON(w)
			return
		}
		if req.ConfirmAddsToScope == nil {
			ss.ConfirmAddsToScopeDisabled = before.ConfirmAddsToScopeDisabled
		}
		if req.ReviewBeforeInventory == nil {
			ss.ReviewBeforeInventory = before.ReviewBeforeInventory
		}
		if req.UnclassifiedScans == "" {
			ss.UnclassifiedScans = before.UnclassifiedScans
		}
		if req.AutoCoverage == nil {
			ss.AutoCoverage = before.AutoCoverage
		}
		if req.InfoCoverage == nil {
			ss.InfoCoverage = before.InfoCoverage
		}
		if req.InfoCoverageDays == 0 {
			ss.InfoCoverageDays = before.InfoCoverageDays
		}
		if req.CIScopeRequiresProof == nil {
			ss.CIScopeRequiresProof = before.CIScopeRequiresProof
		}
		if req.HoldProviderEntries == nil {
			ss.HoldProviderEntries = before.HoldProviderEntries
		}
		if req.AddressAutoAdd == "" {
			ss.AddressAutoAdd = before.AddressAutoAdd
		}
		if req.MaxRangePrefix == 0 {
			ss.MaxRangePrefix = before.MaxRangePrefix
		}
		if req.PathDiscovery == nil {
			ss.PathDiscovery = before.PathDiscovery
		}

	}
	// Raising the widening approvals stays with approvers; lowering them
	// (an omitted value resets to the default, which can be lower too) is the
	// owner's alone. Compared as the setting, whatever the administrator
	// count is now, so a later change in headcount cannot hide a lowering.
	if !middleware.IsOwner(ctx) {
		before, err := h.settings.GetScopeSettings(ctx, tenantID)
		if err != nil {
			h.logger.Error("scope settings: read", "error", logger.SanitizeError(err))
			apierror.InternalServerError("failed to read the settings").WriteJSON(w)
			return
		}
		if ss.EffectiveApprovals(tenant.MaxScopeApprovals+1, false) < before.EffectiveApprovals(tenant.MaxScopeApprovals+1, false) {
			apierror.Forbidden("Lowering the widening approvals requires an organization owner").WriteJSON(w)
			return
		}
	}
	actx := auditapp.AuditContext{
		TenantID: tenantID, ActorID: middleware.GetUserID(ctx), ActorEmail: auditActorEmail(ctx),
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}
	prior, err := h.settings.GetScopeSettings(ctx, tenantID)
	if err != nil {
		h.logger.Error("scope settings: read", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the settings").WriteJSON(w)
		return
	}
	out, err := h.settings.UpdateScopeSettings(ctx, tenantID, ss, actx)
	if err != nil {
		h.handleServiceError(w, "Scope settings", err)
		return
	}
	if id, err := shared.IDFromString(tenantID); err == nil {
		if tenant.RangeWidened(*prior, *out) {
			// Opting in to wider ranges widens what one scan may sweep.
			h.service.NotifyAdminsMsg(ctx, id, "Widest scan range raised",
				fmt.Sprintf("The widest range one scan target may name was raised from /%d to /%d. Scans of a range wider than a /16 find live hosts first and need a confirmation; review it in Scoping settings.", prior.RangePrefix(), out.RangePrefix()),
				notificationdom.Msg("scope.range_raised", "from", prior.RangePrefix(), "to", out.RangePrefix()))
		} else if tenant.ProviderHoldLifted(*prior, *out) {
			// Every scope entry on a shared provider address may be scanned again.
			h.service.NotifyAdminsMsg(ctx, id, "Hold on shared provider addresses turned off",
				"The hold on scope entries that sit on a provider's shared addresses was turned off. Those entries can be scanned again without a per-provider decision; review it in Scoping settings.",
				notificationdom.Msg("scope.provider_hold_off"))
		} else {
			h.service.NotifyAdminsMsg(ctx, id, "Scope settings changed", "The organization's scope settings were changed; review them in Scoping.",
				notificationdom.Msg("scope.settings_changed"))
		}
	}
	resp, err := h.settingsResponse(ctx, tenantID, *out)
	if err != nil {
		h.logger.Error("scope settings: approvals", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the settings").WriteJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// ScopeIntrusiveSettingsRequest changes the owner-only scope settings.
type ScopeIntrusiveSettingsRequest struct {
	// T2MaxDuration: 7d, 30d, 90d, 365d or permanent.
	T2MaxDuration string `json:"t2_max_duration" validate:"required,oneof=7d 30d 90d 365d permanent"`
	// T2AttestationDays: how often a long t2 entry is confirmed, 30..180
	// (omitted: 90).
	T2AttestationDays int `json:"t2_attestation_days" validate:"omitempty,min=30,max=180"`
	// Reason is kept in the audit log.
	Reason string `json:"reason" validate:"required,max=1000"`
}

// UpdateIntrusiveSettings handles PUT /api/v1/scope/settings/intrusive
// @Summary      Change the intrusive (t2) scope settings
// @Description  The longest an intrusive (t2) scope entry may last: 7d, 30d (default), 90d, 365d or permanent. Owner only, with a recent re-authentication (403 STEP_UP_REQUIRED) and a reason. A t2 entry still needs a verified domain and an approval. Audited at high severity; every administrator is notified. PUT /scope/settings never changes it.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body body ScopeIntrusiveSettingsRequest true "Settings"
// @Success      200  {object}  ScopeSettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/settings/intrusive [put]
func (h *ScopeHandler) UpdateIntrusiveSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	if h.settings == nil {
		apierror.InternalServerError("scope settings are not available").WriteJSON(w)
		return
	}
	var req ScopeIntrusiveSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	actx := auditapp.AuditContext{
		TenantID: tenantID, ActorID: middleware.GetUserID(ctx), ActorEmail: auditActorEmail(ctx),
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}
	out, err := h.settings.UpdateIntrusiveScopeSettings(ctx, tenantID, tenant.IntrusiveScopeSettings{T2MaxDuration: req.T2MaxDuration, T2AttestationDays: req.T2AttestationDays}, req.Reason, actx)
	if err != nil {
		h.handleServiceError(w, "Scope settings", err)
		return
	}
	if id, err := shared.IDFromString(tenantID); err == nil {
		h.service.NotifyAdminsMsg(ctx, id, "Intrusive scope settings changed",
			t2DurationText(out.T2Duration(), strings.TrimSpace(req.Reason)),
			t2DurationMessage(out.T2Duration(), strings.TrimSpace(req.Reason)))
	}
	resp, err := h.settingsResponse(ctx, tenantID, *out)
	if err != nil {
		h.logger.Error("scope settings: approvals", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to read the settings").WriteJSON(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
