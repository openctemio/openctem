package handler

// Console > Scanning > Scan approval and Organization > Security: the
// platform policy for scan approval (RFC-073 §5): let the organization
// choose, or set the least mode (on or strict). "off" from an older client
// reads as "the organization chooses". Reads: any
// platform administrator. Changes: super_admin (route) with a fresh
// authenticator code and a reason (here); the service audits (critical) and
// notifies.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const (
	stepUpPurposeScanPolicy = "scan approval policy change"
	stepUpPurposeProof      = "platform sensor proof change"
)

// AdminScanPolicyHandler serves the scan approval policy in the console.
type AdminScanPolicyHandler struct {
	svc    *scanpolicy.Service
	stepUp StepUpVerifier
	logger *logger.Logger
}

// NewAdminScanPolicyHandler creates the handler.
func NewAdminScanPolicyHandler(svc *scanpolicy.Service, stepUp StepUpVerifier, log *logger.Logger) *AdminScanPolicyHandler {
	return &AdminScanPolicyHandler{svc: svc, stepUp: stepUp, logger: log.With("handler", "admin_scan_policy")}
}

// ScanPolicyDefaultResponse is the platform default.
type ScanPolicyDefaultResponse struct {
	// Policy: tenant_controlled (default), or the least mode: on or strict.
	Policy string `json:"policy" enums:"tenant_controlled,on,strict"`
	// Version to send back on PUT (0: nothing stored, the default applies).
	Version int `json:"version"`
}

// ScanPolicyOrganizationResponse is one organization's policy.
type ScanPolicyOrganizationResponse struct {
	// Override: the organization's own policy, null when it follows the
	// platform default.
	Override *string `json:"override"`
	// Policy: the policy in force; Source: platform_default or
	// organization_override.
	Policy          string `json:"policy" enums:"tenant_controlled,on,strict"`
	Source          string `json:"source" enums:"platform_default,organization_override"`
	PlatformDefault string `json:"platform_default" enums:"tenant_controlled,on,strict"`
	// EffectiveMode: the organization's scan approval in force (its
	// owner's choice under the policy): off, on or strict.
	EffectiveMode string `json:"effective_mode" enums:"off,on,strict"`
	// ChoiceAppliesAt, while the owner's choice waits because the platform used
	// to keep scan approval off: when it applies.
	ChoiceAppliesAt *time.Time `json:"choice_applies_at,omitempty"`
}

// UpdateScanPolicyDefaultRequest changes the platform default.
type UpdateScanPolicyDefaultRequest struct {
	Policy   string `json:"policy"`
	Version  int    `json:"version"`
	Reason   string `json:"reason"`
	TOTPCode string `json:"totp_code"`
}

// UpdateScanPolicyOrganizationRequest sets or clears an override.
type UpdateScanPolicyOrganizationRequest struct {
	// Policy: tenant_controlled, on, strict, or null to follow the platform
	// default.
	Policy   *string `json:"policy"`
	Reason   string  `json:"reason"`
	TOTPCode string  `json:"totp_code"`
}

// GetDefault returns the platform default.
// @Summary      Scan approval policy (platform default)
// @Description  Scan approval for organizations without an override: tenant_controlled (default: the organization's owner chooses), or the least mode, on or strict. A stricter choice of the owner always applies. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  ScanPolicyDefaultResponse
// @Router       /admin/settings/scan-approval-policy [get]
func (h *AdminScanPolicyHandler) GetDefault(w http.ResponseWriter, r *http.Request) {
	p, v, err := h.svc.Default(r.Context())
	if err != nil {
		h.logger.Error("read scan approval policy", "error", logger.SanitizeError(err))
		apierror.InternalServerError("could not read the policy").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, ScanPolicyDefaultResponse{Policy: string(p), Version: v})
}

// UpdateDefault changes the platform default.
// @Summary      Change the scan approval policy (platform default)
// @Description  Super admin with a fresh authenticator code and a reason. The policy is the least mode: it never lowers what an organization's owner chose. off is accepted from older clients and stored as tenant_controlled. Audited (critical); the other administrators are emailed.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateScanPolicyDefaultRequest  true  "Policy"
// @Success      200  {object}  ScanPolicyDefaultResponse
// @Router       /admin/settings/scan-approval-policy [put]
func (h *AdminScanPolicyHandler) UpdateDefault(w http.ResponseWriter, r *http.Request) {
	var req UpdateScanPolicyDefaultRequest
	actor, ok := h.decodeAndStepUp(w, r, stepUpPurposeScanPolicy, &req, func() (string, string) { return req.Reason, req.TOTPCode })
	if !ok {
		return
	}
	p, err := scangov.ParsePlatformPolicy(req.Policy)
	if err != nil {
		apierror.BadRequest("policy must be tenant_controlled, on or strict").WriteJSON(w)
		return
	}
	v, err := h.svc.UpdateDefault(r.Context(), p, req.Version, h.change(r, actor, req.Reason))
	if err != nil {
		h.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ScanPolicyDefaultResponse{Policy: string(p), Version: v})
}

// GetOrganization returns one organization's policy.
// @Summary      Scan approval policy of an organization
// @Description  The organization's override (null: the platform default), the policy in force and the organization's scan approval mode in force. Any administrator.
// @Tags         Admin Organizations
// @Produce      json
// @Param        tenantId  path  string  true  "Organization ID"
// @Success      200  {object}  ScanPolicyOrganizationResponse
// @Router       /admin/tenants/{tenantId}/scan-approval-policy [get]
func (h *AdminScanPolicyHandler) GetOrganization(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenantID(w, r)
	if !ok {
		return
	}
	h.writeOrganization(w, r, tid)
}

// UpdateOrganization sets or clears an organization's override.
// @Summary      Change the scan approval policy of an organization
// @Description  Super admin with a fresh authenticator code and a reason. policy null follows the platform default. Audited (critical); the other administrators are emailed and the organization's administrators told.
// @Tags         Admin Organizations
// @Accept       json
// @Produce      json
// @Param        tenantId  path  string                                true  "Organization ID"
// @Param        request   body  UpdateScanPolicyOrganizationRequest  true  "Policy"
// @Success      200  {object}  ScanPolicyOrganizationResponse
// @Router       /admin/tenants/{tenantId}/scan-approval-policy [put]
func (h *AdminScanPolicyHandler) UpdateOrganization(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenantID(w, r)
	if !ok {
		return
	}
	var req UpdateScanPolicyOrganizationRequest
	actor, ok := h.decodeAndStepUp(w, r, stepUpPurposeScanPolicy, &req, func() (string, string) { return req.Reason, req.TOTPCode })
	if !ok {
		return
	}
	var pol *scangov.PlatformPolicy
	if req.Policy != nil {
		p, err := scangov.ParsePlatformPolicy(*req.Policy)
		if err != nil {
			apierror.BadRequest("policy must be tenant_controlled, on, strict or null").WriteJSON(w)
			return
		}
		pol = &p
	}
	if err := h.svc.UpdateOverride(r.Context(), tid, pol, h.change(r, actor, req.Reason)); err != nil {
		h.writeErr(w, err)
		return
	}
	h.writeOrganization(w, r, tid)
}

func (h *AdminScanPolicyHandler) tenantID(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, middleware.AdminTenantParam))
	if err != nil {
		apierror.NotFound("Organization").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func (h *AdminScanPolicyHandler) writeOrganization(w http.ResponseWriter, r *http.Request, tid shared.ID) {
	def, _, err := h.svc.Default(r.Context())
	if err != nil {
		h.logger.Error("read scan approval policy", "error", logger.SanitizeError(err))
		apierror.InternalServerError("could not read the policy").WriteJSON(w)
		return
	}
	override, err := h.svc.Override(r.Context(), tid)
	if err != nil {
		h.writeErr(w, err)
		return
	}
	pol, src, err := h.svc.Policy(r.Context(), tid)
	if err != nil {
		h.writeErr(w, err)
		return
	}
	mode, _, _, err := h.svc.EffectiveMode(r.Context(), tid)
	if err != nil {
		h.writeErr(w, err)
		return
	}
	held, err := h.svc.HeldUntil(r.Context(), tid)
	if err != nil {
		h.writeErr(w, err)
		return
	}
	resp := ScanPolicyOrganizationResponse{ChoiceAppliesAt: held, Policy: string(pol), Source: src, PlatformDefault: string(def), EffectiveMode: string(mode)}
	if override != nil {
		s := string(*override)
		resp.Override = &s
	}
	writeJSON(w, http.StatusOK, resp)
}

// decodeAndStepUp reads the body and checks the administrator, the reason
// and a fresh authenticator code. It answers the request when it fails.
func (h *AdminScanPolicyHandler) decodeAndStepUp(w http.ResponseWriter, r *http.Request, purpose string, dst any, fields func() (string, string)) (*admin.AdminUser, bool) {
	actor := middleware.GetAdminUser(r.Context())
	if actor == nil {
		apierror.Unauthorized("administrator session required").WriteJSON(w)
		return nil, false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(dst); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return nil, false
	}
	reason, code := fields()
	if !h.stepUpChange(w, r, actor, purpose, reason, code) {
		return nil, false
	}
	return actor, true
}

// stepUpChange checks the reason and spends the fresh authenticator code of
// a change; it writes the refusal and returns false when either fails.
func (h *AdminScanPolicyHandler) stepUpChange(w http.ResponseWriter, r *http.Request, actor *admin.AdminUser, purpose, reason, code string) bool {
	if strings.TrimSpace(reason) == "" || len(reason) > 1000 {
		apierror.BadRequest("a reason (at most 1000 characters) is required").WriteJSON(w)
		return false
	}
	if !confirmAdminStepUp(w, r, h.stepUp, code, purpose, h.logger) {
		return false
	}
	return true
}

func (h *AdminScanPolicyHandler) change(r *http.Request, actor *admin.AdminUser, reason string) scanpolicy.Change {
	return scanpolicy.Change{Actor: actor, Reason: reason, IP: middleware.ClientIP(r), UserAgent: r.UserAgent()}
}

func (h *AdminScanPolicyHandler) writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scanpolicy.ErrVersionConflict):
		apierror.Conflict("The setting was changed by someone else; reload and try again").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Organization").WriteJSON(w)
	case writeNotRecorded(w, err):
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	default:
		h.logger.Error("scan approval policy", "error", logger.SanitizeError(err))
		apierror.InternalServerError("could not save the policy").WriteJSON(w)
	}
}

// PlatformSensorProofResponse is the verified-domain requirement for
// platform sensors.
type PlatformSensorProofResponse struct {
	// Required: platform sensors scan only targets at or under a verified
	// domain of the organization, and intrusive probes need one on any
	// sensor.
	Required bool `json:"required"`
	// Default is the value while nothing is stored: true on a hosted
	// service (MANAGED_SERVICE), false otherwise.
	Default bool `json:"default"`
	// Version to send back on PUT (0: nothing stored, the default applies).
	Version int `json:"version"`
}

// UpdatePlatformSensorProofRequest changes the requirement.
type UpdatePlatformSensorProofRequest struct {
	Required *bool  `json:"required"`
	Version  int    `json:"version"`
	Reason   string `json:"reason"`
	TOTPCode string `json:"totp_code"`
}

// GetProof returns the requirement.
// @Summary      Verified domain before platform sensors scan
// @Description  Whether platform sensors scan only targets at or under a verified domain of the organization (and intrusive probes need one on any sensor). Until a value is stored the deployment default applies: off on a self-hosted install (the organization's scope entry is the authorization), on when MANAGED_SERVICE is set. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  PlatformSensorProofResponse
// @Router       /admin/settings/platform-sensor-proof [get]
func (h *AdminScanPolicyHandler) GetProof(w http.ResponseWriter, r *http.Request) {
	v, ver, err := h.svc.ProofSetting(r.Context())
	if err != nil {
		h.logger.Error("read platform sensor proof setting", "error", logger.SanitizeError(err))
		apierror.InternalServerError("could not read the setting").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, PlatformSensorProofResponse{Required: v, Default: h.svc.ProofDefault(), Version: ver})
}

// UpdateProof changes the requirement.
// @Summary      Change the verified domain requirement for platform sensors
// @Description  Super admin with a fresh authenticator code and a reason. Turning it off never turns scope off: scope entries, exclusions, the deny list, scan zones for private addresses and tier ceilings stay. Audited (critical); the other administrators are emailed.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdatePlatformSensorProofRequest  true  "Setting"
// @Success      200  {object}  PlatformSensorProofResponse
// @Router       /admin/settings/platform-sensor-proof [put]
func (h *AdminScanPolicyHandler) UpdateProof(w http.ResponseWriter, r *http.Request) {
	var req UpdatePlatformSensorProofRequest
	actor, ok := h.decodeAndStepUp(w, r, stepUpPurposeProof, &req, func() (string, string) { return req.Reason, req.TOTPCode })
	if !ok {
		return
	}
	if req.Required == nil {
		apierror.BadRequest("required must be true or false").WriteJSON(w)
		return
	}
	v, err := h.svc.UpdateProof(r.Context(), *req.Required, req.Version, h.change(r, actor, req.Reason))
	if err != nil {
		h.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, PlatformSensorProofResponse{Required: *req.Required, Default: h.svc.ProofDefault(), Version: v})
}
