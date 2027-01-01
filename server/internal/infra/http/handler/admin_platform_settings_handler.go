package handler

// Platform console: the settings that moved from environment variables into
// the console (docs/rfcs/RFC-079-console-platform-settings.md): the CAPTCHA
// keys, the one-time deployment region, the default storage quota, the
// alert webhook and the platform AI provider.
//
// Any administrator reads them; secrets are never returned (set / not set,
// and who changed them when). Changes need super_admin and a confirmation
// at the route (a fresh one for the guarded settings), and the guarded ones
// a reason; the services write the admin audit rows and tell every
// administrator.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	auditsvc "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/deploymentregion"
	"github.com/openctemio/openctem/server/internal/app/feedlimits"
	"github.com/openctemio/openctem/server/internal/app/leakedsecretpolicy"
	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/internal/app/orgrelay"
	"github.com/openctemio/openctem/server/internal/app/outboundproxy"
	"github.com/openctemio/openctem/server/internal/app/platformai"
	"github.com/openctemio/openctem/server/internal/app/platformalert"
	"github.com/openctemio/openctem/server/internal/app/platformcaptcha"
	"github.com/openctemio/openctem/server/internal/app/platformchange"
	"github.com/openctemio/openctem/server/internal/app/platformmfa"
	"github.com/openctemio/openctem/server/internal/app/platformsociallogin"
	"github.com/openctemio/openctem/server/internal/app/privatedestinations"
	"github.com/openctemio/openctem/server/internal/app/scanidentity"
	"github.com/openctemio/openctem/server/internal/app/scopenames"
	"github.com/openctemio/openctem/server/internal/app/secondapprovalpolicy"
	"github.com/openctemio/openctem/server/internal/app/storagequota"
	"github.com/openctemio/openctem/server/internal/app/vulnfeedsources"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	signupdom "github.com/openctemio/openctem/server/pkg/domain/signup"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Error codes of the moved settings.
const (
	CodeSettingLockedByEnvironment apierror.Code = "SETTING_LOCKED_BY_ENVIRONMENT"
	// CodeCaptchaSecretUnchecked: the CAPTCHA service could not be asked about
	// the new secret; the same request with save_unchecked saves it.
	CodeCaptchaSecretUnchecked   apierror.Code = "CAPTCHA_SECRET_UNCHECKED"
	CodeRegionAlreadySet         apierror.Code = "REGION_ALREADY_SET"
	CodeRegionOrganizationsExist apierror.Code = "REGION_ORGANIZATIONS_EXIST"
	// CodeAlertHostNotFound and CodeAlertHostBlocked: why an alert webhook
	// address was refused. Only a platform owner can change that address.
	CodeAlertHostNotFound apierror.Code = "ALERT_HOST_NOT_FOUND"
	CodeAlertHostBlocked  apierror.Code = "ALERT_HOST_BLOCKED"
	// CodeIdPHostNotFound and CodeIdPHostBlocked: the same for the issuer of
	// the console's identity provider.
	CodeIdPHostNotFound      apierror.Code = "IDP_HOST_NOT_FOUND"
	CodeIdPHostBlocked       apierror.Code = "IDP_HOST_BLOCKED"
	CodeSettingTestFailed    apierror.Code = "SETTING_TEST_FAILED"
	CodeSettingNotConfigured apierror.Code = "SETTING_NOT_CONFIGURED"
)

// AdminDirectory resolves who last changed a setting.
type AdminDirectory interface {
	GetByID(ctx context.Context, id shared.ID) (*admin.AdminUser, error)
}

// AdminPlatformSettingsHandler serves /api/v1/admin/settings/{captcha,
// region, storage-quota, alerts, ai}. Each service may be nil (route not
// mounted).
type AdminPlatformSettingsHandler struct {
	Captcha      *platformcaptcha.Service
	Region       *deploymentregion.Service
	StorageQuota *storagequota.Service
	Alerts       *platformalert.Service
	// AlertDestinations is every way to reach the administrators.
	AlertDestinations *platformalert.Destinations
	AI                *platformai.Service
	// Organizations counts the installation's organizations (optional).
	Organizations OrganizationCounter
	// ScanIdentity is the platform layer of the scan identification markers.
	ScanIdentity *scanidentity.Service
	SocialLogin  *platformsociallogin.Service
	MFA          *platformmfa.Service
	// OrganizationSetup is whether owners set up their own sign-in. A change is
	// also written to OrganizationAudit of each organization of OrganizationIDs.
	OrganizationSetup *organizationsetup.Service
	OrganizationAudit *auditsvc.AuditService
	OrganizationIDs   OrganizationIDs
	// Signup answers the sign-up policy the social login page states the
	// impact of a provider against (optional).
	Signup     signupdom.PolicySource
	admins     AdminDirectory
	approvals  approvalGate
	logger     *logger.Logger
	EmailRelay *orgrelay.Service
	// LeakedSecretStorage is the platform default of whether imported
	// leaked secret values are kept.
	LeakedSecretStorage *leakedsecretpolicy.Service
	// SecondApproval is whether private network ranges and platform roles
	// also ask for a second platform owner.
	SecondApproval *secondapprovalpolicy.Service
	// ScopeNames is the blocked target names policy and its exceptions.
	ScopeNames *scopenames.Service
	// TenableConnector is which organization the platform's own Tenable.sc
	// connector serves. A change is written to TenableAudit (the platform's
	// log) and, through PlatformChanges, to each organization it concerns.
	TenableConnector    *bundledconnector.Service
	TenableAudit        *consolesetting.Recorder
	PlatformChanges     *platformchange.Recorder
	TenableIntegrations IntegrationsByProvider
	// PrivateDestinations are the private ranges outbound requests may reach.
	PrivateDestinations *privatedestinations.Service
	// OutboundProxy is how outbound requests leave the server.
	OutboundProxy *outboundproxy.Service
	// VulnFeedSources is where the vulnerability feed is fetched from.
	VulnFeedSources *vulnfeedsources.Service
	// FeedLimits is how old the vulnerability data may be.
	FeedLimits *feedlimits.Service
}

// OrganizationCounter counts the installation's organizations.
type OrganizationCounter interface {
	CountOrganizations(ctx context.Context) (int, error)
}

// WithApprovals wires the four-eyes gate of the platform AI destination.
func (h *AdminPlatformSettingsHandler) WithApprovals(g approvalGate) *AdminPlatformSettingsHandler {
	h.approvals = g
	return h
}

// NewAdminPlatformSettingsHandler creates the handler.
func NewAdminPlatformSettingsHandler(admins AdminDirectory, log *logger.Logger) *AdminPlatformSettingsHandler {
	return &AdminPlatformSettingsHandler{admins: admins, logger: log.With("handler", "admin_platform_settings")}
}

// SettingChange is who changed a setting and when (absent: never changed in
// the console).
type SettingChange struct {
	ChangedAt string `json:"changed_at,omitempty"`
	ChangedBy string `json:"changed_by,omitempty"`
}

func (h *AdminPlatformSettingsHandler) change(ctx context.Context, at time.Time, by *shared.ID) SettingChange {
	c := SettingChange{}
	if !at.IsZero() {
		c.ChangedAt = at.UTC().Format(time.RFC3339)
	}
	if by != nil && h.admins != nil {
		if a, err := h.admins.GetByID(ctx, *by); err == nil {
			c.ChangedBy = a.Email()
		}
	}
	return c
}

// decodeSetting reads a small JSON body, refusing unknown fields.
func decodeSetting(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeSettingUpTo(w, r, v, 8192)
}

func decodeSettingUpTo(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return false
	}
	return true
}

// writeSettingError maps the errors every moved setting shares.
func (h *AdminPlatformSettingsHandler) writeSettingError(w http.ResponseWriter, what string, err error) {
	switch {
	case errors.Is(err, platformchange.ErrNotRecorded):
		apierror.ServiceUnavailable(platformchange.ErrNotRecorded.Error()).WriteJSON(w)
	case errors.Is(err, consolesetting.ErrReasonRequired):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, platformsetting.ErrVersionConflict):
		apierror.Conflict("The " + what + " was changed by someone else; reload and try again").WriteJSON(w)
	case errors.Is(err, platformcaptcha.ErrLockedByEnvironment), errors.Is(err, deploymentregion.ErrLockedByEnvironment),
		errors.Is(err, platformai.ErrLockedByEnvironment), errors.Is(err, platformsociallogin.ErrLockedByEnvironment),
		errors.Is(err, vulnfeedsources.ErrLockedByEnvironment):
		apierror.New(http.StatusConflict, CodeSettingLockedByEnvironment, err.Error()).WriteJSON(w)
	case errors.Is(err, platformcaptcha.ErrSecretUnchecked): //errmap:ok its own code: the console then offers the deliberate save
		apierror.New(http.StatusConflict, CodeCaptchaSecretUnchecked, "The CAPTCHA service could not be reached, so the secret key was not checked. Nothing was saved.").WriteJSON(w)
	case errors.Is(err, deploymentregion.ErrAlreadySet):
		apierror.New(http.StatusConflict, CodeRegionAlreadySet, err.Error()).WriteJSON(w)
	case errors.Is(err, deploymentregion.ErrOrganizationsExist):
		apierror.New(http.StatusConflict, CodeRegionOrganizationsExist, err.Error()).WriteJSON(w)
	default:
		h.logger.Error("platform setting failed", "setting", what, "error", logger.SanitizeError(err))
		apierror.InternalServerError("could not save the " + what).WriteJSON(w)
	}
}

func requireActor(w http.ResponseWriter, r *http.Request) *admin.AdminUser {
	actor := middleware.GetAdminUser(r.Context())
	if actor == nil {
		apierror.Unauthorized("administrator session required").WriteJSON(w)
	}
	return actor
}

// ---- CAPTCHA ---------------------------------------------------------------

// CaptchaSettingsResponse is the CAPTCHA configuration without the secret.
type CaptchaSettingsResponse struct {
	SiteKey   string `json:"site_key"`
	SecretSet bool   `json:"secret_set"`
	// Source: none, console or environment.
	Source              string `json:"source"`
	LockedByEnvironment bool   `json:"locked_by_environment"`
	// EnvVar names the variable that locks the keys.
	EnvVar  string `json:"env_var"`
	Version int    `json:"version"`
	SettingChange
}

// UpdateCaptchaRequest changes the CAPTCHA keys.
type UpdateCaptchaRequest struct {
	SiteKey string `json:"site_key"`
	// Secret: omit to keep the stored one, "" to remove it.
	Secret  *string `json:"secret,omitempty"`
	Reason  string  `json:"reason"`
	Version int     `json:"version"`
	// SaveUnchecked saves a new secret although the CAPTCHA service could not
	// be asked about it. A secret the service refuses is never saved.
	SaveUnchecked bool `json:"save_unchecked,omitempty"`
}

// CaptchaVerifyRequest checks a secret key before or after saving it.
type CaptchaVerifyRequest struct {
	// Secret to check; empty checks the secret in force.
	Secret string `json:"secret,omitempty"`
}

// CaptchaVerifyResponse is the outcome of a secret check.
type CaptchaVerifyResponse struct {
	// Result: valid, invalid or unreachable.
	Result string `json:"result"`
}

func (h *AdminPlatformSettingsHandler) captchaResponse(ctx context.Context, s platformcaptcha.Settings) CaptchaSettingsResponse {
	return CaptchaSettingsResponse{SiteKey: s.SiteKey, SecretSet: s.SecretSet, Source: s.Source,
		LockedByEnvironment: s.LockedByEnvironment, EnvVar: platformcaptcha.EnvSecret, Version: s.Version,
		SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetCaptcha returns the CAPTCHA keys without the secret.
// @Summary      Get the CAPTCHA keys
// @Description  The Turnstile site key and whether a secret key is set (never the secret), where they come from and who changed them last. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  CaptchaSettingsResponse
// @Security     AdminAuth
// @Router       /admin/settings/captcha [get]
func (h *AdminPlatformSettingsHandler) GetCaptcha(w http.ResponseWriter, r *http.Request) {
	s, err := h.Captcha.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "CAPTCHA keys", err)
		return
	}
	writeJSON(w, http.StatusOK, h.captchaResponse(r.Context(), s))
}

// UpdateCaptcha changes the CAPTCHA keys.
// @Summary      Change the CAPTCHA keys
// @Description  Super admin with a fresh confirmation and a reason. Both keys are set or removed together; the secret is encrypted at rest and never returned. A new secret is checked with the CAPTCHA service first: refused when the service does not know it (400), and when the service cannot be reached (409 CAPTCHA_SECRET_UNCHECKED) unless save_unchecked is set. Refused (409 SETTING_LOCKED_BY_ENVIRONMENT) while CAPTCHA_TURNSTILE_SECRET is set on the server. Applies without a restart; audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateCaptchaRequest  true  "Keys"
// @Success      200  {object}  CaptchaSettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/captcha [put]
func (h *AdminPlatformSettingsHandler) UpdateCaptcha(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateCaptchaRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.Captcha.Update(r.Context(), actor, platformcaptcha.Input{SiteKey: req.SiteKey, Secret: req.Secret, Reason: req.Reason, SaveUnchecked: req.SaveUnchecked},
		req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "CAPTCHA keys", err)
		return
	}
	writeJSON(w, http.StatusOK, h.captchaResponse(r.Context(), s))
}

// VerifyCaptcha asks Turnstile whether it knows a secret key.
// @Summary      Check a CAPTCHA secret key
// @Description  Asks Cloudflare Turnstile (a fixed address) whether it accepts the secret key given, or the one in force. Nothing is stored or logged. Super admin.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      CaptchaVerifyRequest  true  "Secret"
// @Success      200  {object}  CaptchaVerifyResponse
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/captcha/verify [post]
func (h *AdminPlatformSettingsHandler) VerifyCaptcha(w http.ResponseWriter, r *http.Request) {
	var req CaptchaVerifyRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	res, err := h.Captcha.CheckSecret(r.Context(), req.Secret)
	if errors.Is(err, platformcaptcha.ErrNoSecret) {
		apierror.New(http.StatusConflict, CodeSettingNotConfigured, "No secret key is set; enter one to check it").WriteJSON(w)
		return
	}
	if err != nil {
		h.writeSettingError(w, "CAPTCHA keys", err)
		return
	}
	writeJSON(w, http.StatusOK, CaptchaVerifyResponse{Result: string(res)})
}

// ---- Deployment region ----------------------------------------------------------

// RegionSettingsResponse is the deployment region.
type RegionSettingsResponse struct {
	Region string `json:"region"`
	// Source: none, console or environment.
	Source              string `json:"source"`
	LockedByEnvironment bool   `json:"locked_by_environment"`
	EnvVar              string `json:"env_var"`
	// Settable: no region is set and no organization exists yet.
	Settable bool `json:"settable"`
	SettingChange
}

// SetRegionRequest sets the region once.
type SetRegionRequest struct {
	Region string `json:"region"`
	Reason string `json:"reason"`
}

func (h *AdminPlatformSettingsHandler) regionResponse(ctx context.Context, s deploymentregion.Settings) RegionSettingsResponse {
	return RegionSettingsResponse{Region: s.Region, Source: s.Source, LockedByEnvironment: s.LockedByEnvironment,
		EnvVar: deploymentregion.EnvVar, Settable: s.Settable, SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetRegion returns the deployment region.
// @Summary      Get the deployment region
// @Description  The data region new organizations are stamped with, where it comes from, and whether it can still be set (only before the first organization). Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  RegionSettingsResponse
// @Security     AdminAuth
// @Router       /admin/settings/region [get]
func (h *AdminPlatformSettingsHandler) GetRegion(w http.ResponseWriter, r *http.Request) {
	s, err := h.Region.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "deployment region", err)
		return
	}
	writeJSON(w, http.StatusOK, h.regionResponse(r.Context(), s))
}

// SetRegion sets the deployment region once.
// @Summary      Set the deployment region (once)
// @Description  Super admin with a fresh confirmation and a reason. Allowed once, and only while no organization exists (409 REGION_ORGANIZATIONS_EXIST, REGION_ALREADY_SET); refused while DEPLOYMENT_REGION is set (409 SETTING_LOCKED_BY_ENVIRONMENT). Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      SetRegionRequest  true  "Region"
// @Success      200  {object}  RegionSettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/region [put]
func (h *AdminPlatformSettingsHandler) SetRegion(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req SetRegionRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.Region.Set(r.Context(), actor, req.Region, req.Reason, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "deployment region", err)
		return
	}
	writeJSON(w, http.StatusOK, h.regionResponse(r.Context(), s))
}

// ---- Storage quota -----------------------------------------------------------

// StorageQuotaResponse is the default storage quota of organizations.
type StorageQuotaResponse struct {
	// DefaultMB is the quota of an organization without its own storage
	// limit; 0 means no quota.
	DefaultMB int64 `json:"default_mb"`
	// Source: console or environment.
	Source        string `json:"source"`
	EnvVar        string `json:"env_var"`
	EnvironmentMB int64  `json:"environment_mb"`
	MaxMB         int64  `json:"max_mb"`
	Version       int    `json:"version"`
	SettingChange
}

// UpdateStorageQuotaRequest changes the default.
type UpdateStorageQuotaRequest struct {
	DefaultMB int64 `json:"default_mb"`
	Version   int   `json:"version"`
}

func (h *AdminPlatformSettingsHandler) quotaResponse(ctx context.Context, s storagequota.Settings) StorageQuotaResponse {
	return StorageQuotaResponse{DefaultMB: s.DefaultMB, Source: s.Source, EnvVar: storagequota.EnvVar,
		EnvironmentMB: s.EnvironmentMB, MaxMB: storagequota.MaxMB, Version: s.Version,
		SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetStorageQuota returns the default storage quota.
// @Summary      Get the default storage quota
// @Description  The MiB of uploaded files an organization without its own storage limit may hold (0: no quota), and where it comes from. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  StorageQuotaResponse
// @Security     AdminAuth
// @Router       /admin/settings/storage-quota [get]
func (h *AdminPlatformSettingsHandler) GetStorageQuota(w http.ResponseWriter, r *http.Request) {
	s, err := h.StorageQuota.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "storage quota", err)
		return
	}
	writeJSON(w, http.StatusOK, h.quotaResponse(r.Context(), s))
}

// UpdateStorageQuota changes the default storage quota.
// @Summary      Change the default storage quota
// @Description  Super admin with a step-up. Applies to the next upload, without a restart; an organization's own storage limit still wins. Audited.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateStorageQuotaRequest  true  "Quota"
// @Success      200  {object}  StorageQuotaResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/storage-quota [put]
func (h *AdminPlatformSettingsHandler) UpdateStorageQuota(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateStorageQuotaRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.StorageQuota.Update(r.Context(), actor, req.DefaultMB, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "storage quota", err)
		return
	}
	writeJSON(w, http.StatusOK, h.quotaResponse(r.Context(), s))
}

// ---- Vulnerability data age limit ----------------------------------------------

// FeedFreshnessLimitsResponse is how old the platform's vulnerability data
// may be before it counts as out of date.
type FeedFreshnessLimitsResponse struct {
	// BundleHours is the limit of the vulnerability bundle and of CISA KEV,
	// which rides it.
	BundleHours int `json:"bundle_hours"`
	// EPSSHours follows from it (a day more, at least 36).
	EPSSHours int `json:"epss_hours"`
	// Source: default or console.
	Source       string `json:"source"`
	DefaultHours int    `json:"default_hours"`
	MinHours     int    `json:"min_hours"`
	MaxHours     int    `json:"max_hours"`
	Version      int    `json:"version"`
	SettingChange
}

// UpdateFeedFreshnessLimitsRequest changes the limit.
type UpdateFeedFreshnessLimitsRequest struct {
	BundleHours int    `json:"bundle_hours"`
	Version     int    `json:"version"`
	Reason      string `json:"reason"`
}

func (h *AdminPlatformSettingsHandler) feedLimitsResponse(ctx context.Context, s feedlimits.Settings) FeedFreshnessLimitsResponse {
	return FeedFreshnessLimitsResponse{BundleHours: s.BundleHours, EPSSHours: s.EPSSHours, Source: s.Source,
		DefaultHours: feedlimits.DefaultHours, MinHours: feedlimits.MinHours, MaxHours: feedlimits.MaxHours,
		Version: s.Version, SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetFeedFreshnessLimits returns how old the vulnerability data may be.
// @Summary      Get the vulnerability data age limit
// @Description  How old the vulnerability bundle (and CISA KEV, which rides it) may be before the console shows it as stale, the administrators are alerted and every user sees the banner; EPSS follows with a day more. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  FeedFreshnessLimitsResponse
// @Security     AdminAuth
// @Router       /admin/settings/feed-freshness [get]
func (h *AdminPlatformSettingsHandler) GetFeedFreshnessLimits(w http.ResponseWriter, r *http.Request) {
	s, err := h.FeedLimits.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "vulnerability data age limit", err)
		return
	}
	writeJSON(w, http.StatusOK, h.feedLimitsResponse(r.Context(), s))
}

// UpdateFeedFreshnessLimits changes how old the vulnerability data may be.
// @Summary      Change the vulnerability data age limit
// @Description  Super admin with a fresh step-up and a reason. For a site that copies releases by hand: 6 to 168 hours; a release older than 7 days is still refused. Raising it also loosens which release side data (KEV, EPSS) counts as current. Applies at the next check, without a restart. Critical audit entry; every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateFeedFreshnessLimitsRequest  true  "Limit"
// @Success      200  {object}  FeedFreshnessLimitsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/feed-freshness [put]
func (h *AdminPlatformSettingsHandler) UpdateFeedFreshnessLimits(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateFeedFreshnessLimitsRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.FeedLimits.Update(r.Context(), actor, req.BundleHours, req.Version, req.Reason, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "vulnerability data age limit", err)
		return
	}
	writeJSON(w, http.StatusOK, h.feedLimitsResponse(r.Context(), s))
}

// ---- Two-factor floor ---------------------------------------------------------

// MFAFloorResponse is the platform's two-factor floor.
type MFAFloorResponse struct {
	// Floor: none, admins or everyone. "admins" means owners, administrators
	// and members holding a privileged role.
	Floor string `json:"floor"`
	// Source: console, migration or default.
	Source string `json:"source"`
	// Default is the floor while nothing is stored.
	Default           string `json:"default"`
	EnvVar            string `json:"env_var"`
	GraceExistingDays int    `json:"grace_days_existing"`
	GraceNewDays      int    `json:"grace_days_new"`
	// EffectiveFrom is when the floor came into force; the grace period of
	// existing members counts from it.
	EffectiveFrom string `json:"effective_from,omitempty"`
	// RecommendRaise is true on an upgraded install still on the seeded
	// "none": the console recommends "admins".
	RecommendRaise bool `json:"recommend_raise"`
	Version        int  `json:"version"`
	SettingChange
}

// UpdateMFAFloorRequest changes the floor. Grace days omitted keep the
// current values.
type UpdateMFAFloorRequest struct {
	Floor             string `json:"floor"`
	GraceExistingDays *int   `json:"grace_days_existing,omitempty"`
	GraceNewDays      *int   `json:"grace_days_new,omitempty"`
	Reason            string `json:"reason"`
	Version           int    `json:"version"`
}

func (h *AdminPlatformSettingsHandler) mfaFloorResponse(ctx context.Context, s platformmfa.Settings) MFAFloorResponse {
	out := MFAFloorResponse{Floor: string(s.Floor), Source: s.Source, Default: string(s.Default), EnvVar: platformmfa.EnvVar,
		GraceExistingDays: s.GraceExistingDays, GraceNewDays: s.GraceNewDays, RecommendRaise: s.RecommendRaise,
		Version: s.Version, SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
	if !s.EffectiveFrom.IsZero() {
		out.EffectiveFrom = s.EffectiveFrom.UTC().Format(time.RFC3339)
	}
	return out
}

// GetMFAFloor returns the platform two-factor floor.
// @Summary      Get the platform two-factor floor
// @Description  The lowest two-factor requirement of every organization (none, admins, everyone), its grace periods and where the value comes from. Organizations may require more, never less. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  MFAFloorResponse
// @Security     AdminAuth
// @Router       /admin/settings/auth-mfa [get]
func (h *AdminPlatformSettingsHandler) GetMFAFloor(w http.ResponseWriter, r *http.Request) {
	s, err := h.MFA.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "two-factor floor", err)
		return
	}
	writeJSON(w, http.StatusOK, h.mfaFloorResponse(r.Context(), s))
}

// UpdateMFAFloor changes the platform two-factor floor.
// @Summary      Change the platform two-factor floor
// @Description  Super admin with a fresh step-up and a reason. Raising the floor starts a new grace period. Applies without a restart; audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateMFAFloorRequest  true  "Floor"
// @Success      200  {object}  MFAFloorResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/auth-mfa [put]
func (h *AdminPlatformSettingsHandler) UpdateMFAFloor(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateMFAFloorRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.MFA.Update(r.Context(), actor, req.Floor, req.GraceExistingDays, req.GraceNewDays, req.Reason, req.Version,
		middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "two-factor floor", err)
		return
	}
	writeJSON(w, http.StatusOK, h.mfaFloorResponse(r.Context(), s))
}

// ---- Organization mail relay -------------------------------------------------

// EmailRelayResponse is the organization mail relay mode.
type EmailRelayResponse struct {
	// Mode: off, verified_sender or on.
	Mode string `json:"mode"`
	// Source: console or default.
	Source string `json:"source"`
	// Default is the mode while nothing is stored.
	Default string `json:"default"`
	EnvVar  string `json:"env_var"`
	Version int    `json:"version"`
	SettingChange
}

// UpdateEmailRelayRequest changes the mode.
type UpdateEmailRelayRequest struct {
	Mode    string `json:"mode"`
	Reason  string `json:"reason"`
	Version int    `json:"version"`
}

func (h *AdminPlatformSettingsHandler) emailRelayResponse(ctx context.Context, s orgrelay.Settings) EmailRelayResponse {
	return EmailRelayResponse{Mode: string(s.Mode), Source: s.Source, Default: string(s.Default), EnvVar: orgrelay.EnvVar,
		Version: s.Version, SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetEmailRelay returns the organization mail relay mode.
// @Summary      Get the organization mail relay mode
// @Description  Whether an organization's own mail relay carries its organization mail (off, verified_sender or on), and where the value comes from. Account security mail never uses an organization relay. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  EmailRelayResponse
// @Security     AdminAuth
// @Router       /admin/settings/email-relay [get]
func (h *AdminPlatformSettingsHandler) GetEmailRelay(w http.ResponseWriter, r *http.Request) {
	s, err := h.EmailRelay.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "organization mail relay mode", err)
		return
	}
	writeJSON(w, http.StatusOK, h.emailRelayResponse(r.Context(), s))
}

// UpdateEmailRelay changes the organization mail relay mode.
// @Summary      Change the organization mail relay mode
// @Description  Super admin with a fresh step-up and a reason. Applies without a restart; audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateEmailRelayRequest  true  "Mode"
// @Success      200  {object}  EmailRelayResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/email-relay [put]
func (h *AdminPlatformSettingsHandler) UpdateEmailRelay(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateEmailRelayRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.EmailRelay.Update(r.Context(), actor, req.Mode, req.Reason, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "organization mail relay mode", err)
		return
	}
	writeJSON(w, http.StatusOK, h.emailRelayResponse(r.Context(), s))
}

// ---- Leaked secret value storage --------------------------------------------

// LeakedSecretStorageResponse is the platform default of whether imported
// leaked secret values are kept.
type LeakedSecretStorageResponse struct {
	// StoreByDefault is the default in force for organizations that never chose.
	StoreByDefault bool `json:"store_by_default"`
	// Source: console or default.
	Source string `json:"source"`
	// Default is the value while nothing is stored (on for a self-managed
	// install, off for a managed service).
	Default bool `json:"default"`
	Version int  `json:"version"`
	SettingChange
}

// UpdateLeakedSecretStorageRequest changes the platform default.
type UpdateLeakedSecretStorageRequest struct {
	StoreByDefault bool   `json:"store_by_default"`
	Reason         string `json:"reason"`
	Version        int    `json:"version"`
}

func (h *AdminPlatformSettingsHandler) leakedSecretStorageResponse(ctx context.Context, s leakedsecretpolicy.Settings) LeakedSecretStorageResponse {
	return LeakedSecretStorageResponse{StoreByDefault: s.StoreByDefault, Source: s.Source, Default: s.Default,
		Version: s.Version, SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetLeakedSecretStorage returns the platform default of leaked secret value storage.
// @Summary      Get the leaked secret value storage default
// @Description  Whether an imported leaked secret value (password, token, key) is kept, encrypted, for organizations that never chose; and where the value comes from. When not kept, only the mask, the credential type and the organization's keyed fingerprint are stored. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  LeakedSecretStorageResponse
// @Security     AdminAuth
// @Router       /admin/settings/leaked-secret-storage [get]
func (h *AdminPlatformSettingsHandler) GetLeakedSecretStorage(w http.ResponseWriter, r *http.Request) {
	s, err := h.LeakedSecretStorage.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "leaked secret value storage", err)
		return
	}
	writeJSON(w, http.StatusOK, h.leakedSecretStorageResponse(r.Context(), s))
}

// UpdateLeakedSecretStorage changes the platform default of leaked secret value storage.
// @Summary      Change the leaked secret value storage default
// @Description  Super admin with a fresh step-up and a reason. Applies to the next import of every organization that never chose; values already stored are kept. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateLeakedSecretStorageRequest  true  "Default"
// @Success      200  {object}  LeakedSecretStorageResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/leaked-secret-storage [put]
func (h *AdminPlatformSettingsHandler) UpdateLeakedSecretStorage(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateLeakedSecretStorageRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.LeakedSecretStorage.Update(r.Context(), actor, req.StoreByDefault, req.Reason, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "leaked secret value storage", err)
		return
	}
	writeJSON(w, http.StatusOK, h.leakedSecretStorageResponse(r.Context(), s))
}

// LeakedClearFieldsResponse counts leaked accounts with extra fields in clear
// text, over all organizations. Numbers only.
type LeakedClearFieldsResponse struct {
	Accounts      int64 `json:"accounts"`
	Organizations int64 `json:"organizations"`
	// CanEncrypt is false while no platform key is configured.
	CanEncrypt bool `json:"can_encrypt"`
}

// EncryptLeakedClearFieldsRequest starts one run.
type EncryptLeakedClearFieldsRequest struct {
	// BackupMade confirms that a backup of the database was made.
	BackupMade bool   `json:"backup_made"`
	Reason     string `json:"reason"`
}

// EncryptLeakedClearFieldsResponse is what one run did.
type EncryptLeakedClearFieldsResponse struct {
	Encrypted int `json:"encrypted"`
	// Skipped accounts also hold fields encrypted with another key; they are
	// unchanged.
	Skipped int   `json:"skipped"`
	Left    int64 `json:"left"`
}

func (h *AdminPlatformSettingsHandler) writeClearFieldsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, platformchange.ErrNotRecorded):
		apierror.ServiceUnavailable(platformchange.ErrNotRecorded.Error()).WriteJSON(w)
	case errors.Is(err, consolesetting.ErrReasonRequired):
		h.writeSettingError(w, "leaked accounts", err)
	case errors.Is(err, leakedsecretpolicy.ErrBackupNotConfirmed):
		apierror.WriteServiceError(w, h.logger, err, "")
	case errors.Is(err, credential.ErrNoEncryptionKey):
		apierror.Conflict("No encryption key is configured (APP_ENCRYPTION_KEY), so nothing was changed").WriteJSON(w)
	case errors.Is(err, leakedsecretpolicy.ErrNoFieldStore):
		apierror.ServiceUnavailable("Leaked accounts are not available on this server").WriteJSON(w)
	default:
		h.logger.Error("fields of leaked accounts", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Leaked accounts could not be read or encrypted. Accounts already encrypted stay encrypted; try again").WriteJSON(w)
	}
}

// GetLeakedClearFields counts leaked accounts with extra fields in clear text.
// @Summary      Count leaked accounts with fields in clear text
// @Description  Leaked accounts imported by an older version can hold extra fields that were stored readable. No page or API shows them; the database and its backups hold them. Returns numbers over all organizations and changes nothing. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  LeakedClearFieldsResponse
// @Security     AdminAuth
// @Router       /admin/settings/leaked-secret-storage/clear-fields [get]
func (h *AdminPlatformSettingsHandler) GetLeakedClearFields(w http.ResponseWriter, r *http.Request) {
	n, err := h.LeakedSecretStorage.ClearFields(r.Context())
	if err != nil {
		h.writeClearFieldsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, LeakedClearFieldsResponse{Accounts: n.Accounts, Organizations: n.Organizations, CanEncrypt: n.CanEncrypt})
}

// EncryptLeakedClearFields encrypts them.
// @Summary      Encrypt fields in clear text of leaked accounts
// @Description  Super admin with a fresh step-up, a reason and a confirmed backup. Encrypts the fields with the platform key, in batches, for at most 10 seconds; `left` says how many accounts remain, and the same request goes on. Repeating it is harmless. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      EncryptLeakedClearFieldsRequest  true  "Confirmation"
// @Success      200  {object}  EncryptLeakedClearFieldsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/leaked-secret-storage/encrypt [post]
func (h *AdminPlatformSettingsHandler) EncryptLeakedClearFields(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req EncryptLeakedClearFieldsRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	res, err := h.LeakedSecretStorage.EncryptClearFields(r.Context(), actor, req.BackupMade, req.Reason, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeClearFieldsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, EncryptLeakedClearFieldsResponse{Encrypted: res.Encrypted, Skipped: res.Skipped, Left: res.Left})
}

// ---- Alert webhook ---------------------------------------------------------

// AlertWebhookResponse is the alert webhook without its address or secret.
type AlertWebhookResponse struct {
	Enabled bool `json:"enabled"`
	URLSet  bool `json:"url_set"`
	// URLHost is the receiver's host name (the full address is a credential).
	URLHost   string `json:"url_host,omitempty"`
	SecretSet bool   `json:"secret_set"`
	Version   int    `json:"version"`
	SettingChange
}

// UpdateAlertWebhookRequest changes the webhook.
type UpdateAlertWebhookRequest struct {
	Enabled bool `json:"enabled"`
	// URL: omit to keep the stored address, "" to remove it.
	URL *string `json:"url,omitempty"`
	// Secret: omit to keep the stored signing secret, "" to remove it.
	Secret  *string `json:"secret,omitempty"`
	Reason  string  `json:"reason"`
	Version int     `json:"version"`
}

func (h *AdminPlatformSettingsHandler) alertResponse(ctx context.Context, s platformalert.Settings) AlertWebhookResponse {
	return AlertWebhookResponse{Enabled: s.Enabled, URLSet: s.URLSet, URLHost: s.URLHost, SecretSet: s.SecretSet,
		Version: s.Version, SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetAlertWebhook returns the alert webhook.
// @Summary      Get the alert webhook
// @Description  Whether alerts for administrators are also sent to a webhook, its host name, and whether a signing secret is set. The address and the secret are never returned. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  AlertWebhookResponse
// @Security     AdminAuth
// @Router       /admin/settings/alerts [get]
func (h *AdminPlatformSettingsHandler) GetAlertWebhook(w http.ResponseWriter, r *http.Request) {
	s, err := h.Alerts.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "alert webhook", err)
		return
	}
	writeJSON(w, http.StatusOK, h.alertResponse(r.Context(), s))
}

// UpdateAlertWebhook changes the alert webhook.
// @Summary      Change the alert webhook
// @Description  Super admin with a fresh confirmation and a reason. HTTPS only; a host with a private address is refused unless its range is open (ALERT_HOST_BLOCKED), as is a name that does not resolve (ALERT_HOST_NOT_FOUND). The address and the signing secret are encrypted at rest and never returned. The previous receiver is told before it stops getting alerts. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateAlertWebhookRequest  true  "Webhook"
// @Success      200  {object}  AlertWebhookResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/alerts [put]
func (h *AdminPlatformSettingsHandler) UpdateAlertWebhook(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateAlertWebhookRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.Alerts.Update(r.Context(), actor, platformalert.Input{Enabled: req.Enabled, URL: req.URL, Secret: req.Secret, Reason: req.Reason},
		req.Version, middleware.ClientIP(r), r.UserAgent())
	switch {
	case errors.Is(err, platformalert.ErrHostNotFound): //errmap:ok its own code: the page names the next step for it
		apierror.New(http.StatusBadRequest, CodeAlertHostNotFound, "The host name was not found.").WriteJSON(w)
		return
	case errors.Is(err, platformalert.ErrHostBlocked): //errmap:ok its own code: the page names the next step for it
		apierror.New(http.StatusBadRequest, CodeAlertHostBlocked, "The host has a private or reserved address that is not open.").WriteJSON(w)
		return
	case err != nil:
		h.writeSettingError(w, "alert webhook", err)
		return
	}
	writeJSON(w, http.StatusOK, h.alertResponse(r.Context(), s))
}

// TestAlertWebhook sends a test alert.
// @Summary      Send a test alert
// @Description  Sends a test alert to the stored webhook (whether or not it is on). The receiver's answer is not returned. Super admin.
// @Tags         Admin System
// @Success      204
// @Failure      409  {object}  apierror.Error
// @Failure      502  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/alerts/test [post]
func (h *AdminPlatformSettingsHandler) TestAlertWebhook(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	d, err := h.AlertDestinations.Test(r.Context(), actor, platformalert.DestinationWebhook, middleware.ClientIP(r), r.UserAgent())
	switch {
	case errors.Is(err, platformalert.ErrNotConfigured):
		apierror.New(http.StatusConflict, CodeSettingNotConfigured, "No webhook address is set").WriteJSON(w)
	case err != nil:
		h.writeSettingError(w, "alert webhook", err)
	case d.LastTest == nil || d.LastTest.Code != adminnotice.CodeAccepted:
		code := adminnotice.CodeFailed
		if d.LastTest != nil {
			code = d.LastTest.Code
		}
		apierror.New(http.StatusBadGateway, CodeSettingTestFailed, "The test alert was not accepted: "+code).WriteJSON(w)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// ---- Platform AI provider --------------------------------------------------

// PlatformAIResponse is the platform AI provider without its key.
type PlatformAIResponse struct {
	Enabled       bool     `json:"enabled"`
	Provider      string   `json:"provider"`
	Model         string   `json:"model"`
	BaseURL       string   `json:"base_url"`
	AllowPrivate  bool     `json:"allow_private"`
	AllowedModels []string `json:"allowed_models"`
	// MaxParallel is how many requests the provider gets at the same time, over
	// every organization (0: not chosen); Parallel is the number that applies.
	MaxParallel         int      `json:"max_parallel"`
	Parallel            int      `json:"parallel"`
	KeySet              bool     `json:"key_set"`
	LockedByEnvironment bool     `json:"locked_by_environment"`
	Providers           []string `json:"providers"`
	// SignIn is where the key goes at an own address: empty for the way of the
	// format, "bearer", "none", or the name of a header.
	SignIn string `json:"sign_in"`
	// CallsPerMinute is how many requests a minute the provider gets from each
	// API process, TenantCallsPerMinute the share of one organization (0: the
	// server configuration), AnswerSeconds how long an answer may take, 10 to 600
	// (0: the default).
	CallsPerMinute       int `json:"calls_per_minute"`
	TenantCallsPerMinute int `json:"tenant_calls_per_minute"`
	AnswerSeconds        int `json:"answer_seconds"`
	// CAPEM are certificate authorities (PEM) trusted for this connection only,
	// beside the system's.
	CAPEM string `json:"ca_pem"`
	// Authorities are their names and the days they expire.
	Authorities []llm.Authority `json:"authorities"`
	// HeaderNames are the extra headers sent to an own address, by name only.
	HeaderNames []string `json:"header_names"`
	// AllowOrgProvider is the platform policy: organizations may use their
	// own AI provider and key.
	AllowOrgProvider bool `json:"allow_org_provider"`
	// OrgPolicyVersion is the version of that policy (its own setting).
	OrgPolicyVersion int `json:"org_policy_version"`
	// MayBeInternal: this provider can be marked as internal.
	MayBeInternal bool `json:"may_be_internal"`
	// Internal is the mark in force (absent: not marked).
	Internal *PlatformAIInternal `json:"internal,omitempty"`
	// Organizations is how many organizations could then choose to send it
	// real data (absent: unknown).
	Organizations *int `json:"organizations,omitempty"`
	Version       int  `json:"version"`
	SettingChange
}

// PlatformAIInternal is the mark of the platform's model as internal.
type PlatformAIInternal struct {
	// RunBy is who runs the model, as organizations read it.
	RunBy string `json:"run_by"`
	SettingChange
}

// MarkPlatformAIInternalRequest marks the platform's model as internal.
type MarkPlatformAIInternalRequest struct {
	RunBy string `json:"run_by"`
	// PassesNothingOn confirms that the model runs inside the network of
	// whoever runs the platform and passes nothing on.
	PassesNothingOn bool   `json:"passes_nothing_on"`
	Reason          string `json:"reason"`
	Version         int    `json:"version"`
}

// UnmarkPlatformAIInternalRequest removes the mark.
type UnmarkPlatformAIInternalRequest struct {
	Reason  string `json:"reason"`
	Version int    `json:"version"`
}

// OrgAIPolicyResponse is the policy on organizations' own AI providers.
type OrgAIPolicyResponse struct {
	AllowOrgProvider bool `json:"allow_org_provider"`
	Version          int  `json:"version"`
	SettingChange
}

// UpdateOrgAIPolicyRequest changes the policy.
type UpdateOrgAIPolicyRequest struct {
	AllowOrgProvider bool   `json:"allow_org_provider"`
	Reason           string `json:"reason"`
	Version          int    `json:"version"`
}

// UpdatePlatformAIRequest changes the provider.
type UpdatePlatformAIRequest struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"`
	Model    string `json:"model"`
	// BaseURL is the server at an own address (openai_compatible, anthropic_compatible,
	// openai_responses, gemini_compatible).
	BaseURL string `json:"base_url"`
	// AllowPrivate lets that server be on a private network (RFC1918 / ULA)
	// and use http. Loopback, link-local and cloud metadata stay blocked.
	AllowPrivate bool `json:"allow_private"`
	// AllowedModels limits the models usable on the platform provider (empty: any).
	AllowedModels []string `json:"allowed_models"`
	// MaxParallel is how many requests the provider gets at the same time, 1 to
	// 100; 0 takes the default of its kind (5, or 2 for an OpenAI-compatible
	// server).
	MaxParallel int `json:"max_parallel"`
	// SignIn is where the key goes at an own address: empty for the way of the
	// format, "bearer", "none", or the name of a header.
	SignIn string `json:"sign_in"`
	// CallsPerMinute is how many requests a minute the provider gets from each
	// API process, TenantCallsPerMinute the share of one organization (0: the
	// server configuration), AnswerSeconds how long an answer may take, 10 to 600
	// (0: the default).
	CallsPerMinute       int `json:"calls_per_minute"`
	TenantCallsPerMinute int `json:"tenant_calls_per_minute"`
	AnswerSeconds        int `json:"answer_seconds"`
	// CAPEM are certificate authorities (PEM) trusted for this connection only,
	// beside the system's.
	CAPEM string `json:"ca_pem"`
	// Headers are up to 10 extra headers for an own address, name and value, for
	// a gateway with a key of its own. Write-only: omit to keep the stored ones;
	// any other value replaces them all, {} removes them.
	Headers *map[string]string `json:"headers,omitempty"`
	// APIKey: omit to keep the stored key, "" to remove it.
	APIKey  *string `json:"api_key,omitempty"`
	Reason  string  `json:"reason"`
	Version int     `json:"version"`
}

// TestPlatformAIRequest is what a connection test uses instead of the stored values.
type TestPlatformAIRequest struct {
	UpdatePlatformAIRequest
	// ModelsOnly reads the names of the provider's models and asks no model a
	// question; model and allowed_models play no part. The answer has choose_model, and
	// no models when the server has no list.
	ModelsOnly bool `json:"models_only"`
}

func (h *AdminPlatformSettingsHandler) aiResponse(ctx context.Context, s platformai.Settings) PlatformAIResponse {
	allow, policyVersion := true, 0
	if p, err := h.AI.GetOrgPolicy(ctx); err == nil {
		allow, policyVersion = p.AllowOwnProvider, p.Version
	}
	models := s.AllowedModels
	if models == nil {
		models = []string{}
	}
	authorities := s.Authorities
	if authorities == nil {
		authorities = []llm.Authority{}
	}
	headerNames := s.HeaderNames
	if headerNames == nil {
		headerNames = []string{}
	}
	var internal *PlatformAIInternal
	if m := s.Internal; m != nil {
		internal = &PlatformAIInternal{RunBy: m.RunBy, SettingChange: h.change(ctx, m.MarkedAt, m.MarkedBy)}
	}
	var organizations *int
	if s.MayBeInternal && h.Organizations != nil {
		if n, err := h.Organizations.CountOrganizations(ctx); err == nil {
			organizations = &n
		}
	}
	return PlatformAIResponse{MayBeInternal: s.MayBeInternal, Internal: internal, Organizations: organizations,
		Enabled: s.Enabled, Provider: s.Provider, Model: s.Model, BaseURL: s.BaseURL,
		AllowPrivate: s.AllowPrivate, AllowedModels: models, MaxParallel: s.MaxParallel, Parallel: s.Parallel,
		SignIn: s.SignIn, CallsPerMinute: s.PerMinute, TenantCallsPerMinute: s.TenantPerMinute, AnswerSeconds: s.AnswerSeconds, CAPEM: s.CAPEM, Authorities: authorities, HeaderNames: headerNames,
		AllowOrgProvider: allow, OrgPolicyVersion: policyVersion, KeySet: s.KeySet,
		LockedByEnvironment: s.LockedByEnvironment, Providers: platformai.Providers, Version: s.Version,
		SettingChange: h.change(ctx, s.UpdatedAt, s.UpdatedBy)}
}

// GetPlatformAI returns the platform AI provider.
// @Summary      Get the platform AI provider
// @Description  The provider and model organizations in platform AI mode use, whether it is on and whether a key is set (never the key). Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  PlatformAIResponse
// @Security     AdminAuth
// @Router       /admin/settings/ai [get]
func (h *AdminPlatformSettingsHandler) GetPlatformAI(w http.ResponseWriter, r *http.Request) {
	s, err := h.AI.Get(r.Context())
	if err != nil {
		h.writeSettingError(w, "AI provider", err)
		return
	}
	writeJSON(w, http.StatusOK, h.aiResponse(r.Context(), s))
}

// UpdatePlatformAI changes the platform AI provider.
// @Summary      Change the platform AI provider
// @Description  Super admin with a fresh confirmation and a reason. Off by default; turning it on needs a provider, a model and a key (a server at an own address: its base URL, the key optional). allow_private lets that server sit on a private network; it is audited with the rest. The key is encrypted at rest and never returned. Refused (409 SETTING_LOCKED_BY_ENVIRONMENT) while an AI key is set on the server. Turning it on with another destination (provider, base_url, allow_private, sign_in, ca_pem, headers or API key) than the last one applied needs another super admin first (428 SECOND_APPROVAL_REQUIRED); model changes and turning it off do not; removing the key while it stays on does. A key is kept only for the destination it was entered for: after another provider, base_url, allow_private, sign_in, ca_pem or headers it is needed again, and so are the extra headers. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdatePlatformAIRequest  true  "Provider"
// @Success      200  {object}  PlatformAIResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      428  {object}  apierror.Error  "SECOND_APPROVAL_REQUIRED"
// @Security     AdminAuth
// @Router       /admin/settings/ai [put]
func (h *AdminPlatformSettingsHandler) UpdatePlatformAI(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdatePlatformAIRequest
	if !decodeSettingUpTo(w, r, &req, maxAISettingsBody) {
		return
	}
	in := req.input()
	// SECURITY: a destination that receives every organization's findings
	// (provider, server address, private-network switch or API key) is set by
	// one administrator and approved by another. Turning off, removing the
	// key and model changes stay one-person.
	var grant *adminapproval.Grant
	if target, needed := h.AI.ApprovalNeeded(r.Context(), in); needed {
		g, ok := requireSecondApproval(w, r, h.approvals, actor, admin.ApprovalPlatformAIDestination, target, h.logger)
		if !ok {
			return
		}
		grant = g
	}
	s, err := h.AI.Update(r.Context(), actor, in, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		h.writeSettingError(w, "AI provider", err)
		return
	}
	writeJSON(w, http.StatusOK, h.aiResponse(r.Context(), s))
}

func (req UpdatePlatformAIRequest) input() platformai.Input {
	return platformai.Input{Enabled: req.Enabled, Provider: req.Provider, Model: req.Model,
		APIKey: req.APIKey, Reason: req.Reason, BaseURL: req.BaseURL, AllowPrivate: req.AllowPrivate, AllowedModels: req.AllowedModels, MaxParallel: req.MaxParallel,
		SignIn: req.SignIn, PerMinute: req.CallsPerMinute, TenantPerMinute: req.TenantCallsPerMinute, AnswerSeconds: req.AnswerSeconds, CAPEM: req.CAPEM, Headers: req.Headers}
}

// MarkPlatformAIInternal marks the platform's AI model as internal.
// @Summary      Mark the platform AI model as internal
// @Description  Super admin with a fresh confirmation and a reason. Only for a server at an own address set in the console, never for a named hosted provider. Nothing is sent because of the mark: it lets each organization decide for itself to send this model real data. Organizations read run_by, never the address. Another provider, address or model, or removing the mark, ends it and every organization's choice; marking again starts anew. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      MarkPlatformAIInternalRequest  true  "Who runs it"
// @Success      200  {object}  PlatformAIResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/ai/internal [put]
func (h *AdminPlatformSettingsHandler) MarkPlatformAIInternal(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req MarkPlatformAIInternalRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.AI.MarkInternal(r.Context(), actor, platformai.InternalInput{RunBy: req.RunBy, PassesNothingOn: req.PassesNothingOn, Reason: req.Reason},
		req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "AI provider", err)
		return
	}
	writeJSON(w, http.StatusOK, h.aiResponse(r.Context(), s))
}

// UnmarkPlatformAIInternal removes the mark.
// @Summary      Remove the internal mark of the platform AI model
// @Description  Super admin with a fresh confirmation and a reason. Every organization gets masked data again from the next request on; marking again does not bring a choice back. Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UnmarkPlatformAIInternalRequest  true  "Reason"
// @Success      200  {object}  PlatformAIResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/ai/internal [delete]
func (h *AdminPlatformSettingsHandler) UnmarkPlatformAIInternal(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UnmarkPlatformAIInternalRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	s, err := h.AI.UnmarkInternal(r.Context(), actor, req.Reason, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "AI provider", err)
		return
	}
	writeJSON(w, http.StatusOK, h.aiResponse(r.Context(), s))
}

// failedAITest is what a failed test of the platform's AI connection still learned.
type failedAITest struct {
	Problem string   `json:"problem"`
	Models  []string `json:"models"`
	Format  string   `json:"format"`
}

// TestPlatformAIResponse is a connection that works, and what the test found out.
type TestPlatformAIResponse struct {
	// JSONRefused: the server does not take the JSON option; it works without.
	JSONRefused bool `json:"json_refused"`
	// UsageMissing: the server does not report tokens; they are estimated.
	UsageMissing bool `json:"usage_missing"`
	// Models are the names the server has for "model".
	Models []string `json:"models"`
	// Model is the one that was tested: the server's only one when none was sent.
	Model string `json:"model"`
	// ChooseModel: no model was sent and the server does not have exactly one. Nothing
	// was asked.
	ChooseModel bool `json:"choose_model"`
	// ListDenied: the server refused to list its models to this key. Without it, no
	// models means that the server has no list.
	ListDenied bool `json:"list_denied"`
	// Window: fits, too_small or not_checked, for a question as long as a typical
	// finding; empty for a provider by name.
	Window string `json:"window"`
}

// TestPlatformAI sends one minimal request with the values of the form.
// @Summary      Test the platform AI connection
// @Description  Sends one short question to the provider, whether or not platform AI is on, and reads which models it has; a server at an own address also gets one long question, and needs no model to be tested. With models_only it reads only the names of the models and sends no question. No finding data is sent. It works with the values of the body, checked like a save and not stored (enabled, reason and version are not used), or with the stored ones when there is no body. The stored key and extra headers go only to the destination they were entered for; for another one they are needed again. When it fails, details.problem names what is wrong and details.models the models of the server when it lacks the one asked for and details.format the provider that answers at an own address when the one sent does not (not searched with a stored key or header); the provider's answer is not returned. Super admin with a confirmation, which later tests in its window do not ask again. At most 3 tests at once, then one every 5 seconds. Audited.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      TestPlatformAIRequest  false  "Values to test"
// @Success      200  {object}  TestPlatformAIResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Failure      502  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/ai/test [post]
func (h *AdminPlatformSettingsHandler) TestPlatformAI(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var in *platformai.Input
	if r.ContentLength != 0 {
		var req TestPlatformAIRequest
		if !decodeSettingUpTo(w, r, &req, maxAISettingsBody) {
			return
		}
		typed := req.input()
		typed.ModelsOnly = req.ModelsOnly
		in = &typed
	}
	extendWriteTime(w, llm.MaxCheckTime)
	answer, err := h.AI.Test(r.Context(), actor, in, middleware.ClientIP(r), r.UserAgent())
	failed := (*platformai.TestError)(nil)
	switch {
	case errors.Is(err, platformai.ErrNotConfigured):
		apierror.New(http.StatusConflict, CodeSettingNotConfigured, "Choose a provider and a model and enter a key first").WriteJSON(w)
	case errors.Is(err, platformai.ErrLockedByEnvironment):
		apierror.New(http.StatusConflict, CodeSettingLockedByEnvironment, err.Error()).WriteJSON(w)
	case errors.Is(err, platformai.ErrTooManyTests):
		apierror.TooManyRequests("Too many connection tests. Wait a few seconds and try again.").WriteJSON(w)
	case errors.As(err, &failed):
		// The provider's error can quote the request; it goes to the log only.
		h.logger.Warn("platform AI connection test failed", "error", logger.SanitizeError(err))
		apierror.New(http.StatusBadGateway, CodeSettingTestFailed, platformAIProblemText[failed.Problem]).
			WithDetails(failedAITest{Problem: failed.Problem, Models: nonNil(failed.Models), Format: failed.Format}).WriteJSON(w)
	case err != nil: // values a save refuses too
		apierror.WriteServiceError(w, h.logger, err, "")
	default:
		answer.Models = nonNil(answer.Models)
		writeJSON(w, http.StatusOK, TestPlatformAIResponse{JSONRefused: answer.JSONRefused, UsageMissing: answer.UsageMissing,
			Models: answer.Models, Model: answer.Model, ChooseModel: answer.ChooseModel, ListDenied: answer.ListDenied, Window: answer.Window})
	}
}

// platformAIProblemText says what is wrong with the connection and what to do, in our
// own words. The page translates it by the name of the problem.
var platformAIProblemText = map[string]string{
	llm.ProblemNameNotFound:      "The name in the base URL was not found. Check its spelling, and that this server can look it up.",
	llm.ProblemBlockedAddress:    "This address is not allowed. For a server in your own network, turn on Allow private addresses.",
	llm.ProblemProxy:             "The outbound proxy cannot be reached or did not let the request through. Check the proxy and its rules.",
	llm.ProblemCertificate:       "The certificate of this address is not trusted, has expired or is for another name. If a private authority issued it, paste that authority's certificate into Certificate authority, under Advanced.",
	llm.ProblemConnectionRefused: "The server refused the connection. Check the port in the base URL, and that the AI server is running.",
	llm.ProblemUnreachable:       "The provider could not be reached. Check the base URL and the network between the two servers.",
	llm.ProblemNoConnection:      "No connection in time. Check the address and the port, and that no firewall is in between.",
	llm.ProblemTimeout:           "The provider did not answer in time. The model may still be loading: try again in a moment, or check that it is running.",
	llm.ProblemModelLoading:      "The model is still loading. Try again in a moment.",
	llm.ProblemAuthFailed:        "The provider refused the key. Check the key and, for a server at your own address, where the key goes (under Advanced).",
	llm.ProblemAccessDenied:      "The key may not use this model, or a rule of the gateway blocked the request. Allow the model for this key, or choose another one.",
	llm.ProblemQuota:             "The provider's quota is used up. Add credit or raise the limit there.",
	llm.ProblemRateLimited:       "The provider gets too many requests now. Try again in a moment.",
	llm.ProblemModelNotAvailable: "The provider does not have this model, or the key may not use it. Enter another model.",
	llm.ProblemWrongAddress:      "Nothing answers at this address in the format chosen. Check the base URL and the provider.",
	llm.ProblemMissingV1:         "Nothing answers at this address in the format chosen. The base URL has no /v1, which most servers need at its end. Add it and test again.",
	llm.ProblemNotAnAIAnswer:     "Something answered that is not an AI model, for example a sign-in page. Check the base URL.",
	llm.ProblemInvalidAnswer:     "The answer is not in the format chosen. Check that the provider matches what the server speaks.",
	llm.ProblemNotSupported:      "The server does not take the request. Check the provider and the model.",
	llm.ProblemNotWorking:        "The provider answered that it is not working now or has too much to do. Try again in a moment.",
	llm.ProblemOther:             "The connection test failed for a reason we do not know. The API log has the details.",
}

// UpdateOrgAIPolicy changes whether organizations may use their own AI provider.
// @Summary      Allow or forbid organizations' own AI providers
// @Description  Super admin with a fresh confirmation and a reason. On by default. Turning it off stops every organization's own provider at its next call (it never falls back to the platform key). Audited critical, every administrator is told.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateOrgAIPolicyRequest  true  "Policy"
// @Success      200  {object}  OrgAIPolicyResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/settings/ai/org-policy [put]
func (h *AdminPlatformSettingsHandler) UpdateOrgAIPolicy(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateOrgAIPolicyRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	p, err := h.AI.ChangeOrgPolicy(r.Context(), actor, req.AllowOrgProvider, req.Reason, req.Version, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeSettingError(w, "AI provider policy", err)
		return
	}
	writeJSON(w, http.StatusOK, OrgAIPolicyResponse{AllowOrgProvider: p.AllowOwnProvider, Version: p.Version,
		SettingChange: h.change(r.Context(), p.UpdatedAt, p.UpdatedBy)})
}
