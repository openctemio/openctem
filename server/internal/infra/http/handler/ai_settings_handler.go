package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	ailimitapp "github.com/openctemio/openctem/server/internal/app/ailimit"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// AISettingsStore is the organization's AI settings (*tenantai.Service).
type AISettingsStore interface {
	Get(ctx context.Context, tenantID string) (tenantai.View, error)
	Save(ctx context.Context, tenantID string, in tenantai.Update, actx auditapp.AuditContext) (tenantai.View, error)
	Test(ctx context.Context, tenantID string, in tenantai.Update, actx auditapp.AuditContext) (tenantai.TestResult, error)
}

// AISettingsHandler serves /api/v1/organization/settings/ai.
type AISettingsHandler struct {
	store     AISettingsStore
	validator *validator.Validator
	logger    *logger.Logger
	// followed is SetConfirmFollowers.
	followed func(ctx context.Context, tenantID shared.ID) (bool, error)
}

// NewAISettingsHandler builds the handler.
func NewAISettingsHandler(store AISettingsStore, v *validator.Validator, log *logger.Logger) *AISettingsHandler {
	return &AISettingsHandler{store: store, validator: v, logger: log.With("handler", "ai-settings")}
}

const aiErrOwnProviderNotAllowedCode apierror.Code = "AI_OWN_PROVIDER_NOT_ALLOWED"

// aiErrAddressRefusedCode: the platform does not connect to the address. The reason
// is in the log only.
const aiErrAddressRefusedCode apierror.Code = "AI_ADDRESS_REFUSED"

// maxAISettingsBody leaves room for a full bundle of certificate authorities.
const maxAISettingsBody = 100 << 10

// AIKeyInfo describes the own provider's key without revealing it.
type AIKeyInfo struct {
	// Set: a key is stored.
	Set bool `json:"set"`
	// Last4 is the last four characters of the key.
	Last4     string     `json:"last4,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	// UpdatedBy is the user who set it.
	UpdatedBy string `json:"updated_by,omitempty"`
}

// AISettingsResponse is the organization's AI settings. The key is never in it.
type AISettingsResponse struct {
	// PermissionsEnded names what this save turned off, because the connection is
	// another one now: real_data, evidence, restricted (the data class). Only in the reply to a save.
	PermissionsEnded []string `json:"permissions_ended,omitempty"`
	// Enabled: an administrator turned AI triage on; finding content may be
	// sent to the AI provider (within the AI data policy).
	Enabled bool `json:"enabled"`
	// EnabledAt is when it was turned on.
	EnabledAt *time.Time `json:"enabled_at,omitempty"`
	// EnabledBy is the user who turned it on, or "upgrade" for an
	// organization that used AI triage before consent existed.
	EnabledBy string `json:"enabled_by,omitempty"`
	// Source is platform, own or off.
	Source string `json:"source"`
	// Provider, BaseURL and Model are the own provider's (source own).
	Provider string    `json:"provider"`
	BaseURL  string    `json:"base_url"`
	Model    string    `json:"model"`
	Key      AIKeyInfo `json:"key"`
	// MaxParallel is how many requests the own provider gets at the same time
	// (0: not chosen); Parallel is the number that applies.
	MaxParallel int `json:"max_parallel"`
	Parallel    int `json:"parallel"`
	// SignIn is where the key goes at an own address: empty for the way of the
	// format, "bearer", "none", or the name of a header.
	SignIn string `json:"sign_in"`
	// CallsPerMinute is how many requests a minute the own provider gets from
	// each API process, AnswerSeconds how long an answer may take (0: not chosen).
	CallsPerMinute int `json:"calls_per_minute"`
	AnswerSeconds  int `json:"answer_seconds"`
	// OwnMonthlyTokens is the monthly tokens at which the organization stops
	// calls with its own key (0: none). The platform's limit does not apply to
	// those calls.
	OwnMonthlyTokens int64 `json:"own_monthly_tokens"`
	// HeaderNames are the extra headers sent to an own address, by name only.
	HeaderNames []string `json:"header_names"`
	// CAPEM are certificate authorities (PEM) trusted for this connection only,
	// beside the system's; Authorities are their names and the days they expire.
	CAPEM       string          `json:"ca_pem"`
	Authorities []llm.Authority `json:"authorities"`
	// OwnProviderAllowed is the platform policy on own providers.
	OwnProviderAllowed bool       `json:"own_provider_allowed"`
	Providers          []string   `json:"providers"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
	UpdatedBy          string     `json:"updated_by,omitempty"`
}

// UpdateAISettingsRequest is a partial change: omitted fields keep their value.
type UpdateAISettingsRequest struct {
	// Enabled turns AI triage on or off (the organization's consent).
	Enabled *bool `json:"enabled"`
	// Source: platform, own or off.
	Source *string `json:"source" validate:"omitempty,oneof=platform own off"`
	// Provider of the own source: claude, openai, gemini, openai_compatible,
	// anthropic_compatible, openai_responses or gemini_compatible.
	Provider *string `json:"provider" validate:"omitempty,max=32"`
	// BaseURL of a server at an own address: public https only.
	BaseURL *string `json:"base_url" validate:"omitempty,max=512"`
	Model   *string `json:"model" validate:"omitempty,max=128"`
	// APIKey is write-only: omit to keep the stored key, "" to remove it.
	APIKey *string `json:"api_key" validate:"omitempty,max=512"`
	// MaxParallel is how many requests the own provider gets at the same time,
	// 1 to 100; 0 takes the default of its kind (5, or 2 for an
	// OpenAI-compatible server).
	MaxParallel *int `json:"max_parallel" validate:"omitempty,min=0,max=100"`
	// SignIn is where the key goes at an own address: "" for the way of the
	// format (a bearer key; x-api-key for the Anthropic and x-goog-api-key for the
	// Gemini format), "bearer",
	// "none", or the name of a header.
	SignIn *string `json:"sign_in" validate:"omitempty,max=64"`
	// CallsPerMinute is 1 to 6000, for each API process; 0 takes the limit of
	// the platform.
	CallsPerMinute *int `json:"calls_per_minute" validate:"omitempty,min=0,max=6000"`
	// AnswerSeconds is how long an answer may take, 10 to 600; 0 takes the default.
	AnswerSeconds *int `json:"answer_seconds" validate:"omitempty,min=0,max=600"`
	// OwnMonthlyTokens is the organization's own monthly stopping point for
	// calls with its own key; 0 takes it away.
	OwnMonthlyTokens *int64 `json:"own_monthly_tokens" validate:"omitempty,min=0,max=1000000000000"`
	// Headers are up to 10 extra headers for an own address, name and value, for
	// a gateway with a key of its own. Write-only: omit to keep the stored ones;
	// any other value replaces them all, {} removes them.
	Headers *map[string]string `json:"headers"`
	// CAPEM are certificate authorities (PEM) for an own address with a certificate
	// of a private authority: at most 20 and 64 KB, never a private key. "" removes
	// them. The name and the dates of the server's certificate are checked as always.
	CAPEM *string `json:"ca_pem"`
}

// TestAISettingsRequest is what a connection test uses instead of the stored values.
type TestAISettingsRequest struct {
	UpdateAISettingsRequest
	// ModelsOnly reads the names of the provider's models and asks no model a
	// question; "model" plays no part. The code is choose_model, also when the server
	// has no list (models is empty then).
	ModelsOnly bool `json:"models_only"`
}

// TestAIConnectionResponse is the result of a connection test.
type TestAIConnectionResponse struct {
	OK bool `json:"ok"`
	// Code: ok, invalid_url, blocked_address, key_required, not_configured,
	// auth_failed, access_denied, quota_exceeded, rate_limited, timeout,
	// not_working, model_loading, choose_model, wrong_address, missing_v1,
	// not_an_ai_answer, invalid_answer, certificate, model_not_available,
	// request_not_supported or provider_error.
	Code string `json:"code"`
	// JSONRefused: the server does not take the JSON option; it works without.
	JSONRefused bool `json:"json_refused"`
	// UsageMissing: the server does not report tokens; they are estimated.
	UsageMissing bool `json:"usage_missing"`
	// Models are the names the server has for "model".
	Models []string `json:"models"`
	// ListDenied: the server refused to list its models to this key. Without it, no
	// models means that the server has no list.
	ListDenied bool `json:"list_denied"`
	// Model is the one that was tested: the server's only one when none was sent.
	Model string `json:"model"`
	// Window: fits, too_small or not_checked, for a question as long as a typical
	// finding; empty for a provider by name.
	Window string `json:"window"`
	// Format is the provider that answers at the address, when the one sent does not
	// (the test failed); empty when none does or a stored key or header was used.
	Format string `json:"format"`
}

func toAISettingsResponse(v tenantai.View) AISettingsResponse {
	if v.HeaderNames == nil {
		v.HeaderNames = []string{}
	}
	if v.Authorities == nil {
		v.Authorities = []llm.Authority{}
	}
	return AISettingsResponse{
		PermissionsEnded: v.Ended,
		Enabled:          v.Enabled, EnabledAt: v.EnabledAt, EnabledBy: v.EnabledBy, Source: v.Source,
		Provider: v.Provider, BaseURL: v.BaseURL, Model: v.Model,
		Key:         AIKeyInfo{Set: v.KeySet, Last4: v.KeyLast4, UpdatedAt: v.KeyUpdatedAt, UpdatedBy: v.KeyUpdatedBy},
		MaxParallel: v.MaxParallel, Parallel: v.Parallel, SignIn: v.SignIn, CallsPerMinute: v.PerMinute, AnswerSeconds: v.AnswerSeconds, OwnMonthlyTokens: v.OwnMonthlyTokens, HeaderNames: v.HeaderNames, CAPEM: v.CAPEM, Authorities: v.Authorities,
		OwnProviderAllowed: v.OwnProviderAllowed, Providers: tenantai.Providers, UpdatedAt: v.UpdatedAt, UpdatedBy: v.UpdatedBy,
	}
}

func (r UpdateAISettingsRequest) update() tenantai.Update {
	return tenantai.Update{Enabled: r.Enabled, Source: r.Source, Provider: r.Provider, BaseURL: r.BaseURL, Model: r.Model, APIKey: r.APIKey, MaxParallel: r.MaxParallel,
		SignIn: r.SignIn, PerMinute: r.CallsPerMinute, AnswerSeconds: r.AnswerSeconds, OwnMonthlyTokens: r.OwnMonthlyTokens, Headers: r.Headers, CAPEM: r.CAPEM}
}

func (h *AISettingsHandler) actx(r *http.Request) auditapp.AuditContext {
	ctx := r.Context()
	actx := auditapp.AuditContext{
		ActorID: middleware.GetUserID(ctx), ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	}
	if lu := middleware.GetLocalUser(ctx); lu != nil {
		actx.ActorID, actx.ActorEmail = lu.ID().String(), lu.Email()
	}
	return actx
}

func (h *AISettingsHandler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ailimitapp.ErrLoosening):
		writeAILooseningRefused(w)
	case errors.Is(err, tenantai.ErrOwnProviderNotAllowed):
		apierror.New(http.StatusForbidden, aiErrOwnProviderNotAllowedCode,
			"The platform does not allow organizations to use their own AI provider.").WriteJSON(w)
	case errors.Is(err, tenantai.ErrNeedsAI):
		writeAIAccessRequired(w)
	case errors.Is(err, tenantai.ErrAddressRefused):
		apierror.New(http.StatusBadRequest, aiErrAddressRefusedCode,
			"This address cannot be used. Check it, or ask the platform administrator to allow it.").WriteJSON(w)
	case errors.Is(err, tenantai.ErrTooManyTests), errors.Is(err, tenantai.ErrTooManySaves):
		apierror.TooManyRequests(err.Error()).WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict("The AI settings changed while you were editing; reload and try again.").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(easmValidationMessage(err)).WriteJSON(w)
	default:
		h.logger.Error("ai settings failed", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to process the AI settings").WriteJSON(w)
	}
}

// decode reads a body into req, a pointer to a request struct.
func (h *AISettingsHandler) decode(w http.ResponseWriter, r *http.Request, req any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAISettingsBody)).Decode(req); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	if err := h.validator.Validate(req); err != nil {
		apierror.BadRequest("Invalid request: check the field lengths and the source").WriteJSON(w)
		return false
	}
	return true
}

// Get handles GET /api/v1/organization/settings/ai
// @Summary      Read the organization's AI settings
// @Description  Whether AI triage is on, where the AI comes from (platform, own provider, off) and the own provider's kind, base URL, model and key status (set, last four characters, when and by whom; never the key). Needs ai:settings:read.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AISettingsResponse
// @Router       /organization/settings/ai [get]
func (h *AISettingsHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	v, err := h.store.Get(r.Context(), tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAISettingsResponse(v))
}

// Update handles PUT /api/v1/organization/settings/ai
// @Summary      Change the organization's AI settings
// @Description  A partial change: turn AI triage on or off (the organization's consent to send finding content, within its AI data policy), choose the source (platform, own provider, off) and set the own provider (kind, base URL and sign-in for a server at an own address, model, write-only API key, requests at the same time and a minute, time for an answer). An own provider's base URL must be public https; the stored key is dropped when the provider, base URL or sign-in changes, and saving then needs the key again. Owners and administrators; needs a recent sign-in; audited as critical (never the key). Refused with AI_OWN_PROVIDER_NOT_ALLOWED when the platform forbids own providers.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body UpdateAISettingsRequest true "Settings"
// @Success      200  {object}  AISettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai [put]
func (h *AISettingsHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	var req UpdateAISettingsRequest
	if !h.decode(w, r, &req) {
		return
	}
	v, err := h.store.Save(r.Context(), tenantID, req.update(), h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAISettingsResponse(v))
}

// Test handles POST /api/v1/organization/settings/ai/test
// @Summary      Test the organization's own AI provider
// @Description  Calls the provider from the server with a short question (at an own address also a long one, no finding data) and reads which models it has, using the values in the body over the stored ones; the stored key is used only when the provider, base URL and sign-in are the stored ones. With models_only it reads only the names of the models and sends no question. Answers ok or a fixed error code, never the provider's text. At most a few tests a minute per organization. Owners and administrators.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body TestAISettingsRequest false "Values to test"
// @Success      200  {object}  TestAIConnectionResponse
// @Failure      403  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Router       /organization/settings/ai/test [post]
func (h *AISettingsHandler) Test(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	var req TestAISettingsRequest
	if !h.decode(w, r, &req) {
		return
	}
	extendWriteTime(w, llm.MaxCheckTime)
	in := req.update()
	in.ModelsOnly = req.ModelsOnly
	res, err := h.store.Test(r.Context(), tenantID, in, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, TestAIConnectionResponse{OK: res.OK, Code: res.Code, JSONRefused: res.JSONRefused, UsageMissing: res.NoUsage,
		Models: nonNil(res.Models), ListDenied: res.ListDenied, Model: res.Model, Window: res.Window, Format: res.Format})
}

// AIAutoTriageStore is the organization's automatic AI triage policy
// (*tenantai.Service).
type AIAutoTriageStore interface {
	GetAutoTriage(ctx context.Context, tenantID string) (tenant.AutoTriagePolicy, error)
	SaveAutoTriage(ctx context.Context, tenantID string, in tenant.AutoTriagePolicy, actx auditapp.AuditContext, may ailimit.Authority) (tenantai.AutoTriageView, error)
}

var _ AIAutoTriageStore = (*tenantai.Service)(nil)

// AIAutoTriageResponse is the automatic AI triage policy in force (the
// platform defaults apply to an organization that never saved it).
type AIAutoTriageResponse struct {
	// Enabled: new findings of the chosen severities are sent to the AI
	// provider without a person asking (only while AI triage is on).
	Enabled bool `json:"enabled"`
	// Severities: critical, high, medium, low, info.
	Severities []string `json:"severities"`
	// DelaySeconds is the wait before a new finding is triaged (0 to 3600).
	DelaySeconds int `json:"delay_seconds"`
	// Loosened (answer of a change): the change widened what is sent; it
	// was audited high and the owners and administrators were told.
	Loosened bool `json:"loosened,omitempty"`
}

// UpdateAIAutoTriageRequest replaces the automatic AI triage policy.
type UpdateAIAutoTriageRequest struct {
	Enabled      bool     `json:"enabled"`
	Severities   []string `json:"severities" validate:"max=5,dive,oneof=critical high medium low info"`
	DelaySeconds int      `json:"delay_seconds" validate:"min=0,max=3600"`
}

func (h *AISettingsHandler) autoTriage(w http.ResponseWriter, r *http.Request) (AIAutoTriageStore, string, bool) {
	store, ok := h.store.(AIAutoTriageStore)
	if !ok {
		apierror.NotFound("automatic AI triage").WriteJSON(w)
		return nil, "", false
	}
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return nil, "", false
	}
	return store, tenantID, true
}

// GetAutoTriage handles GET /api/v1/organization/settings/ai/auto-triage
// @Summary      Read the automatic AI triage policy
// @Description  Whether new findings are sent to the AI provider without a person asking, for which severities and after what delay (the platform defaults apply until an administrator saves it). Needs ai:settings:read or ai:settings:limit.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIAutoTriageResponse
// @Router       /organization/settings/ai/auto-triage [get]
func (h *AISettingsHandler) GetAutoTriage(w http.ResponseWriter, r *http.Request) {
	store, tenantID, ok := h.autoTriage(w, r)
	if !ok {
		return
	}
	p, err := store.GetAutoTriage(r.Context(), tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AIAutoTriageResponse{Enabled: p.Enabled, Severities: p.Severities, DelaySeconds: p.DelaySeconds})
}

// UpdateAutoTriage handles PUT /api/v1/organization/settings/ai/auto-triage
// @Summary      Change the automatic AI triage policy
// @Description  Replaces the policy. Turning it on, or adding a severity while it is on, sends more finding content to the AI provider without a person asking: it needs a recent sign-in (403 STEP_UP_REQUIRED), is audited high and every owner and administrator is told. Turning it off, fewer severities and the delay apply at once. Turning off and lowering needs ai:settings:limit; the rest is for owners and administrators (403 AI_LOOSENING_ADMIN).
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body UpdateAIAutoTriageRequest true "Policy"
// @Success      200  {object}  AIAutoTriageResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai/auto-triage [put]
func (h *AISettingsHandler) UpdateAutoTriage(w http.ResponseWriter, r *http.Request) {
	store, tenantID, ok := h.autoTriage(w, r)
	if !ok {
		return
	}
	var req UpdateAIAutoTriageRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		apierror.BadRequest("Invalid request: severities are critical, high, medium, low or info; the delay is 0 to 3600 seconds").WriteJSON(w)
		return
	}
	v, err := store.SaveAutoTriage(r.Context(), tenantID,
		tenant.AutoTriagePolicy{Enabled: req.Enabled, Severities: req.Severities, DelaySeconds: req.DelaySeconds}, h.actx(r), aiAuthority(r.Context()))
	if err != nil {
		if middleware.WriteStepUpError(w, aiStepUpErr(err), authapp.StepUpWindow) {
			return
		}
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AIAutoTriageResponse{Enabled: v.Enabled, Severities: v.Severities, DelaySeconds: v.DelaySeconds, Loosened: v.Loosened})
}
