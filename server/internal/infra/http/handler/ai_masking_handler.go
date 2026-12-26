package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// AIMaskingStore is the organization's AI masking policy
// (*tenantai.MaskingService).
type AIMaskingStore interface {
	GetMasking(ctx context.Context, tenantID string) (tenantai.MaskingView, error)
	SaveMasking(ctx context.Context, tenantID string, in tenantai.MaskingUpdate, actx auditapp.AuditContext) (tenantai.MaskingView, error)
	PreviewMasking(ctx context.Context, in tenantai.PreviewInput, actx auditapp.AuditContext) (tenantai.MaskingPreview, error)
	AllowRealData(ctx context.Context, tenantID string, in tenantai.RealDataInput, actx auditapp.AuditContext) (tenantai.MaskingView, error)
	AllowRealSecrets(ctx context.Context, tenantID string, in tenantai.RealDataInput, actx auditapp.AuditContext) (tenantai.MaskingView, error)
	StopRealData(ctx context.Context, tenantID string, secretsOnly bool, actx auditapp.AuditContext) (tenantai.MaskingView, error)
	AllowEvidence(ctx context.Context, tenantID string, in tenantai.EvidenceInput, actx auditapp.AuditContext) (tenantai.MaskingView, error)
	StopEvidence(ctx context.Context, tenantID string, actx auditapp.AuditContext) (tenantai.MaskingView, error)
}

// AIMaskingHandler serves /api/v1/organization/settings/ai/masking.
type AIMaskingHandler struct {
	store     AIMaskingStore
	validator *validator.Validator
	logger    *logger.Logger
}

// NewAIMaskingHandler builds the handler.
func NewAIMaskingHandler(store AIMaskingStore, v *validator.Validator, log *logger.Logger) *AIMaskingHandler {
	return &AIMaskingHandler{store: store, validator: v, logger: log.With("handler", "ai-masking")}
}

const (
	aiErrPolicyRestrictedCode apierror.Code = "AI_POLICY_RESTRICTED"
	aiErrNothingToSendCode    apierror.Code = "AI_NOTHING_TO_SEND"
	// aiErrConnectionChangedCode: not the connection the person was shown.
	aiErrConnectionChangedCode apierror.Code = "AI_CONNECTION_CHANGED"
)

// AIMaskingClassState is one class and whether it is masked in internal data.
type AIMaskingClassState struct {
	// Class: hosts, ips, emails, users, url_params, orgs or tickets.
	Class  string `json:"class"`
	Masked bool   `json:"masked"`
}

// AIMaskingResponse is the organization's AI masking policy. Secrets are
// always masked and restricted data is always masked in full; neither is
// configurable, so neither is listed.
type AIMaskingResponse struct {
	Classes []AIMaskingClassState `json:"classes"`
	// MaskSubdomainLabels masks the labels in front of a registrable domain
	// too (payroll.example.com becomes one placeholder).
	MaskSubdomainLabels bool `json:"mask_subdomain_labels"`
	// Terms are extra names (customers, code names) masked everywhere.
	Terms     []string   `json:"terms"`
	MaxTerms  int        `json:"max_terms"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	// Connection is where the organization's AI requests go now.
	Connection AIMaskingConnection `json:"connection"`
}

// AIMaskingConnection is the AI connection in use and what it may get beyond
// masked data. Real data can only be allowed for the organization's own
// model at its own address, or for the platform's model while its administrator
// has marked it as internal.
type AIMaskingConnection struct {
	// ID: platform, own, or empty while AI is off.
	ID       string `json:"id"`
	Provider string `json:"provider,omitempty"`
	BaseURL  string `json:"base_url,omitempty"`
	// Model is the model at an own address; real data is allowed for this one.
	Model string `json:"model,omitempty"`
	// Version changes with every change of the AI settings. Turning real data
	// or secret values on sends the version that was shown.
	Version string `json:"version,omitempty"`
	// MayHaveRealData: real data can be allowed for this connection.
	MayHaveRealData bool `json:"may_have_real_data"`
	// RealData: names, addresses and code are sent as they are.
	RealData bool `json:"real_data"`
	// RealSecrets: secret values are sent too.
	RealSecrets bool       `json:"real_secrets"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
	UpdatedBy   string     `json:"updated_by,omitempty"`
	// RunBy is who runs the platform's internal model. Its address is the
	// platform's and is not shown.
	RunBy string `json:"run_by,omitempty"`
	// Mark identifies the platform's mark; turning real data on names it.
	Mark string `json:"mark,omitempty"`
	// EndedAt: real data was on for the platform's model and ended then,
	// because that model changed.
	EndedAt *time.Time `json:"ended_at,omitempty"`
	// MayHaveEvidence: what scanners recorded can be sent to this connection.
	MayHaveEvidence bool `json:"may_have_evidence"`
	// Evidence: it is sent, without login data.
	Evidence          bool       `json:"evidence"`
	EvidenceUpdatedAt *time.Time `json:"evidence_updated_at,omitempty"`
	EvidenceUpdatedBy string     `json:"evidence_updated_by,omitempty"`
}

// AllowAIRealDataRequest names the connection the person confirmed: provider
// and address of the organization's own model, or the mark of the platform's.
type AllowAIRealDataRequest struct {
	Provider string `json:"provider" validate:"required_without=Mark,max=64"`
	BaseURL  string `json:"base_url" validate:"required_without=Mark,max=512"`
	Mark     string `json:"mark" validate:"max=64"`
	// Model is the model the person saw. Another one in use: 409.
	Model string `json:"model" validate:"max=128"`
	// Version is the connection's version the person saw. Another one, or none: 409.
	Version string `json:"version" validate:"max=64"`
	// UnderOurControl confirms that the model runs under the organization's
	// control and passes nothing on.
	UnderOurControl bool `json:"under_our_control"`
}

// UpdateAIMaskingRequest replaces the policy.
type UpdateAIMaskingRequest struct {
	// Off lists the classes left readable in internal data.
	Off                 []string `json:"off" validate:"max=16,dive,max=32"`
	MaskSubdomainLabels bool     `json:"mask_subdomain_labels"`
	Terms               []string `json:"terms" validate:"max=200,dive,max=128"`
}

// PreviewAIMaskingRequest selects the finding to preview.
type PreviewAIMaskingRequest struct {
	FindingID string `json:"finding_id" validate:"required,uuid"`
	// DataClass is the ceiling to preview under: public, internal (default)
	// or restricted.
	DataClass string `json:"data_class" validate:"omitempty,oneof=public internal restricted"`
}

// AIMaskingPlaceholder is a placeholder and its class, never its value.
type AIMaskingPlaceholder struct {
	Token string `json:"token"`
	Class string `json:"class"`
}

// AIMaskingPreviewResponse is exactly what the AI model would get.
type AIMaskingPreviewResponse struct {
	// Text is the masked context section of the prompt.
	Text           string                 `json:"text"`
	Placeholders   []AIMaskingPlaceholder `json:"placeholders"`
	FieldsSent     []string               `json:"fields_sent"`
	FieldsWithheld []string               `json:"fields_withheld"`
	DataClass      string                 `json:"data_class"`
}

func toAIMaskingResponse(v tenantai.MaskingView) AIMaskingResponse {
	out := AIMaskingResponse{MaskSubdomainLabels: v.MaskSubdomainLabels, Terms: v.Terms, MaxTerms: v.MaxTerms,
		UpdatedAt: v.UpdatedAt, UpdatedBy: v.UpdatedBy}
	if out.Terms == nil {
		out.Terms = []string{}
	}
	for _, c := range v.Classes {
		out.Classes = append(out.Classes, AIMaskingClassState{Class: c.Class, Masked: c.Masked})
	}
	c := v.Connection
	out.Connection = AIMaskingConnection{ID: c.ID, Provider: c.Provider, BaseURL: c.BaseURL, Model: c.Model, Version: c.Version, MayHaveRealData: c.MayHaveRealData,
		RealData: c.Allowed, RealSecrets: c.Secrets, RunBy: c.RunBy, Mark: c.Mark, EndedAt: c.EndedAt}
	if c.Grant != nil {
		out.Connection.UpdatedAt, out.Connection.UpdatedBy = c.Grant.UpdatedAt, c.Grant.UpdatedBy
	}
	out.Connection.MayHaveEvidence = c.MayHaveEvidence
	if g := c.Evidence; g != nil {
		out.Connection.Evidence, out.Connection.EvidenceUpdatedAt, out.Connection.EvidenceUpdatedBy = true, g.UpdatedAt, g.UpdatedBy
	}
	return out
}

func (h *AIMaskingHandler) actx(r *http.Request) auditapp.AuditContext {
	ctx := r.Context()
	actx := auditapp.AuditContext{
		ActorID: middleware.GetUserID(ctx), ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(ctx),
	}
	if lu := middleware.GetLocalUser(ctx); lu != nil {
		actx.ActorID, actx.ActorEmail = lu.ID().String(), lu.Email()
	}
	return actx
}

func (h *AIMaskingHandler) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, aipolicy.ErrRestricted):
		apierror.New(http.StatusForbidden, aiErrPolicyRestrictedCode,
			"The organization's AI data policy keeps this finding away from AI, so there is nothing to preview.").WriteJSON(w)
	case errors.Is(err, aibundle.ErrEmpty):
		apierror.New(http.StatusUnprocessableEntity, aiErrNothingToSendCode,
			"Nothing of this finding may be sent under this data class.").WriteJSON(w)
	case errors.Is(err, tenantai.ErrPreviewUnavailable):
		apierror.ServiceUnavailable("The preview is not available on this server.").WriteJSON(w)
	case errors.Is(err, tenant.ErrAIConnectionChanged):
		apierror.New(http.StatusConflict, aiErrConnectionChangedCode, "The connection has changed. Look at it again.").WriteJSON(w)
	case errors.Is(err, tenantai.ErrRealDataFirst):
		apierror.Conflict("Turn on real data first.").WriteJSON(w)
	case errors.Is(err, tenantai.ErrRealDataUnavailable), errors.Is(err, tenantai.ErrEvidenceUnavailable):
		apierror.ServiceUnavailable("This setting is not available on this server.").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Finding").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(easmValidationMessage(err)).WriteJSON(w)
	default:
		h.logger.Error("ai masking failed", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to process the AI masking policy").WriteJSON(w)
	}
}

func decodeAIMaskingJSON[T any](w http.ResponseWriter, r *http.Request, v *validator.Validator, limit int64) (T, bool) {
	var req T
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return req, false
	}
	if err := v.Validate(req); err != nil {
		apierror.BadRequest("Invalid request: check the fields and their lengths").WriteJSON(w)
		return req, false
	}
	return req, true
}

// Get handles GET /api/v1/organization/settings/ai/masking
// @Summary      Read the organization's AI masking policy
// @Description  Which classes of values (hosts, IP addresses, e-mail addresses, user names, URL parameters, organization names, ticket ids) are replaced by placeholders before internal finding data reaches an AI model, the subdomain label switch and the extra terms. Secrets are always masked and restricted data is always masked in full. Owners and administrators.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIMaskingResponse
// @Router       /organization/settings/ai/masking [get]
func (h *AIMaskingHandler) Get(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	v, err := h.store.GetMasking(r.Context(), tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIMaskingResponse(v))
}

// Update handles PUT /api/v1/organization/settings/ai/masking
// @Summary      Change the organization's AI masking policy
// @Description  Replaces the policy: the classes left readable in internal data (off), the subdomain label switch and the extra terms (at most 200, 3 to 128 characters each). Owners and administrators; needs a recent sign-in; audited (a change that masks less is flagged; term values are never logged).
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body UpdateAIMaskingRequest true "Policy"
// @Success      200  {object}  AIMaskingResponse
// @Failure      400  {object}  apierror.Error
// @Router       /organization/settings/ai/masking [put]
func (h *AIMaskingHandler) Update(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	req, ok := decodeAIMaskingJSON[UpdateAIMaskingRequest](w, r, h.validator, 64<<10)
	if !ok {
		return
	}
	v, err := h.store.SaveMasking(r.Context(), tenantID,
		tenantai.MaskingUpdate{Off: req.Off, MaskSubdomainLabels: req.MaskSubdomainLabels, Terms: req.Terms}, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIMaskingResponse(v))
}

// Preview handles POST /api/v1/organization/settings/ai/masking/preview
// @Summary      Preview what the AI would see for one finding
// @Description  Builds the real context bundle for a finding the caller can read, under the organization's masking policy and AI data policy, and returns the masked text, the placeholders with their class (never their values) and the fields sent and withheld. Nothing is sent to a model and the mapping is discarded. Owners and administrators; audited.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body PreviewAIMaskingRequest true "Finding"
// @Success      200  {object}  AIMaskingPreviewResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      422  {object}  apierror.Error
// @Router       /organization/settings/ai/masking/preview [post]
func (h *AIMaskingHandler) Preview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.GetTenantID(ctx)
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	req, ok := decodeAIMaskingJSON[PreviewAIMaskingRequest](w, r, h.validator, 4<<10)
	if !ok {
		return
	}
	p, err := h.store.PreviewMasking(ctx, tenantai.PreviewInput{
		TenantID: tenantID, FindingID: req.FindingID, UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx),
		DataClass: req.DataClass,
	}, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIMaskingPreviewResponse{Text: p.Text, FieldsSent: p.FieldsSent, FieldsWithheld: p.FieldsWithheld, DataClass: p.DataClass,
		Placeholders: make([]AIMaskingPlaceholder, 0, len(p.Placeholders))}
	for _, ph := range p.Placeholders {
		out.Placeholders = append(out.Placeholders, AIMaskingPlaceholder{Token: ph.Token, Class: string(ph.Class)})
	}
	writeJSON(w, http.StatusOK, out)
}

// AllowRealData handles POST /api/v1/organization/settings/ai/masking/real-data
// @Summary      Send real data to the organization's own AI model
// @Description  Lets the organization's own OpenAI-compatible model get names, addresses, people and code from findings as they are; secret values stay masked. The body names the provider and address the person confirmed and the version of the connection that was shown: when the saved ones differ, or the version is missing, 409. The platform's model can get real data only while the platform administrator has marked it as internal; the body then names that mark instead. Never offered for a named hosted provider or AI workers. Changing the source, provider or address, or the end of the mark, ends it. Owners and administrators; needs a recent sign-in; audited critical, and owners and administrators are told.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body AllowAIRealDataRequest true "Confirmed connection"
// @Success      200  {object}  AIMaskingResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /organization/settings/ai/masking/real-data [post]
func (h *AIMaskingHandler) AllowRealData(w http.ResponseWriter, r *http.Request) {
	h.allowReal(w, r, h.store.AllowRealData)
}

// AllowRealSecrets handles POST /api/v1/organization/settings/ai/masking/real-data/secrets
// @Summary      Send secret values to the organization's own AI model too
// @Description  A second choice, possible only while real data is on: passwords, keys and tokens in the title or description of a finding are sent as they are. Those in lines of code, in what a scanner recorded and in its message or advice go to no model. A value the model repeats is removed from every answer, comment, stored result and log line. Same gates as real data.
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body AllowAIRealDataRequest true "Confirmed connection"
// @Success      200  {object}  AIMaskingResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /organization/settings/ai/masking/real-data/secrets [post]
func (h *AIMaskingHandler) AllowRealSecrets(w http.ResponseWriter, r *http.Request) {
	h.allowReal(w, r, h.store.AllowRealSecrets)
}

func (h *AIMaskingHandler) allowReal(w http.ResponseWriter, r *http.Request,
	allow func(context.Context, string, tenantai.RealDataInput, auditapp.AuditContext) (tenantai.MaskingView, error)) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	req, ok := decodeAIMaskingJSON[AllowAIRealDataRequest](w, r, h.validator, 4<<10)
	if !ok {
		return
	}
	v, err := allow(r.Context(), tenantID,
		tenantai.RealDataInput{Provider: req.Provider, BaseURL: req.BaseURL, Model: req.Model, Mark: req.Mark, Version: req.Version, UnderOurControl: req.UnderOurControl}, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIMaskingResponse(v))
}

// StopRealData handles DELETE /api/v1/organization/settings/ai/masking/real-data
// @Summary      Mask what the organization's own AI model gets again
// @Description  Turns real data and secret values off from the next model call on. One click, no recent sign-in. Owners and administrators; audited.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIMaskingResponse
// @Router       /organization/settings/ai/masking/real-data [delete]
func (h *AIMaskingHandler) StopRealData(w http.ResponseWriter, r *http.Request) {
	h.stopReal(w, r, false)
}

// StopRealSecrets handles DELETE /api/v1/organization/settings/ai/masking/real-data/secrets
// @Summary      Stop sending secret values to the organization's own AI model
// @Description  Real data stays on; secret values are masked from the next model call on. One click, no recent sign-in. Owners and administrators; audited.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIMaskingResponse
// @Router       /organization/settings/ai/masking/real-data/secrets [delete]
func (h *AIMaskingHandler) StopRealSecrets(w http.ResponseWriter, r *http.Request) {
	h.stopReal(w, r, true)
}

func (h *AIMaskingHandler) stopReal(w http.ResponseWriter, r *http.Request, secretsOnly bool) {
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	v, err := h.store.StopRealData(r.Context(), tenantID, secretsOnly, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIMaskingResponse(v))
}
