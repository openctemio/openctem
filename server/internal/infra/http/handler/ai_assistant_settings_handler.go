package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	authapp "github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/tenantai"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/ailimit"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// The organization's in-product assistant settings
// (docs/architecture/ai-assistant.md).

// AIAssistantStore reads and changes the assistant settings (*tenantai.Service).
type AIAssistantStore interface {
	Assistant(ctx context.Context, tenantID string) (assistant.Settings, error)
	RestrictedOffered(ctx context.Context, tenantID string) (bool, error)
	SaveAssistant(ctx context.Context, tenantID string, in assistant.Settings, actx auditapp.AuditContext, may ailimit.Authority) (tenantai.AssistantView, error)
}

// AIAssistantSettingsResponse is the organization's assistant settings.
type AIAssistantSettingsResponse struct {
	Enabled       bool       `json:"enabled"`
	Ceiling       string     `json:"ceiling"`
	KeepPrompts   bool       `json:"keep_prompts"`
	RetentionDays int        `json:"retention_days"`
	HourlyLimit   int        `json:"hourly_limit"`
	DailyLimit    int        `json:"daily_limit"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
	UpdatedBy     string     `json:"updated_by,omitempty"`
	// RestrictedOffered: restricted can be chosen: the organization uses its own
	// provider, or the platform's model is marked as internal.
	RestrictedOffered bool `json:"restricted_offered"`
	// RestrictedEnded: restricted is stored and does not count for the AI connection
	// in use, so internal is in force until it is chosen for this one.
	RestrictedEnded bool `json:"restricted_ended,omitempty"`
	// Loosened lists what the change just saved loosened (on a save).
	Loosened []string `json:"loosened,omitempty"`
}

// UpdateAIAssistantSettingsRequest replaces the assistant settings.
type UpdateAIAssistantSettingsRequest struct {
	Enabled       bool   `json:"enabled"`
	Ceiling       string `json:"ceiling" validate:"required,oneof=public internal restricted"`
	KeepPrompts   bool   `json:"keep_prompts"`
	RetentionDays int    `json:"retention_days" validate:"min=1,max=365"`
	HourlyLimit   int    `json:"hourly_limit" validate:"min=0,max=100000"`
	DailyLimit    int    `json:"daily_limit" validate:"min=0,max=100000"`
}

// aiErrRestrictedNeedsOwnProviderCode refuses restricted data on a platform model
// that is not marked as internal.
const aiErrRestrictedNeedsOwnProviderCode apierror.Code = "AI_RESTRICTED_NEEDS_OWN_PROVIDER"

func writeRestrictedNotOffered(w http.ResponseWriter) {
	apierror.New(http.StatusBadRequest, aiErrRestrictedNeedsOwnProviderCode,
		"Restricted data is sent only to your organization's own AI provider, or to a platform model marked as internal.").WriteJSON(w)
}

func toAIAssistantSettingsResponse(s assistant.Settings, offered bool, loosened []string) AIAssistantSettingsResponse {
	return AIAssistantSettingsResponse{
		Enabled: s.Enabled, Ceiling: string(s.Ceiling), KeepPrompts: s.KeepPrompts, RetentionDays: s.RetentionDays,
		HourlyLimit: s.HourlyLimit, DailyLimit: s.DailyLimit, UpdatedAt: s.UpdatedAt, UpdatedBy: s.UpdatedBy,
		RestrictedOffered: offered, RestrictedEnded: s.RestrictedEnded,
		Loosened: loosened,
	}
}

func (h *AISettingsHandler) assistantStore(w http.ResponseWriter, r *http.Request) (AIAssistantStore, string, bool) {
	store, ok := h.store.(AIAssistantStore)
	if !ok {
		apierror.NotFound("Assistant settings").WriteJSON(w)
		return nil, "", false
	}
	tenantID := middleware.GetTenantID(r.Context())
	if tenantID == "" {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return nil, "", false
	}
	return store, tenantID, true
}

// GetAssistant handles GET /api/v1/organization/settings/ai/assistant
// @Summary      Read the assistant settings
// @Description  Whether members can ask the in-product assistant, the most sensitive data class sent to the AI provider, whether the text sent is kept with each answer, how long conversations are kept, and the questions one person may ask an hour and a day (0 = unlimited). Needs settings:read, ai_settings:read or ai_settings:limit.
// @Tags         Tenants
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIAssistantSettingsResponse
// @Router       /organization/settings/ai/assistant [get]
func (h *AISettingsHandler) GetAssistant(w http.ResponseWriter, r *http.Request) {
	store, tenantID, ok := h.assistantStore(w, r)
	if !ok {
		return
	}
	s, err := store.Assistant(r.Context(), tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.writeAssistant(w, r, store, tenantID, s, nil)
}

// UpdateAssistant handles PUT /api/v1/organization/settings/ai/assistant
// @Summary      Change the assistant settings
// @Description  Replaces the assistant settings. Turning the assistant on, raising the data class, keeping the text sent, a longer retention or higher limits needs a recent sign-in (403 STEP_UP_REQUIRED), is audited critical and every owner and administrator is told; the opposite changes apply at once. Data class restricted is accepted only for the organization's own AI provider or a platform model marked as internal (400 AI_RESTRICTED_NEEDS_OWN_PROVIDER), and falls back to internal when the provider, address or model changes. Turning off and lowering needs ai_settings:limit; the rest is for owners and administrators (403 AI_LOOSENING_ADMIN).
// @Tags         Tenants
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body UpdateAIAssistantSettingsRequest true "Settings"
// @Success      200  {object}  AIAssistantSettingsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Router       /organization/settings/ai/assistant [put]
func (h *AISettingsHandler) UpdateAssistant(w http.ResponseWriter, r *http.Request) {
	store, tenantID, ok := h.assistantStore(w, r)
	if !ok {
		return
	}
	var req UpdateAIAssistantSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		apierror.BadRequest("Invalid request: ceiling is public, internal or restricted; retention_days is 1 to 365; limits are 0 (unlimited) to 100000").WriteJSON(w)
		return
	}
	v, err := store.SaveAssistant(r.Context(), tenantID, assistant.Settings{
		Enabled: req.Enabled, Ceiling: aidom.DataClass(req.Ceiling), KeepPrompts: req.KeepPrompts,
		RetentionDays: req.RetentionDays, HourlyLimit: req.HourlyLimit, DailyLimit: req.DailyLimit,
	}, h.actx(r), aiAuthority(r.Context()))
	if err != nil {
		if middleware.WriteStepUpError(w, aiStepUpErr(err), authapp.StepUpWindow) {
			return
		}
		switch { //errmap:ok two refusals with their own sentence and code; the rest goes through h.fail
		case errors.Is(err, tenantai.ErrNoActor):
			apierror.Forbidden("A signed-in owner or administrator must make this change.").WriteJSON(w)
		case errors.Is(err, tenantai.ErrRestrictedNotOffered):
			writeRestrictedNotOffered(w)
		default:
			h.fail(w, err)
		}
		return
	}
	h.writeAssistant(w, r, store, tenantID, v.Settings, v.Loosened)
}

func (h *AISettingsHandler) writeAssistant(w http.ResponseWriter, r *http.Request, store AIAssistantStore, tenantID string, s assistant.Settings, loosened []string) {
	offered, err := store.RestrictedOffered(r.Context(), tenantID)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAIAssistantSettingsResponse(s, offered, loosened))
}
