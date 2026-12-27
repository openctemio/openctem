package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/credential"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// RevealLimiter counts per person.
type RevealLimiter interface {
	Allow(ctx context.Context, userID shared.ID) (bool, error)
}

// RevealNotifier tells the administrators of an organization
// (*tenant.TenantService).
type RevealNotifier interface {
	NotifyAdminsAuditMsg(ctx context.Context, tenantID shared.ID, msg *notificationdom.Message, title, body string)
}

// SetRevealLimit bounds how many leaked values one person may show. notices
// allows one message to the administrators per person per window. Without a
// limiter nothing is revealed.
func (h *CredentialImportHandler) SetRevealLimit(reveals, notices RevealLimiter, n RevealNotifier) {
	h.reveals, h.revealNotices, h.revealNotifier = reveals, notices, n
}

// RevealCredentialRequest names which value to show.
type RevealCredentialRequest struct {
	// Field is one of hidden_fields; empty shows the leaked password itself.
	Field string `json:"field,omitempty" example:"recovery_code"`
}

// RevealCredentialResponse carries one leaked credential's plaintext secret.
type RevealCredentialResponse struct {
	ID string `json:"id"`
	// Field is the extra field shown; empty for the password itself.
	Field       string `json:"field,omitempty"`
	SecretValue string `json:"secret_value"`
}

const maxRevealFieldName = 200

// RevealSecret handles POST /api/v1/credentials/{id}/reveal
// @Summary Reveal a leaked credential's secret
// @Description Returns the plaintext secret of one leaked credential, or one of its hidden extra fields. Requires findings:credentials:reveal and a recent sign-in; every call is written to the audit log before the secret is returned, and the call fails if it cannot be audited. One person may show 20 values in 10 minutes; after that the answer is 429 and the administrators are told.
// @Tags Credentials
// @Accept json
// @Produce json
// @Param id path string true "Credential ID"
// @Param request body RevealCredentialRequest false "Which value to show"
// @Success 200 {object} RevealCredentialResponse
// @Failure 400 {object} apierror.Error
// @Failure 401 {object} apierror.Error
// @Failure 403 {object} apierror.Error
// @Failure 404 {object} apierror.Error
// @Failure 429 {object} apierror.Error
// @Failure 503 {object} apierror.Error
// @Router /credentials/{id}/reveal [post]
func (h *CredentialImportHandler) RevealSecret(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	tenantID := middleware.MustGetTenantID(r.Context())
	id := r.PathValue("id")
	if id == "" {
		apierror.BadRequest("missing credential id").WriteJSON(w)
		return
	}
	var req RevealCredentialRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) ||
		len(req.Field) > maxRevealFieldName {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	userID, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err != nil {
		apierror.Forbidden("Only a person may show a leaked password").WriteJSON(w)
		return
	}
	if h.audit == nil || h.reveals == nil {
		apierror.ServiceUnavailable("Credential reveal is unavailable").WriteJSON(w)
		return
	}

	item, err := h.service.GetByID(r.Context(), tenantID, id)
	if err != nil {
		apierror.NotFound("Credential").WriteJSON(w)
		return
	}
	allowed, err := h.reveals.Allow(r.Context(), userID)
	if err != nil {
		h.logger.Error("credential reveal refused: limit not readable", "error", logger.SanitizeError(err), "id", id)
		apierror.ServiceUnavailable("Credential reveal is unavailable").WriteJSON(w)
		return
	}
	if !allowed {
		h.revealLimitReached(r, tenantID, userID, id)
		apierror.TooManyRequests(fmt.Sprintf("You have shown %d leaked passwords in %d minutes. Try again later.",
			integration.MaxRevealsPerPerson, int(integration.RevealWindow.Minutes()))).WriteJSON(w)
		return
	}
	secret, err := h.service.RevealSecret(r.Context(), tenantID, id, req.Field)
	switch {
	case err == nil:
	case errors.Is(err, integration.ErrNoSecret):
		apierror.NotFound("credential has no stored secret").WriteJSON(w)
		return
	case errors.Is(err, credential.ErrSecretUnreadable):
		h.logger.Error("leaked credential secret cannot be decrypted", "id", id, "tenant_id", tenantID)
		apierror.InternalServerError("secret cannot be decrypted").WriteJSON(w)
		return
	default:
		h.logger.Error("failed to reveal credential", "error", err, "id", id)
		apierror.NotFound("Credential").WriteJSON(w)
		return
	}

	if err := h.auditReveal(r, id, item.Identifier, req.Field); err != nil {
		h.logger.Error("credential reveal refused: audit not recorded", "error", err, "id", id)
		apierror.ServiceUnavailable("Credential reveal is unavailable").WriteJSON(w)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(RevealCredentialResponse{ID: id, Field: req.Field, SecretValue: secret})
}

// auditReveal records that the caller was shown one plaintext value of one
// leaked credential. The event is written before the value is sent; an error
// means it must not be sent.
func (h *CredentialImportHandler) auditReveal(r *http.Request, id, identifier, field string) error {
	event := auditapp.NewSuccessEvent(auditdom.ActionCredentialRevealed, auditdom.ResourceTypeCredential, id).
		WithResourceName(identifier).
		WithMessage(fmt.Sprintf("Leaked credential secret revealed: %s", identifier)).
		WithSeverity(auditdom.SeverityHigh)
	if field != "" {
		event = event.WithMetadata("field", field)
	}
	return h.audit.LogEvent(r.Context(), h.buildAuditContext(r), event)
}

// revealLimitReached records that a person ran into the limit and tells the
// administrators, once per person per window.
func (h *CredentialImportHandler) revealLimitReached(r *http.Request, tenantID string, userID shared.ID, id string) {
	ctx := r.Context()
	if h.revealNotices != nil {
		if first, err := h.revealNotices.Allow(ctx, userID); err == nil && !first {
			return
		}
	}
	event := auditapp.NewFailureEvent(auditdom.ActionCredentialRevealed, auditdom.ResourceTypeCredential, id,
		errors.New("limit of leaked passwords shown per person reached")).WithSeverity(auditdom.SeverityHigh)
	if err := h.audit.LogEvent(ctx, h.buildAuditContext(r), event); err != nil {
		h.logger.Error("credential reveal limit not audited", "error", logger.SanitizeError(err), "id", id)
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil || h.revealNotifier == nil {
		return
	}
	limit, minutes := integration.MaxRevealsPerPerson, int(integration.RevealWindow.Minutes())
	h.revealNotifier.NotifyAdminsAuditMsg(ctx, tid,
		notificationdom.Msg("credentials.reveal_limit", "limit", limit, "minutes", minutes),
		"Many leaked passwords shown",
		fmt.Sprintf("One person showed %d leaked passwords in %d minutes and was stopped. The audit log says who and which accounts.", limit, minutes))
}
