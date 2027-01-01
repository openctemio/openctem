package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MCPConfirmation is a change an AI application asked for, as the
// confirmation page shows it (docs/specs/agent-press.md).
type MCPConfirmation struct {
	ID         string `json:"id"`
	Tool       string `json:"tool"`
	Summary    string `json:"summary"`
	ClientName string `json:"client_name"`
	// Status is pending, denied, running, used (carried out: see Result),
	// expired, or unknown when the server stopped while it ran.
	Status string `json:"status"`
	// Digest is the version of the change; Confirm sends it back.
	Digest string `json:"digest"`
	// Result is what became of it, once it was carried out.
	Result *ActResult `json:"result,omitempty"`
	// OwnSettingAsks: it waits only because the person asks to be asked.
	OwnSettingAsks bool      `json:"own_setting_asks,omitempty"`
	Expired        bool      `json:"expired"`
	ExpiresAt      time.Time `json:"expires_at"`
	// SummaryCode is the summary as a stable code (mcp.add_finding_comment)
	// that the web words in the reader's language, with SummaryParams as its
	// values (finding, severity, content, client_visible; for mcp.report_fix the
	// count, the ids by severity, examples, what stays as it is by reason and
	// what follows). Absent on older
	// confirmations: Summary is the text to show.
	SummaryCode   string         `json:"summary_code,omitempty"`
	SummaryParams map[string]any `json:"summary_params,omitempty"`
}

func (h *MCPConnectionsHandler) confirmationCaller(r *http.Request) (tenantID, userID, id shared.ID, ok bool) {
	t, u, ok := h.caller(r)
	if !ok {
		return t, u, id, false
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	return t, u, id, err == nil
}

// GetConfirmation serves GET /api/v1/mcp-access/confirmations/{id}.
// @Summary      Read a write action waiting for your confirmation
// @Description  What an AI application asked to change, described by the server. Only the person the connection belongs to sees it; for anyone else it is not found.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Confirmation id"
// @Success      200  {object}  MCPConfirmation
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/confirmations/{id} [get]
func (h *MCPConnectionsHandler) GetConfirmation(w http.ResponseWriter, r *http.Request) {
	tenantID, userID, id, ok := h.confirmationCaller(r)
	if !ok {
		apierror.NotFound("Confirmation").WriteJSON(w)
		return
	}
	v, err := h.svc.GetConfirmation(r.Context(), tenantID, userID, id)
	if err != nil {
		h.confirmationError(w, err)
		return
	}
	out := toMCPConfirmation(v)
	out.OwnSettingAsks = h.presser != nil && h.presser.OwnSettingAsks(r, v)
	noStoreJSON(w, http.StatusOK, out)
}

func toMCPConfirmation(v *mcpoauthapp.ConfirmationView) MCPConfirmation {
	out := MCPConfirmation{
		ID: v.ID.String(), Tool: v.Tool, Summary: v.Summary, ClientName: v.ClientName, Status: confirmationState(v), Digest: v.ViewDigest,
		Expired: v.Expired, ExpiresAt: v.ExpiresAt, SummaryCode: v.SummaryCode, SummaryParams: v.SummaryParams,
	}
	if v.Status == mcpoauth.ConfirmationUsed || v.Status == mcpoauth.ConfirmationDenied {
		// Answered: the person may have lost access to what it was about.
		out.Summary, out.SummaryCode, out.SummaryParams = "", "", nil
	}
	var res ActResult
	if len(v.Result) > 0 && json.Unmarshal(v.Result, &res) == nil {
		res.Answer = nil // for the application
		out.Result = &res
	}
	return out
}

// MCPConfirmationRecords are the records of a waiting change.
type MCPConfirmationRecords struct {
	Records []ChangeItem `json:"records"`
}

// GetConfirmationRecords serves GET /api/v1/mcp-access/confirmations/{id}/records.
// @Summary      Read every record of a change waiting for your confirmation
// @Description  Each record with its values before and after, as they will be written. Only while the change waits, and only for the person it belongs to.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Param        id   path      string  true  "Confirmation id"
// @Success      200  {object}  MCPConfirmationRecords
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/confirmations/{id}/records [get]
func (h *MCPConnectionsHandler) GetConfirmationRecords(w http.ResponseWriter, r *http.Request) {
	tenantID, userID, id, ok := h.confirmationCaller(r)
	if !ok {
		apierror.NotFound("Confirmation").WriteJSON(w)
		return
	}
	v, err := h.svc.GetConfirmation(r.Context(), tenantID, userID, id)
	if err == nil && !v.Waits() {
		err = mcpoauth.ErrNotFound
	}
	if err != nil {
		h.confirmationError(w, err)
		return
	}
	items, err := storedItems(v.Items)
	if err != nil {
		h.confirmationError(w, err)
		return
	}
	noStoreJSON(w, http.StatusOK, MCPConfirmationRecords{Records: append([]ChangeItem{}, items...)})
}

// ApproveConfirmationRequest is the body of a press on Confirm.
type ApproveConfirmationRequest struct {
	// Digest is the digest of the confirmation the person saw.
	Digest string `json:"digest"`
	// Records are the ids of the records the person chose; the others stay as
	// they are. Absent: all. An empty list or an id the change does not have
	// is refused and nothing is done.
	Records []string `json:"records,omitempty"`
}

// maxApproveBody holds the 200 ids of the largest change.
const maxApproveBody = 16 << 10

// ApproveConfirmation serves POST /api/v1/mcp-access/confirmations/{id}/approve.
// @Summary      Confirm a change and carry it out
// @Description  Carries out exactly the change that was shown, once, with the rights the connection has now, and answers with its result. "records" picks some records of a change that allows it; the others stay as they are and are reported as not_chosen. Audited. 409 CONFIRMATION_CHANGED: the change is not what the page showed; nothing was done, and the details hold what differs or, in "confirmation", the change as it is now. 409 CONFIRMATION_ENDED: the connection has ended or may not do this any more. 409 CONFIRMATION_RESTRICTED: the pentest campaign of a finding is closed to AI applications by now. 403 STEP_UP_REQUIRED: this change needs a new sign-in.
// @Tags         MCP
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id    path  string                      true  "Confirmation id"
// @Param        body  body  ApproveConfirmationRequest  true  "The version shown"
// @Success      200  {object}  MCPConfirmation
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error{details=ConfirmationChange}
// @Failure      429  {object}  apierror.Error
// @Router       /mcp-access/confirmations/{id}/approve [post]
func (h *MCPConnectionsHandler) ApproveConfirmation(w http.ResponseWriter, r *http.Request) {
	tenantID, userID, id, ok := h.confirmationCaller(r)
	if !ok || h.presser == nil {
		apierror.NotFound("Confirmation").WriteJSON(w)
		return
	}
	var body ApproveConfirmationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxApproveBody)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	v, err := h.presser.Press(r, tenantID, userID, id, body.Digest, body.Records...)
	if err != nil {
		h.confirmationError(w, err)
		return
	}
	noStoreJSON(w, http.StatusOK, toMCPConfirmation(v))
}

// DenyConfirmation serves POST /api/v1/mcp-access/confirmations/{id}/deny.
// @Summary      Refuse a write action
// @Description  The action will not run. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Confirmation id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/confirmations/{id}/deny [post]
func (h *MCPConnectionsHandler) DenyConfirmation(w http.ResponseWriter, r *http.Request) {
	tenantID, userID, id, ok := h.confirmationCaller(r)
	if !ok {
		apierror.NotFound("Confirmation").WriteJSON(w)
		return
	}
	if err := h.svc.DenyConfirmation(r.Context(), tenantID, userID, id, oauthActor(r)); err != nil {
		h.confirmationError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ConfirmationNow is the change as it is now, for the person to confirm.
type ConfirmationNow struct {
	Confirmation MCPConfirmation `json:"confirmation"`
}

func (h *MCPConnectionsHandler) confirmationError(w http.ResponseWriter, err error) {
	if errors.Is(err, mcpoauth.ErrNotFound) {
		apierror.NotFound("Confirmation").WriteJSON(w)
		return
	}
	if errors.Is(err, errUnknownRecords) {
		apierror.BadRequest("The records chosen are not those of this change").WriteJSON(w)
		return
	}
	if errors.As(err, new(mcpRestrictedError)) {
		apierror.New(http.StatusConflict, codeConfirmationRestricted, "This belongs to a pentest campaign that is closed to AI applications, so nothing was done.").WriteJSON(w)
		return
	}
	var changed *noLongerAsShownError
	if errors.As(err, &changed) {
		e := apierror.New(http.StatusConflict, codeConfirmationChanged, "This changed since the page opened, so nothing was done.")
		switch {
		case changed.View != nil:
			e = e.WithDetails(ConfirmationNow{Confirmation: toMCPConfirmation(changed.View)})
		case changed.Findings != nil:
			e = e.WithDetails(changed.Findings)
		}
		e.WriteJSON(w)
		return
	}
	if errors.Is(err, errPressEnded) {
		apierror.New(http.StatusConflict, codeConfirmationEnded, "The connection has ended or may not do this any more, so nothing was done.").WriteJSON(w)
		return
	}
	if errors.Is(err, mcpoauthapp.ErrRightsUnread) {
		apierror.ServiceUnavailable("Temporarily unavailable: your rights could not be read, so nothing was done. Try again.").WriteJSON(w)
		return
	}
	var limited pressLimitedError
	if errors.As(err, &limited) {
		if limited.Code == mcpErrRateLimited {
			if limited.RetryAfterSeconds > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(limited.RetryAfterSeconds))
			}
			apierror.New(http.StatusTooManyRequests, apierror.CodeRateLimitExceeded, "This application made too many changes, so nothing was done. Try again later.").WriteJSON(w)
			return
		}
		apierror.ServiceUnavailable("The change could not be counted, so nothing was done. Try again.").WriteJSON(w)
		return
	}
	if middleware.WriteStepUpError(w, err, 0) {
		return
	}
	h.log.Error("mcp confirmation", "error", logger.SanitizeError(err))
	apierror.InternalServerError("Could not complete the request").WriteJSON(w)
}
