package handler

// "Start response" on an emerging-threat alert
// (docs/architecture/emerging-threat-alerts.md, "Start response"): a preview
// of the remediation campaign and tasks a start creates, and the start. The
// organization comes from the token; the alert and its findings are read in
// the caller's data scope (404 for an alert with no asset in scope), and the
// campaign and task services apply the caller's scope as for a manual
// create.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/audit"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	"github.com/openctemio/openctem/server/internal/app/threatresponse"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SetResponse wires "Start response". Without it both routes answer 404.
func (h *EmergingThreatHandler) SetResponse(svc *threatresponse.Service) { h.response = svc }

// EmergingThreatResponseRequest starts a response.
type EmergingThreatResponseRequest struct {
	// DueDate (YYYY-MM-DD, today or later) replaces the suggested due date:
	// the campaign's due date, which caps every task's deadline, or the
	// single task's deadline.
	DueDate string `json:"due_date,omitempty"`
}

// PreviewResponse handles GET /api/v1/emerging-threats/{id}/response.
// @Summary      Preview the response to an alert
// @Description  The remediation work "Start response" would create from the alert's open findings in the caller's scope: one task per owner (the asset's owner team, else owner person, else "No owner"), in a campaign when there are two or more owners or a P0 finding. Findings already in a task are listed as skipped. When the alert already has a response, existing names it and nothing else is planned.
// @Tags         Emerging threats
// @Produce      json
// @Security     BearerAuth
// @Param        id   path string true "Alert id"
// @Success      200  {object}  threatresponse.Plan
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /emerging-threats/{id}/response [get]
func (h *EmergingThreatHandler) PreviewResponse(w http.ResponseWriter, r *http.Request) {
	tid, scope, ok := h.scope(w, r)
	if !ok {
		return
	}
	id, ok := h.responseTarget(w, r)
	if !ok {
		return
	}
	p, err := h.response.Preview(r.Context(), tid, scope, id)
	if err != nil {
		h.writeResponseErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// StartResponse handles POST /api/v1/emerging-threats/{id}/response.
// @Summary      Start the response to an alert
// @Description  Creates the planned remediation work: a campaign with one task per owner, or a single task. Audited. An alert has one response: when it already has one, nothing is created and the answer (200, already_existed) names it. A task that cannot be created is listed in failed with its reason; the others are kept.
// @Tags         Emerging threats
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id    path string true "Alert id"
// @Param        body  body EmergingThreatResponseRequest false "Due date"
// @Success      200  {object}  threatresponse.Result
// @Success      201  {object}  threatresponse.Result
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /emerging-threats/{id}/response [post]
func (h *EmergingThreatHandler) StartResponse(w http.ResponseWriter, r *http.Request) {
	tid, scope, ok := h.scope(w, r)
	if !ok {
		return
	}
	id, ok := h.responseTarget(w, r)
	if !ok {
		return
	}
	actor, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err != nil {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req EmergingThreatResponseRequest
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	res, err := h.response.Start(r.Context(), threatresponse.StartInput{
		TenantID: tid, Scope: scope, AlertID: id, ActorID: actor, DueDate: req.DueDate,
		CanExtendOwnerAccess: middleware.HasPermission(r.Context(), permission.FindingsAssign.String()),
	}, audit.AuditContext{
		TenantID: tid.String(), ActorID: actor.String(), ActorEmail: auditActorEmail(r.Context()),
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	})
	if err != nil {
		h.writeResponseErr(w, err)
		return
	}
	status := http.StatusCreated
	if res.AlreadyExisted {
		status = http.StatusOK
	}
	writeJSON(w, status, res)
}

func (h *EmergingThreatHandler) responseTarget(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	if h.response == nil {
		apierror.NotFound("Emerging threat").WriteJSON(w)
		return shared.ID{}, false
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Emerging threat").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func (h *EmergingThreatHandler) writeResponseErr(w http.ResponseWriter, err error) {
	// Fixed sentences only: a lower layer's error text never reaches the
	// person (docs/architecture/error-responses.md).
	if _, ok := remediationapp.AsOwnerAccessError(err); ok {
		apierror.New(http.StatusUnprocessableEntity, "OWNER_NEEDS_ACCESS",
			"An owner cannot see some of these findings. Give them access, then start again.").WriteJSON(w)
		return
	}
	switch {
	case errors.Is(err, threatalert.ErrNotFound):
		apierror.NotFound("Emerging threat").WriteJSON(w)
	case errors.Is(err, threatalert.ErrResponseStarting):
		apierror.Conflict("A response for this alert is being started. Try again in a moment.").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict("Some findings changed while the response was starting. Try again.").WriteJSON(w)
	case errors.Is(err, threatresponse.ErrRemediationOff):
		apierror.Forbidden("Remediation is turned off for this organization.").WriteJSON(w)
	case errors.Is(err, shared.ErrForbidden):
		apierror.Forbidden("You cannot start a response for this alert.").WriteJSON(w)
	case errors.Is(err, threatalert.ErrResponseNothingToPlan):
		apierror.BadRequest("Every open finding of this alert is already in a remediation task.").WriteJSON(w)
	case errors.Is(err, threatalert.ErrResponseDueInPast):
		apierror.BadRequest("The due date cannot be in the past.").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("The response could not be started. Check the due date (YYYY-MM-DD) and try again.").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Emerging threat").WriteJSON(w)
	default:
		h.logger.Error("emerging threat response", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Starting the response failed").WriteJSON(w)
	}
}
