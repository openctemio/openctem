package handler

// What a person sees before creating a ticket from a finding
// (docs/specs/ticket-options.md).

import (
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SetTicketOptions wires the options of a finding's ticket (nil: the route is
// not served).
func (h *JiraWebhookHandler) SetTicketOptions(o *jira.OptionsService) { h.options = o }

// HasTicketOptions reports whether the ticket options route is served.
func (h *JiraWebhookHandler) HasTicketOptions() bool { return h != nil && h.options != nil }

// GetTicketOptions handles GET /api/v1/findings/{id}/ticket-options.
//
//	@Summary		Where a finding's ticket goes and what is sent
//	@Description	The destination the rules choose, the other projects the organization uses for tickets with their issue types, the tickets the finding has already, and the fields the chosen destination would receive. Name integration_id and project_key together to see another destination. refusal says why the finding cannot be sent. No tracker is asked. Behind the finding's data scope.
//	@Tags			Findings
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id				path	string	true	"Finding ID"
//	@Param			integration_id	query	string	false	"Integration ID"
//	@Param			project_key		query	string	false	"Project key"
//	@Param			issue_type_id	query	string	false	"Issue type ID"
//	@Param			issue_type		query	string	false	"Issue type name"
//	@Success		200	{object}	jira.TicketOptions
//	@Failure		400	{object}	apierror.Error
//	@Failure		403	{object}	apierror.Error
//	@Failure		404	{object}	apierror.Error
//	@Router			/findings/{id}/ticket-options [get]
func (h *JiraWebhookHandler) GetTicketOptions(w http.ResponseWriter, r *http.Request) {
	tid, fid, ok := h.linkIDs(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	o, err := h.options.ForFinding(r.Context(), tid, fid, jira.TicketDestination{IntegrationID: q.Get("integration_id"),
		ProjectKey: q.Get("project_key"), IssueTypeID: q.Get("issue_type_id"), IssueType: q.Get("issue_type")})
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, o)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("finding").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.SafeBadRequest(err).WriteJSON(w)
	default:
		h.logger.Error("ticket options failed", "error", logger.SanitizeError(err))
		apierror.InternalServerError("internal server error").WriteJSON(w)
	}
}
