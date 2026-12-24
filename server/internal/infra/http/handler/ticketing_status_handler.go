package handler

// Whether ticketing connections work
// (docs/specs/ticketing-connection-page.md).

import (
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SetConnectionStatus wires the state of the connections (nil: the routes are
// not served).
func (h *TicketMappingHandler) SetConnectionStatus(s *jira.StatusService) { h.status = s }

// HasConnectionStatus reports whether the status routes are served.
func (h *TicketMappingHandler) HasConnectionStatus() bool { return h != nil && h.status != nil }

// TicketingStatusResponse is the state of every Jira connection.
type TicketingStatusResponse struct {
	Connections []jira.ConnectionStatus `json:"connections"`
}

// presentStatus drops what the caller may not see (the number of waiting
// findings counts the whole organization, and the last ticket may belong to a
// finding outside the caller's data scope: without integrations:manage only
// its time is left) and logs the rights the console has no name for.
func (h *TicketMappingHandler) presentStatus(r *http.Request, s *jira.ConnectionStatus) {
	if !middleware.HasPermission(r.Context(), permission.IntegrationsManage.String()) {
		for i := range s.Lines {
			s.Lines[i].Waiting, s.Lines[i].TicketKey, s.Lines[i].TicketURL = 0, "", ""
		}
	}
	if len(s.UnknownRights) > 0 {
		names := make([]string, 0, len(s.UnknownRights))
		for _, n := range s.UnknownRights {
			names = append(names, logger.SanitizeValue(n))
		}
		h.logger.Warn("the connection test names rights the console does not know", "integration_id", s.IntegrationID, "rights", names)
	}
}

// ListTicketingStatus handles GET /api/v1/integrations/ticketing-status.
//
//	@Summary		Whether each Jira connection works
//	@Description	The state of every Jira connection of the organization, line by line: login, rights, changes both ways, last ticket and last problem. No tracker is asked. Without integrations:manage the last ticket has only its time, and the number of waiting findings is left out. check_due: the newest proof of the login is older than 24 hours, or there is none.
//	@Tags			Integrations
//	@Produce		json
//	@Security		BearerAuth
//	@Success		200	{object}	TicketingStatusResponse
//	@Router			/integrations/ticketing-status [get]
func (h *TicketMappingHandler) ListTicketingStatus(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(r)
	if !ok {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	list, err := h.status.List(r.Context(), tid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "integration")
		return
	}
	for i := range list {
		h.presentStatus(r, &list[i])
	}
	writeJSON(w, http.StatusOK, TicketingStatusResponse{Connections: list})
}

// GetTicketingStatus handles GET /api/v1/integrations/{id}/ticketing-status.
//
//	@Summary		Whether one Jira connection works
//	@Description	The state of the connection, line by line, and the projects tickets go to with what Jira receives there (title_only, summary or full). No tracker is asked. Without integrations:manage the last ticket has only its time, and the number of waiting findings is left out.
//	@Tags			Integrations
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id	path		string	true	"Integration ID"
//	@Success		200	{object}	jira.ConnectionStatus
//	@Failure		404	{object}	apierror.Error
//	@Router			/integrations/{id}/ticketing-status [get]
func (h *TicketMappingHandler) GetTicketingStatus(w http.ResponseWriter, r *http.Request) {
	tid, iid, ok := h.policyTarget(w, r)
	if !ok {
		return
	}
	s, err := h.status.Get(r.Context(), tid, iid)
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "integration")
		return
	}
	h.presentStatus(r, &s)
	writeJSON(w, http.StatusOK, s)
}
