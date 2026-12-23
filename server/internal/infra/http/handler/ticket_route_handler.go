package handler

// Ticket route endpoints (docs/architecture/ticket-routing.md): the
// organization's ordered route table across its ticketing integrations, and
// where one finding's issue would go.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/pkg/apierror"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// maxTicketRouteBody bounds a route table request (200 routes with long
// condition lists stay well below it).
const maxTicketRouteBody = 1 << 20

// SetTicketRoutes wires the route service (nil: the routes are not served).
func (h *TicketMappingHandler) SetTicketRoutes(s *jira.RouteService) { h.routes = s }

// HasTicketRoutes reports whether the route table routes are served.
func (h *TicketMappingHandler) HasTicketRoutes() bool { return h != nil && h.routes != nil }

// SetTicketRoutes wires the route service for a finding's route.
func (h *JiraWebhookHandler) SetTicketRoutes(s *jira.RouteService) { h.routes = s }

// HasTicketRoutes reports whether a finding's route is served.
func (h *JiraWebhookHandler) HasTicketRoutes() bool { return h != nil && h.routes != nil }

// TicketRoutesRequest replaces the whole table.
type TicketRoutesRequest struct {
	Routes []ticketroute.Route `json:"routes"`
	// Revision is the table's revision the editor loaded (0: never saved).
	Revision int64 `json:"revision"`
}

// TicketRouteTestRequest asks where a finding goes with draft routes.
type TicketRouteTestRequest struct {
	Routes []ticketroute.Route `json:"routes"`
}

func decodeTicketRoutes(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxTicketRouteBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return false
	}
	return true
}

func ticketRouteFail(w http.ResponseWriter, log *logger.Logger, err error) {
	//errmap:ok the cause names positions, enum values and tracker project keys: it goes to the log, the person reads a fixed sentence
	if errors.Is(err, shared.ErrValidation) {
		log.Warn("ticket routes rejected", "error", logger.SanitizeValue(err.Error()))
		apierror.BadRequest("the ticket routes are not valid; check each route's conditions and destination").WriteJSON(w)
		return
	}
	// Not found (the finding or its asset), the stale-revision conflict with
	// its own sentence, and anything else as a logged 500.
	apierror.WriteServiceError(w, log, err, "Finding")
}

// GetTicketRoutes handles GET /api/v1/integrations/ticket-routes.
//
//	@Summary		Ticket routes of the organization
//	@Description	The ordered table that decides the integration, project and issue type of a finding's issue. Before the first save, the integrations' own routing rules are returned as the starting table (imported: true).
//	@Tags			Integrations
//	@Produce		json
//	@Security		BearerAuth
//	@Success		200	{object}	jira.Table
//	@Router			/integrations/ticket-routes [get]
func (h *TicketMappingHandler) GetTicketRoutes(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(r)
	if !ok {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	t, err := h.routes.Table(r.Context(), tid)
	if err != nil {
		ticketRouteFail(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// PutTicketRoutes handles PUT /api/v1/integrations/ticket-routes.
//
//	@Summary		Save the ticket routes of the organization
//	@Description	Replaces the whole ordered table. Each destination must be a connected Jira integration of the organization whose project (and issue type, when set) exists. 409 when the table changed since it was loaded. Audited with before and after. A sensitive action: 403 STEP_UP_REQUIRED (Confirm your identity to continue) when the organization asks for a recent sign-in and the session has none; 403 STEP_UP_UNAVAILABLE (This action needs a signed-in user session that can re-authenticate) for an API key, always.
//	@Tags			Integrations
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			body	body		TicketRoutesRequest	true	"Routes"
//	@Success		200	{object}	jira.Table
//	@Failure		400	{object}	apierror.Error
//	@Failure		403	{object}	apierror.Error
//	@Failure		409	{object}	apierror.Error
//	@Router			/integrations/ticket-routes [put]
func (h *TicketMappingHandler) PutTicketRoutes(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(r)
	if !ok {
		apierror.Unauthorized("invalid tenant context").WriteJSON(w)
		return
	}
	var req TicketRoutesRequest
	if !decodeTicketRoutes(w, r, &req) {
		return
	}
	before, after, err := h.routes.Save(r.Context(), tid, req.Routes, req.Revision, mappingActor(r))
	if err != nil {
		ticketRouteFail(w, h.logger, err)
		return
	}
	ev := auditapp.NewChangeEvent(auditdom.ActionTicketRoutesUpdated, auditdom.ResourceTypeTicketRoutes, tid.String(),
		routesAuditView(before), routesAuditView(after)).
		WithSeverity(auditdom.SeverityMedium).
		WithMessage("Ticket routes updated").
		WithMetadata("revision", after.Revision)
	recordConfigAudit(r.Context(), h.audit, h.logger, configAuditContext(r), ev)
	writeJSON(w, http.StatusOK, jira.Table{Set: after})
}

// routesAuditView is the audited form of a table: every route with its
// conditions and destination (configuration only, no finding data).
func routesAuditView(s ticketroute.Set) map[string]any {
	routes := s.Routes
	if routes == nil {
		routes = []ticketroute.Route{}
	}
	return map[string]any{"revision": s.Revision, "routes": routes}
}

// GetFindingTicketRoute handles GET /api/v1/findings/{id}/ticket-route.
//
//	@Summary		Where a finding's issue would go
//	@Description	The ticket route the finding matches (or the default destination), the facts it was matched on, and whether the route refuses it. Behind the finding's data scope.
//	@Tags			Findings
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id	path		string	true	"Finding ID"
//	@Success		200	{object}	jira.Explanation
//	@Failure		404	{object}	apierror.Error
//	@Router			/findings/{id}/ticket-route [get]
func (h *JiraWebhookHandler) GetFindingTicketRoute(w http.ResponseWriter, r *http.Request) {
	tid, fid, ok := h.linkIDs(w, r)
	if !ok {
		return
	}
	ex, err := h.routes.Explain(r.Context(), tid, fid, nil)
	if err != nil {
		ticketRouteFail(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, ex)
}

// TestFindingTicketRoute handles POST /api/v1/findings/{id}/ticket-route/test.
//
//	@Summary		Test draft ticket routes on a finding
//	@Description	Where the finding's issue would go with the given routes (validated, not stored). Behind the finding's data scope.
//	@Tags			Findings
//	@Accept			json
//	@Produce		json
//	@Security		BearerAuth
//	@Param			id		path		string					true	"Finding ID"
//	@Param			body	body		TicketRouteTestRequest	true	"Draft routes"
//	@Success		200	{object}	jira.Explanation
//	@Failure		400	{object}	apierror.Error
//	@Failure		404	{object}	apierror.Error
//	@Router			/findings/{id}/ticket-route/test [post]
func (h *JiraWebhookHandler) TestFindingTicketRoute(w http.ResponseWriter, r *http.Request) {
	tid, fid, ok := h.linkIDs(w, r)
	if !ok {
		return
	}
	var req TicketRouteTestRequest
	if !decodeTicketRoutes(w, r, &req) {
		return
	}
	if req.Routes == nil {
		req.Routes = []ticketroute.Route{}
	}
	ex, err := h.routes.Explain(r.Context(), tid, fid, req.Routes)
	if err != nil {
		ticketRouteFail(w, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, ex)
}
