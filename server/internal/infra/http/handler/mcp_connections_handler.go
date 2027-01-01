package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// MCPConnectionsHandler serves the connected applications of RFC-062 §12:
// /api/v1/mcp-access/connections (a person's own, and the organization's
// for administrators) and /api/v1/admin/mcp-clients (platform console).
type MCPConnectionsHandler struct {
	svc *mcpoauthapp.Service
	log *logger.Logger
	// presser is SetPresser.
	presser ConfirmationPresser
}

// NewMCPConnectionsHandler builds the handler.
func NewMCPConnectionsHandler(svc *mcpoauthapp.Service, log *logger.Logger) *MCPConnectionsHandler {
	return &MCPConnectionsHandler{svc: svc, log: log.With("handler", "mcp-connections")}
}

// MCPConnection is one connected application.
type MCPConnection struct {
	ID         string     `json:"id"`
	ClientName string     `json:"client_name"`
	ClientID   string     `json:"client_id"`
	ClientKind string     `json:"client_kind"`
	ClientHost string     `json:"client_host,omitempty"`
	UserID     string     `json:"user_id"`
	UserName   string     `json:"user_name,omitempty"`
	UserEmail  string     `json:"user_email,omitempty"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// LastUsedIP is the address it was last used from: for its person, owners and
	// administrators.
	LastUsedIP string    `json:"last_used_ip,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	// FullData: the connection reads all organization data now.
	FullData bool `json:"full_data"`
	// FollowsPerson: it reads what its person may read; false for one that
	// reads only the data given to them directly.
	FollowsPerson bool `json:"follows_person"`
	// FindingDetails: the connection reads descriptions, places and evidence
	// of findings now.
	FindingDetails bool `json:"finding_details"`
	// Flow is "code" (the application connected through the browser) or
	// "device" (a terminal signed in with a code).
	Flow string `json:"flow"`
	// AsksFirst: its person switched on asking before each change.
	AsksFirst bool `json:"asks_first"`
}

// MCPConnectionList is a list of connections.
type MCPConnectionList struct {
	Data []MCPConnection `json:"data"`
	// Comments is what the organization lets AI do with a comment. Only in a
	// person's own list.
	Comments string `json:"comments,omitempty" enums:"run,ask,never"`
	// Changes is what the organization does with a change: at_once, ask
	// (before every change, so asks_first does not decide) or read_only.
	// Only in a person's own list.
	Changes string `json:"changes,omitempty" enums:"at_once,ask,read_only"`
	// NotReceived is the newest sign-in the caller allowed in the last hour that
	// the application never collected. Only in a person's own list.
	NotReceived *MCPNotReceived `json:"not_received,omitempty"`
}

// MCPNotReceived is a sign-in that was allowed and never arrived.
type MCPNotReceived struct {
	ClientName string    `json:"client_name"`
	AllowedAt  time.Time `json:"allowed_at"`
}

func toMCPConnections(list []mcpoauthapp.ConnectionView, withUser bool) MCPConnectionList {
	out := MCPConnectionList{Data: make([]MCPConnection, 0, len(list))}
	for _, c := range list {
		scopes := make([]string, len(c.Scopes))
		for i, s := range c.Scopes {
			scopes[i] = string(s)
		}
		m := MCPConnection{
			ID: c.ID, ClientName: c.ClientName, ClientID: c.ClientID, ClientKind: string(c.ClientKind),
			ClientHost: c.ClientHost, UserID: c.UserID, Scopes: scopes, CreatedAt: c.CreatedAt,
			LastUsedAt: c.LastUsedAt, LastUsedIP: c.LastUsedIP, ExpiresAt: c.ExpiresAt,
			FullData: c.FullData, FollowsPerson: c.FollowsPerson, FindingDetails: c.FindingDetails, Flow: string(c.Flow), AsksFirst: c.AsksFirst,
		}
		if withUser {
			m.UserName, m.UserEmail = c.UserName, c.UserEmail
		}
		out.Data = append(out.Data, m)
	}
	return out
}

func (h *MCPConnectionsHandler) caller(r *http.Request) (tenantID, userID shared.ID, ok bool) {
	t, err1 := shared.IDFromString(middleware.GetTenantID(r.Context()))
	u, err2 := shared.IDFromString(middleware.GetUserID(r.Context()))
	return t, u, err1 == nil && err2 == nil
}

func (h *MCPConnectionsHandler) list(w http.ResponseWriter, r *http.Request, mine bool) {
	tenantID, userID, ok := h.caller(r)
	if !ok {
		apierror.Unauthorized("Invalid credentials").WriteJSON(w)
		return
	}
	var only *shared.ID
	if mine {
		only = &userID
	}
	list, err := h.svc.ListConnections(r.Context(), tenantID, only)
	if err != nil {
		h.log.Error("list mcp connections", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to list connections").WriteJSON(w)
		return
	}
	if !middleware.IsAdmin(r.Context()) {
		// SECURITY: ai:connections:manage opens the list, not where others work from.
		for i := range list {
			if list[i].UserID != userID.String() {
				list[i].LastUsedIP = ""
			}
		}
	}
	out := toMCPConnections(list, !mine)
	if mine {
		way, err := h.svc.CommentWay(r.Context(), tenantID)
		if err != nil {
			h.log.Error("read the organization's choice for AI", "error", logger.SanitizeError(err))
			apierror.InternalServerError("failed to list connections").WriteJSON(w)
			return
		}
		out.Comments = string(way)
		rule, err := h.svc.ChangeRule(r.Context(), tenantID)
		if err != nil {
			h.log.Error("read the organization's choice for AI", "error", logger.SanitizeError(err))
			apierror.InternalServerError("failed to list connections").WriteJSON(w)
			return
		}
		out.Changes = string(rule)
		// A help text only: the list stands without it.
		if u, err := h.svc.LastUnreceived(r.Context(), tenantID, userID); err != nil {
			h.log.Warn("read the last unreceived mcp sign-in", "error", logger.SanitizeError(err))
		} else if u != nil {
			out.NotReceived = &MCPNotReceived{ClientName: u.ClientName, AllowedAt: u.AllowedAt}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *MCPConnectionsHandler) revoke(w http.ResponseWriter, r *http.Request, asAdmin bool) {
	tenantID, userID, ok := h.caller(r)
	if !ok {
		apierror.Unauthorized("Invalid credentials").WriteJSON(w)
		return
	}
	grantID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Connection").WriteJSON(w)
		return
	}
	err = h.svc.RevokeConnection(r.Context(), tenantID, grantID, userID, asAdmin, oauthActor(r))
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, mcpoauth.ErrNotFound):
		apierror.NotFound("Connection").WriteJSON(w)
	default:
		h.log.Error("revoke mcp connection", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to revoke the connection").WriteJSON(w)
	}
}

// MCPReach is what an AI application the caller connects would read.
type MCPReach struct {
	// VisibleAssets: the assets of the caller's teams and those they own;
	// absent when the count is not known.
	VisibleAssets *int `json:"visible_assets,omitempty"`
	// FullData: the caller's role lets them allow all organization data when
	// they sign in with the browser.
	FullData bool `json:"full_data"`
}

// MyReach serves GET /api/v1/mcp-access/my-reach.
// @Summary      What an AI application I connect would read
// @Description  The number of assets a connection of the caller reads, and whether the caller's role reads all organization data, which a new connection then reads too. Only the caller's own figures; API keys are refused.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPReach
// @Router       /mcp-access/my-reach [get]
func (h *MCPConnectionsHandler) MyReach(w http.ResponseWriter, r *http.Request) {
	tenantID, userID, ok := h.caller(r)
	if !ok || userID.IsZero() {
		apierror.Unauthorized("Invalid credentials").WriteJSON(w)
		return
	}
	reach, err := h.svc.MyReach(r.Context(), tenantID, userID)
	if err != nil {
		h.log.Error("mcp reach", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to count the assets").WriteJSON(w)
		return
	}
	writeJSON(w, http.StatusOK, MCPReach{VisibleAssets: reach.Assets, FullData: reach.FullData})
}

// ListMine serves GET /api/v1/mcp-access/my-connections.
// @Summary      List my connected AI applications
// @Description  The caller's active connections in the current organization: which application, what it may read, since when and when it was last used.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPConnectionList
// @Router       /mcp-access/my-connections [get]
func (h *MCPConnectionsHandler) ListMine(w http.ResponseWriter, r *http.Request) { h.list(w, r, true) }

// RevokeMine serves DELETE /api/v1/mcp-access/my-connections/{id}.
// @Summary      Disconnect one of my AI applications
// @Description  Ends the connection at once: its tokens stop working. Someone else's connection is not found. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/my-connections/{id} [delete]
func (h *MCPConnectionsHandler) RevokeMine(w http.ResponseWriter, r *http.Request) {
	h.revoke(w, r, false)
}

func (h *MCPConnectionsHandler) scope(w http.ResponseWriter, r *http.Request, asAdmin bool) {
	h.narrow(w, r, asAdmin, h.svc.ScopeConnection)
}

type narrowConnection func(ctx context.Context, tenantID, grantID, actorID shared.ID, asAdmin bool, actor mcpoauthapp.Actor) error

// narrow lets a connection read less.
func (h *MCPConnectionsHandler) narrow(w http.ResponseWriter, r *http.Request, asAdmin bool, do narrowConnection) {
	tenantID, userID, ok := h.caller(r)
	if !ok {
		apierror.Unauthorized("Invalid credentials").WriteJSON(w)
		return
	}
	grantID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Connection").WriteJSON(w)
		return
	}
	err = do(r.Context(), tenantID, grantID, userID, asAdmin, oauthActor(r))
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, mcpoauth.ErrNotFound):
		apierror.NotFound("Connection").WriteJSON(w)
	default:
		h.log.Error("narrow mcp connection", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to change the connection").WriteJSON(w)
	}
}

// ScopeMine serves POST /api/v1/mcp-access/my-connections/{id}/scoped.
// @Summary      Limit one of my AI applications to my own data scope
// @Description  Turns a connection that may read all organization data back into one that reads only what the caller's own groups and scope rules allow. Its tokens stay valid. Someone else's connection is not found. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/my-connections/{id}/scoped [post]
func (h *MCPConnectionsHandler) ScopeMine(w http.ResponseWriter, r *http.Request) {
	h.scope(w, r, false)
}

// StopMyDetails serves POST /api/v1/mcp-access/my-connections/{id}/without-details.
// @Summary      Stop one of my AI applications from reading details of findings
// @Description  The connection stays and no longer reads descriptions, places and evidence of findings. Someone else's connection is not found. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/my-connections/{id}/without-details [post]
func (h *MCPConnectionsHandler) StopMyDetails(w http.ResponseWriter, r *http.Request) {
	h.narrow(w, r, false, h.svc.StopDetails)
}

// StopAnyDetails serves POST /api/v1/mcp-access/connections/{id}/without-details.
// @Summary      Stop an AI application in the organization from reading details of findings
// @Description  The connection stays and no longer reads descriptions, places and evidence of findings. Needs ai:connections:manage. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/connections/{id}/without-details [post]
func (h *MCPConnectionsHandler) StopAnyDetails(w http.ResponseWriter, r *http.Request) {
	h.narrow(w, r, true, h.svc.StopDetails)
}

func (h *MCPConnectionsHandler) setAskFirst(w http.ResponseWriter, r *http.Request, ask bool) {
	tenantID, userID, ok := h.caller(r)
	if !ok {
		apierror.Unauthorized("Invalid credentials").WriteJSON(w)
		return
	}
	grantID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Connection").WriteJSON(w)
		return
	}
	err = h.svc.SetAskFirst(r.Context(), tenantID, grantID, userID, ask, oauthActor(r))
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, mcpoauth.ErrNotFound):
		apierror.NotFound("Connection").WriteJSON(w)
	default:
		h.log.Error("set ask first of mcp connection", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to change the connection").WriteJSON(w)
	}
}

// AskFirstMine serves POST /api/v1/mcp-access/my-connections/{id}/ask-first.
// @Summary      Let one of my AI applications ask before each change
// @Description  From the next call the application asks the caller before every change. Someone else's connection is not found. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/my-connections/{id}/ask-first [post]
func (h *MCPConnectionsHandler) AskFirstMine(w http.ResponseWriter, r *http.Request) {
	h.setAskFirst(w, r, true)
}

// AskNoMoreMine serves DELETE /api/v1/mcp-access/my-connections/{id}/ask-first.
// @Summary      Let one of my AI applications make changes at once
// @Description  From the next call the application makes changes without asking the caller first, where the organization allows it. Deleting and widening the scan scope still ask. Needs a recent sign-in where the organization asks for one. Someone else's connection is not found. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/my-connections/{id}/ask-first [delete]
func (h *MCPConnectionsHandler) AskNoMoreMine(w http.ResponseWriter, r *http.Request) {
	h.setAskFirst(w, r, false)
}

// WidenMine serves POST /api/v1/mcp-access/my-connections/{id}/person-reach.
// @Summary      Let one of my AI applications read everything I may read
// @Description  Turns a connection of the caller that reads only the data given to them directly into one that reads what they may read, checked at every call. Only the person of the connection; an administrator cannot do it for another. Needs a fresh step-up. Someone else's connection is not found. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /mcp-access/my-connections/{id}/person-reach [post]
func (h *MCPConnectionsHandler) WidenMine(w http.ResponseWriter, r *http.Request) {
	tenantID, userID, ok := h.caller(r)
	if !ok || userID.IsZero() {
		apierror.Unauthorized("Invalid credentials").WriteJSON(w)
		return
	}
	grantID, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Connection").WriteJSON(w)
		return
	}
	err = h.svc.WidenConnection(r.Context(), tenantID, grantID, userID, oauthActor(r))
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case writeStepUpError(w, err):
	case errors.Is(err, mcpoauthapp.ErrFullDataStepUp):
		writeStepUpError(w, middleware.ErrStepUpUnavailable)
	case errors.Is(err, mcpoauth.ErrNotFound):
		apierror.NotFound("Connection").WriteJSON(w)
	case errors.Is(err, mcpoauthapp.ErrNothingToWiden):
		apierror.Conflict("You already read only the data given to you directly").WriteJSON(w)
	default:
		h.log.Error("widen mcp connection", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to change the connection").WriteJSON(w)
	}
}

// ScopeAny serves POST /api/v1/mcp-access/connections/{id}/scoped.
// @Summary      Limit an AI application in the organization to its person's data scope
// @Description  Turns any connection of the organization that may read all organization data back into one that reads only its person's own data scope. Needs ai:connections:manage. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/connections/{id}/scoped [post]
func (h *MCPConnectionsHandler) ScopeAny(w http.ResponseWriter, r *http.Request) {
	h.scope(w, r, true)
}

// ListAll serves GET /api/v1/mcp-access/connections.
// @Summary      List the organization's connected AI applications
// @Description  Every active connection in the organization, with the person it belongs to, for ai:connections:manage. The address of the last use is there for owners and administrators, and for the caller's own connections.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  MCPConnectionList
// @Router       /mcp-access/connections [get]
func (h *MCPConnectionsHandler) ListAll(w http.ResponseWriter, r *http.Request) { h.list(w, r, false) }

// RevokeAny serves DELETE /api/v1/mcp-access/connections/{id}.
// @Summary      Disconnect an AI application in the organization
// @Description  Ends any connection of the organization at once. Needs ai:connections:manage. Audited.
// @Tags         MCP
// @Security     BearerAuth
// @Param        id   path  string  true  "Connection id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /mcp-access/connections/{id} [delete]
func (h *MCPConnectionsHandler) RevokeAny(w http.ResponseWriter, r *http.Request) {
	h.revoke(w, r, true)
}

// AdminMCPClient is a client as the platform console lists it.
type AdminMCPClient struct {
	ID                string     `json:"id"`
	ClientID          string     `json:"client_id"`
	Name              string     `json:"name"`
	Kind              string     `json:"kind"`
	Host              string     `json:"host,omitempty"`
	RedirectURIs      []string   `json:"redirect_uris"`
	Blocked           bool       `json:"blocked"`
	CreatedAt         time.Time  `json:"created_at"`
	ActiveConnections int        `json:"active_connections"`
	Organizations     int        `json:"organizations"`
	LastUsedAt        *time.Time `json:"last_used_at,omitempty"`
}

// AdminMCPClientList is the console's client list.
type AdminMCPClientList struct {
	Data       []AdminMCPClient `json:"data"`
	Total      int              `json:"total"`
	Page       int              `json:"page"`
	PerPage    int              `json:"per_page"`
	TotalPages int              `json:"total_pages"`
}

// AdminListClients serves GET /api/v1/admin/mcp-clients.
// @Summary      List AI applications (MCP clients)
// @Description  Every MCP client known to the platform with its active connections and how many organizations use it. Counts only; no organization data.
// @Tags         Admin
// @Produce      json
// @Param        q         query  string  false  "Part of the client_id (its host) or the declared name"
// @Param        blocked   query  bool    false  "true: blocked clients only; false: unblocked only"
// @Param        page      query  int     false  "Page"
// @Param        per_page  query  int     false  "Page size (max 100)"
// @Success      200  {object}  AdminMCPClientList
// @Failure      400  {object}  apierror.Error
// @Router       /admin/mcp-clients [get]
func (h *MCPConnectionsHandler) AdminListClients(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) > 254 {
		apierror.BadRequest("Search is too long").WriteJSON(w)
		return
	}
	f := mcpoauth.ClientFilter{Q: q}
	switch r.URL.Query().Get("blocked") {
	case "":
	case "true":
		t := true
		f.Blocked = &t
	case queryParamFalse:
		t := false
		f.Blocked = &t
	default:
		apierror.BadRequest("blocked must be true or false").WriteJSON(w)
		return
	}
	paging, ok := listPage(w, r, 25)
	if !ok {
		return
	}
	list, total, err := h.svc.ListAllClients(r.Context(), f, paging.PerPage, (paging.Page-1)*paging.PerPage)
	if err != nil {
		h.log.Error("list mcp clients", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to list clients").WriteJSON(w)
		return
	}
	out := AdminMCPClientList{
		Data: make([]AdminMCPClient, 0, len(list)), Total: total, Page: paging.Page, PerPage: paging.PerPage,
		TotalPages: (total + paging.PerPage - 1) / paging.PerPage,
	}
	for _, u := range list {
		out.Data = append(out.Data, AdminMCPClient{
			ID: u.Client.ID.String(), ClientID: u.Client.ClientID, Name: u.Client.Name, Kind: string(u.Client.Kind),
			Host: mcpoauthapp.ClientHost(u.Client), RedirectURIs: u.Client.RedirectURIs, Blocked: u.Client.BlockedAt != nil,
			CreatedAt: u.Client.CreatedAt, ActiveConnections: u.ActiveConnections, Organizations: u.Organizations, LastUsedAt: u.LastUsedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *MCPConnectionsHandler) setBlocked(w http.ResponseWriter, r *http.Request, blocked bool) {
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Client").WriteJSON(w)
		return
	}
	err = h.svc.SetClientBlocked(r.Context(), id, blocked)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, mcpoauth.ErrNotFound):
		apierror.NotFound("Client").WriteJSON(w)
	default:
		h.log.Error("block mcp client", "error", logger.SanitizeError(err))
		apierror.InternalServerError("failed to update the client").WriteJSON(w)
	}
}

// AdminBlockClient serves POST /api/v1/admin/mcp-clients/{id}/block.
// @Summary      Block an AI application everywhere
// @Description  The client can no longer be authorized in any organization and its existing tokens stop working. Audited.
// @Tags         Admin
// @Param        id   path  string  true  "Client id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /admin/mcp-clients/{id}/block [post]
func (h *MCPConnectionsHandler) AdminBlockClient(w http.ResponseWriter, r *http.Request) {
	h.setBlocked(w, r, true)
}

// AdminUnblockClient serves POST /api/v1/admin/mcp-clients/{id}/unblock.
// @Summary      Unblock an AI application
// @Description  Lifts a platform block. Revoked connections stay revoked. Audited.
// @Tags         Admin
// @Param        id   path  string  true  "Client id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /admin/mcp-clients/{id}/unblock [post]
func (h *MCPConnectionsHandler) AdminUnblockClient(w http.ResponseWriter, r *http.Request) {
	h.setBlocked(w, r, false)
}
