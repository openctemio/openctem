package handler

import (
	"encoding/json"
	"net/http"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// When AI has to ask, chosen once for the organization
// (docs/specs/ai-acts.md, "When AI has to ask").

// ActGroups are the kinds of work the tools do.
func (h *MCPHandler) ActGroups() []aiact.Group {
	seen := map[aiact.Group]bool{}
	out := []aiact.Group{}
	for i := range h.tools {
		perm := h.tools[i].ActPerm
		if perm == "" {
			perm = h.tools[i].RequiredPerm
		}
		if g, ok := aiact.GroupOf(perm); ok && !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out
}

// SetActGroups names the kinds of work AI can do here; the settings page
// shows no other.
func (h *MCPSettingsHandler) SetActGroups(groups func() []aiact.Group) { h.actGroups = groups }

// AIActGroupResponse is one kind of work.
type AIActGroupResponse struct {
	Group string `json:"group"`
	// Reads: a kind of reading; otherwise it changes something.
	Reads bool `json:"reads"`
	// Set is what the organization chose for this kind alone; empty: it
	// follows the mode.
	Set string `json:"set,omitempty" enums:"run,ask,never"`
	// ByMode is what counts under each mode while Set is empty.
	ByMode map[string]string `json:"by_mode"`
	// Allowed are the values Set may have.
	Allowed []string `json:"allowed"`
}

// AIActsResponse is when AI has to ask.
type AIActsResponse struct {
	// Mode: normal (asks before what is hard to take back), ask_all or read_only.
	Mode   string               `json:"mode" enums:"normal,ask_all,read_only"`
	Groups []AIActGroupResponse `json:"groups"`
}

// AIActsUpdateRequest replaces the choice.
type AIActsUpdateRequest struct {
	Mode string `json:"mode" enums:"normal,ask_all,read_only" validate:"required"`
	// Groups are the kinds of work set differently from the mode: run, ask or never.
	Groups map[string]string `json:"groups"`
}

func (h *MCPSettingsHandler) actsResponse(s tenant.MCPSettings) AIActsResponse {
	out := AIActsResponse{Mode: s.ActsMode, Groups: []AIActGroupResponse{}}
	if out.Mode == "" {
		out.Mode = string(aiact.ModeNormal)
	}
	if h.actGroups == nil {
		return out
	}
	for _, c := range aiact.Choices(h.actGroups()) {
		g := AIActGroupResponse{Group: string(c.Group), Reads: c.Reads, Set: s.Acts[string(c.Group)], ByMode: map[string]string{}}
		for m, w := range c.ByMode {
			g.ByMode[string(m)] = string(w)
		}
		for _, w := range c.Allowed {
			g.Allowed = append(g.Allowed, string(w))
		}
		out.Groups = append(out.Groups, g)
	}
	return out
}

// GetActs serves GET /api/v1/mcp-access/acts.
// @Summary      Read when AI has to ask
// @Description  The organization's choice of what an AI may do for a person at once, after the person confirmed it, or not at all, with the kinds of work the tools do and what counts for each under every mode. An AI never has more rights than its person; this only narrows them. Owner or administrator.
// @Tags         MCP
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AIActsResponse
// @Router       /mcp-access/acts [get]
func (h *MCPSettingsHandler) GetActs(w http.ResponseWriter, r *http.Request) {
	s, err := h.store.GetMCPSettings(r.Context(), middleware.GetTenantID(r.Context()))
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "")
		return
	}
	writeJSON(w, http.StatusOK, h.actsResponse(*s))
}

// UpdateActs serves PUT /api/v1/mcp-access/acts.
// @Summary      Change when AI has to ask
// @Description  Replaces the choice; it holds from the next call of every AI. Scanning, changing many at once, sending data out and deleting always ask; approving, secrets and administration are never possible. Owner or administrator with settings:write and a recent sign-in. Audited with the old and new value.
// @Tags         MCP
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        body body AIActsUpdateRequest true "Choice"
// @Success      200  {object}  AIActsResponse
// @Failure      400  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /mcp-access/acts [put]
func (h *MCPSettingsHandler) UpdateActs(w http.ResponseWriter, r *http.Request) {
	limitBody(w, r)
	var req AIActsUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("invalid request body").WriteJSON(w)
		return
	}
	// An empty mode means the default where it is stored. A save has to say it,
	// or one that forgets it would end "Read only".
	if req.Mode == "" {
		apierror.BadRequest("mode is required: normal, ask_all or read_only").WriteJSON(w)
		return
	}
	if err := aiact.ValidateChoice(req.Mode, req.Groups); err != nil {
		apierror.WriteServiceError(w, h.logger, err, "")
		return
	}
	ctx := r.Context()
	saved, err := h.store.UpdateAIActs(ctx, middleware.GetTenantID(ctx), req.Mode, req.Groups, auditapp.AuditContext{
		ActorID: middleware.GetUserID(ctx), ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(ctx),
	})
	if err != nil {
		apierror.WriteServiceError(w, h.logger, err, "")
		return
	}
	writeJSON(w, http.StatusOK, h.actsResponse(*saved))
}
