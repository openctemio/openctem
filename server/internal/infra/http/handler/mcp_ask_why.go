package handler

// An answer that asks also says who makes it ask and where that is changed, so
// that the person hears it once instead of meeting link after link
// (docs/specs/ai-acts.md). Only the person and their organization change it:
// no tool does.

import (
	"context"
	"encoding/json"
	"net/http"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/aiact"
)

// mcpOrgActsPath is the console page where an organization chooses when AI has
// to ask.
const mcpOrgActsPath = "/settings/ai/actions"

const sayAskingNext = " Give the user this one link, say asking.say_once to them once in this conversation, in their language, " +
	"and wait: do not call for another change meanwhile."

// askingAnswer is the field "asking" of an answer that waits.
type askingAnswer struct {
	Because   aiact.AskCause `json:"because"`
	SwitchURL string         `json:"switch_url,omitempty"`
	SayOnce   string         `json:"say_once"`
}

func (h *MCPHandler) asking(why aiact.AskCause, tenantID string) askingAnswer {
	a := askingAnswer{Because: why}
	switch why {
	case aiact.AskYourSetting:
		a.SayOnce = `This connection asks you before each change. You can switch that off: "Ask before each change" in My connected AI apps.`
		a.SwitchURL = h.consoleURL(mcpConnectedAppsPath, tenantID)
	case aiact.AskOrganization:
		a.SayOnce = `Your organization asks before changes like this. An administrator can change that in AI settings, "When AI has to ask".`
		a.SwitchURL = h.consoleURL(mcpOrgActsPath, tenantID)
	default:
		a.SayOnce = "This kind of change always asks, and that cannot be switched off."
	}
	return a
}

// askCause is who makes this call wait: the strictest cause among its kinds of
// work.
func askCause(ctx context.Context, tool *mcpTool, args json.RawMessage) aiact.AskCause {
	if tool.signIn != nil {
		return aiact.AskAlways // only a person can sign in, on our page
	}
	cause := aiact.AskYourSetting
	for _, perm := range tool.permsOfCall(args) {
		switch aiact.WhyAsks(mcpPolicyOf(ctx).AIActs(), perm, tool.actsOfCall(args)...) {
		case aiact.AskAlways:
			return aiact.AskAlways
		case aiact.AskOrganization:
			cause = aiact.AskOrganization
		case aiact.AskYourSetting:
		}
	}
	return cause
}

// OwnSettingAsks decides about the waiting change v as it would be decided
// now. It is false when that cannot be told.
func (h *MCPHandler) OwnSettingAsks(r *http.Request, v *mcpoauthapp.ConfirmationView) bool {
	tool := h.toolNamed(v.Tool)
	if !v.Waits() || tool == nil || !tool.changes() || len(v.Args) == 0 {
		return false
	}
	ctx, cancel, err := h.pressContext(r.Context(), v)
	if err != nil {
		return false
	}
	defer cancel()
	if ctx, err = h.mayPress(ctx, v, tool); err != nil {
		return false
	}
	judged, way, err := h.callWay(ctx, tool, v.TenantID.String(), v.Args)
	return err == nil && way == aiact.WayAsk && askCause(ctx, judged, v.Args) == aiact.AskYourSetting
}

// manyRefused is the refusal of a list where one record is still possible; ""
// when one is not, and the call is refused like any act that is off. The text
// never asks for a row of links.
func (h *MCPHandler) manyRefused(ctx context.Context, tool *mcpTool, tenantID string, args json.RawMessage) string {
	single := *tool
	single.list = false
	const why = "your organization does not let AI change many at once, so nothing was changed. "
	switch actWay(ctx, &single, args) {
	case aiact.WayRun:
		return why + "Send one record in each call."
	case aiact.WayAsk:
		p := middleware.GetMCPPrincipal(ctx)
		asked := h.asking(askCause(ctx, &single, args), p.TenantID)
		text := why + "One record waits for the user: send one, give them its link and stop. Do not collect links. Say once: " + asked.SayOnce
		if asked.SwitchURL != "" {
			text += " " + asked.SwitchURL
		}
		return text
	}
	return ""
}
