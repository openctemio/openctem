package handler

import (
	"context"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/weblink"
)

// mcpConnectedAppsPath is the console page of a person's own connections.
const mcpConnectedAppsPath = "/settings/me/connected-apps"

// narrowNotice is the line a connection adds to its answers when it reads less
// than its person may: one made before connections followed their person, or
// one turned back to the data given to them directly, while their role reads
// more. It is empty for every other caller. The text depends only on the
// caller, never on what was asked for, so it says nothing about whether a
// hidden item exists.
func (h *MCPHandler) narrowNotice(ctx context.Context, tenantID string) string {
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil || p.FollowsPerson || h.roles == nil || middleware.GetAuthProvider(ctx) != middleware.AuthProviderMCPOAuth {
		return ""
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return ""
	}
	if full, err := h.roles.HoldsFullDataRole(ctx, tid, actingUser(ctx)); err != nil || !full {
		return ""
	}
	page := "the Connected apps page of the console"
	if h.webBase != "" {
		page = weblink.Console(h.webBase, mcpConnectedAppsPath, tenantID)
	}
	return "This connection reads only the data given to you directly; open " + page +
		" to let it read everything you may read."
}
