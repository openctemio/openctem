package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// rpcInsufficientScope is the JSON-RPC error of a call refused for a missing
// OAuth scope (implementation-defined server error range).
const rpcInsufficientScope = -32001

// SetResourceMetadataURL sets the Protected Resource Metadata URL named in
// insufficient_scope challenges. Empty disables the challenges.
func (h *MCPHandler) SetResourceMetadataURL(u string) {
	h.resourceMetadata = u
}

// MCPChallengeWait is how long an application that was told to ask for a
// scope, and calls again without it, gets the ordinary refusal instead.
const MCPChallengeWait = 10 * time.Minute

// SetChallengeLimit sets the counter of challenges: one for each person,
// organization, application, address and scope in MCPChallengeWait. Without it the
// handler counts in memory.
func (h *MCPHandler) SetChallengeLimit(c ActCounter) { h.challenges = c }

// canAsk reports whether the caller is an OAuth connection, whose person can be
// asked for more access.
func (h *MCPHandler) canAsk(ctx context.Context) bool {
	return middleware.GetMCPPrincipal(ctx) != nil && h.resourceMetadata != ""
}

// scopesThatHelp are the scopes an answer may ask for so that the caller can
// run t: none when a scope is not all that is missing.
func (h *MCPHandler) scopesThatHelp(ctx context.Context, t *mcpTool) []mcpoauth.Scope {
	if !h.canAsk(ctx) {
		return nil
	}
	scopes := t.scopesToAsk(ctx)
	if slices.Contains(scopes, mcpoauth.ScopeWorkTake) {
		return nil // comes with a kind of work the person gives, never by asking
	}
	return scopes
}

// writeScopeChallenge answers a call refused for want of missing with an OAuth
// step-up challenge; why says it in words. The client can then ask the person
// (MCP authorization, scope challenge handling: 403 with WWW-Authenticate
// error="insufficient_scope").
//
// The challenge names the narrowest scopes that are missing and repeats those
// the connection has: a client that asks for exactly what a challenge names
// would otherwise lose them.
//
// It reports whether it wrote the response; otherwise the caller answers with
// the ordinary permission error: no scope would help, or this application was
// told a moment ago and calls again without it.
func (h *MCPHandler) writeScopeChallenge(w http.ResponseWriter, r *http.Request, id json.RawMessage, missing []mcpoauth.Scope, why string) bool {
	ctx := r.Context()
	if len(missing) == 0 || !h.canAsk(ctx) {
		return false
	}
	p := middleware.GetMCPPrincipal(ctx)
	// A connection belongs to one address, and so does what it asks for.
	metadata := h.resourceMetadata
	if org := middleware.MCPAddress(ctx); org != nil {
		metadata = mcpoauth.OwnAddressURL(metadata, *org)
	}
	if res, err := h.challenges.Allow(ctx, strings.Join([]string{p.TenantID, p.UserID, p.ClientID, mcpoauth.Join(missing), metadata}, "|")); err != nil || !res.Allowed {
		if err != nil {
			h.logger.Warn("mcp challenge: count", "error", logger.SanitizeError(err))
		}
		return false
	}
	ask := slices.DeleteFunc(allowable(ctx, p.Scopes), func(s mcpoauth.Scope) bool { return s == mcpoauth.ScopeWorkTake })
	for _, s := range missing {
		if !slices.Contains(ask, s) {
			ask = append(ask, s)
		}
	}
	slices.Sort(ask)
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+mcpoauth.Join(ask)+
		`", resource_metadata="`+metadata+`", error_description="this call needs another permission"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	where := ""
	if name := organizationNameOf(r.Context()); name != "" {
		where = " Organization: " + strconv.Quote(name) + "."
	}
	_ = json.NewEncoder(w).Encode(jsonrpcResponse{
		JSONRPC: "2.0", ID: id,
		Error: &jsonrpcError{Code: rpcInsufficientScope, Message: "insufficient scope: " + mcpoauth.Join(missing) + ". " + why + where},
	})
	return true
}

// oauthAuditMetadata adds the OAuth grant and client of the request to an
// MCP audit event's metadata.
func oauthAuditMetadata(r *http.Request, md map[string]any) {
	p := middleware.GetMCPPrincipal(r.Context())
	if p == nil {
		return
	}
	md["auth_method"] = middleware.AuthProviderMCPOAuth
	md["grant_id"] = p.GrantID
	md["client_id"] = p.ClientID
	md["client_name"] = p.ClientName
	md["full_data"] = p.FullData
}
