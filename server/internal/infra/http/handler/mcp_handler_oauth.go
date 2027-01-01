package handler

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// rpcInsufficientScope is the JSON-RPC error of a call refused for a missing
// OAuth scope (implementation-defined server error range).
const rpcInsufficientScope = -32001

// SetResourceMetadataURL sets the Protected Resource Metadata URL named in
// insufficient_scope challenges. Empty disables the challenges.
func (h *MCPHandler) SetResourceMetadataURL(u string) {
	h.resourceMetadata = u
}

// writeScopeChallenge answers a call refused for one of perms with an OAuth step-up
// challenge when that is what would help: the request carries an MCP access
// token, the user holds one of perms, and a scope the token lacks covers it. The
// client can then ask the person for that scope (MCP authorization, scope
// challenge handling: 403 with WWW-Authenticate error="insufficient_scope").
// write says that the call changes something itself, so that the scope for
// work without asking is the one to ask for.
// It reports whether it wrote the response; otherwise the caller answers
// with the ordinary permission error, because no new scope would change the
// outcome.
func (h *MCPHandler) writeScopeChallenge(w http.ResponseWriter, r *http.Request, id json.RawMessage, write bool, perms ...string) bool {
	p := middleware.GetMCPPrincipal(r.Context())
	if p == nil || h.resourceMetadata == "" {
		return false
	}
	// Only what the person holds counts: no scope would help with the rest.
	var needed []mcpoauth.Scope
	for _, perm := range perms {
		if !p.HeldAll && !slices.Contains(p.Held, perm) {
			continue
		}
		for _, s := range scopesToAskFor(mcpPolicyOf(r.Context()).Scopes, perm, write) {
			if !slices.Contains(needed, s) {
				needed = append(needed, s)
			}
		}
	}
	if len(needed) == 0 {
		return false
	}
	metadata := h.resourceMetadata
	if org := middleware.MCPAddress(r.Context()); org != nil {
		metadata = mcpoauth.OwnAddressURL(metadata, *org)
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+mcpoauth.Join(needed)+
		`", resource_metadata="`+metadata+`", error_description="this call needs another permission"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	where := ""
	if name := organizationNameOf(r.Context()); name != "" {
		where = " Organization: " + strconv.Quote(name) + "."
	}
	_ = json.NewEncoder(w).Encode(jsonrpcResponse{
		JSONRPC: "2.0", ID: id,
		Error: &jsonrpcError{Code: rpcInsufficientScope, Message: "insufficient scope: " + mcpoauth.Join(needed) + ". The user has this right; only this connection does not carry it. " +
			connectAgainWith + mcpoauth.Join(needed) + "." + where},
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
