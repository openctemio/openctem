package middleware

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Each organization has its own MCP address, /api/v1/mcp/o/{key}, beside the
// shared one. These two middlewares bind such a request to its organization.

// mcpAddressKey holds the organization of the own address a request came to.
const mcpAddressKey logger.ContextKey = "mcp_address"

// MCPAddress returns the organization of the own address the request came to,
// nil at the shared address.
func MCPAddress(ctx context.Context) *shared.ID {
	id, ok := ctx.Value(mcpAddressKey).(shared.ID)
	if !ok {
		return nil
	}
	return &id
}

// MCPOwnAddress serves an own address. The key must be an organization id in
// its one spelling, else the path is unknown (404). Every 401 names this
// address's metadata (e is nil without a public URL: no challenge).
//
// SECURITY: nothing is looked up, so every well-formed id is answered alike,
// whether or not such an organization exists.
func MCPOwnAddress(e *mcpoauth.Endpoints) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tenantID, ok := mcpoauth.ParseAddressKey(chi.URLParam(r, "key"))
			if !ok {
				apierror.NotFound("Page").WriteJSON(w)
				return
			}
			if e != nil {
				w = &challengeWriter{ResponseWriter: w, challenge: mcpChallengeFor(e.MetadataFor(tenantID))}
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), mcpAddressKey, tenantID)))
		})
	}
}

// MCPOwnOrganization refuses, after authentication, a credential of another
// organization than the address's, in the words of an unknown credential.
//
// SECURITY: an access token is already bound to its address; this binds an API
// key, and holds for any credential added to the chain later. refused is told
// of a credential that passed authentication and was refused here (nil: nobody);
// it does not change the answer.
func MCPOwnOrganization(refused func(*http.Request)) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			address := MCPAddress(r.Context())
			if address == nil || GetTenantID(r.Context()) != address.String() {
				if refused != nil && address != nil {
					refused(r)
				}
				apierror.Unauthorized("Invalid credentials").WriteJSON(w)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
