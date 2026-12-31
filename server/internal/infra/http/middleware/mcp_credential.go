package middleware

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AuthProviderMCPOAuth is the AuthProviderKey value for a request
// authenticated by an MCP OAuth access token (RFC-062).
const AuthProviderMCPOAuth = "mcp_oauth"

// MCPPrincipalKey holds the *mcpoauthapp.Principal of a request
// authenticated by an MCP OAuth access token.
const MCPPrincipalKey logger.ContextKey = "mcp_principal"

// MCPGrantRateLimitPerHour is the request budget of one grant (one person,
// one client, one organization) on the MCP endpoint.
const MCPGrantRateLimitPerHour = 3600

// MCPPersonRateLimitPerHour is the request budget of one person on the MCP
// endpoint, shared by all their connections in every organization and, with a
// shared store, by every API replica.
const MCPPersonRateLimitPerHour = 3600

// mcpPersonBudget is the person's budget: the shared counter, or this
// replica's own when there is none or it cannot be read (the endpoint stays
// up and stays limited).
type mcpPersonBudget struct {
	shared AuthRateCounter
	local  *apiKeyRateLimiter
	log    *logger.Logger
}

func newMCPPersonBudget(backend AuthRateLimitBackend, log *logger.Logger) *mcpPersonBudget {
	b := &mcpPersonBudget{local: newAPIKeyRateLimiter(), log: log}
	if backend == nil {
		return b
	}
	c, err := backend.Counter("mcp:person", MCPPersonRateLimitPerHour, time.Hour)
	if err != nil {
		log.Error("mcp rate limit: shared budget unavailable, using this replica's own", "error", err)
		return b
	}
	b.shared = c
	return b
}

func (b *mcpPersonBudget) decide(ctx context.Context, userID string) rateDecision {
	if b.shared != nil {
		res, err := b.shared.Allow(ctx, userID)
		if err == nil {
			d := rateDecision{allowed: res.Allowed, limit: MCPPersonRateLimitPerHour, remaining: res.Remaining,
				resetAfter: max(0, time.Until(res.ResetAt))}
			if !res.Allowed {
				d.retryAfter = max(0, time.Until(res.RetryAt))
			}
			return d
		}
		b.log.Warn("mcp rate limit: shared budget failed, using this replica's own", "error", err)
	}
	return b.local.decide("person:"+userID, MCPPersonRateLimitPerHour)
}

// MCPTokenAuthenticator checks an MCP OAuth access token
// (*mcpoauthapp.Service).
type MCPTokenAuthenticator interface {
	AuthenticateAccessToken(ctx context.Context, raw, ip string, called *shared.ID, dp mcpoauthapp.DPoPRequest) (*mcpoauthapp.Principal, error)
}

// GetMCPPrincipal returns the OAuth principal of the request, or nil when
// the request was not authenticated by an MCP access token.
func GetMCPPrincipal(ctx context.Context) *mcpoauthapp.Principal {
	p, _ := ctx.Value(MCPPrincipalKey).(*mcpoauthapp.Principal)
	return p
}

// MCPCredentialAuth authenticates the MCP endpoint. A bearer token with the
// access-token prefix goes to the authorization server's token check;
// anything else goes to the oct_ key authenticator, which refuses whatever
// is not a valid key. The two never mix: an access token sent together with
// an X-API-Key header is refused as ambiguous.
//
// For an access token the context carries the grant's tenant and user, the
// effective permissions (granted scopes intersected with what the user holds
// now), never the owner/admin bypass, and the principal for the audit trail
// and scope challenges.
//
// Each connection has its own budget (burst included) and each person one for
// all of them, kept in backend so replicas share it (nil: per replica).
func MCPCredentialAuth(apiKeyAuth func(http.Handler) http.Handler, tokens MCPTokenAuthenticator, backend AuthRateLimitBackend, log *logger.Logger) func(http.Handler) http.Handler {
	limiter := newAPIKeyRateLimiter()
	person := newMCPPersonBudget(backend, log)
	return func(next http.Handler) http.Handler {
		keyChain := apiKeyAuth(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, raw := authorizationToken(r)
			if tokens == nil || !strings.HasPrefix(raw, mcpoauth.AccessTokenPrefix) {
				keyChain.ServeHTTP(w, r)
				return
			}
			proofs := r.Header.Values("DPoP")
			if r.Header.Get("X-API-Key") != "" || len(proofs) > 1 {
				apierror.Unauthorized("Invalid credentials").WriteJSON(w)
				return
			}
			dp := mcpoauthapp.DPoPRequest{Scheme: scheme, Method: r.Method}
			if len(proofs) == 1 {
				dp.Proof = proofs[0]
			}
			p, err := tokens.AuthenticateAccessToken(r.Context(), raw, getClientIP(r), MCPAddress(r.Context()), dp)
			if err != nil {
				log.Debug("mcp access token refused", "reason", err.Error())
				if errors.Is(err, mcpoauthapp.ErrDPoP) {
					// RFC 9449 §7.1: the challenge names the DPoP scheme.
					w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="`+strings.Join(mcpoauthapp.DPoPAlgorithms(), " ")+`"`)
				}
				apierror.Unauthorized("Invalid credentials").WriteJSON(w)
				return
			}
			if d := limiter.decide("grant:"+p.GrantID, MCPGrantRateLimitPerHour); !d.allowed {
				writeRateLimited(w, d, "Rate limit exceeded for this connection")
				return
			}
			if d := person.decide(r.Context(), p.UserID); !d.allowed {
				writeRateLimited(w, d, "Rate limit exceeded: all of your connected applications share one hourly budget")
				return
			}
			perms := p.Permissions
			if perms == nil {
				perms = []string{}
			}
			ctx := r.Context()
			ctx = context.WithValue(ctx, TenantIDKey, p.TenantID)
			ctx = context.WithValue(ctx, UserIDKey, p.UserID)
			ctx = context.WithValue(ctx, PermissionsKey, perms)
			ctx = context.WithValue(ctx, IsAdminKey, false)
			ctx = context.WithValue(ctx, AuthProviderKey, AuthProviderMCPOAuth)
			ctx = scangov.WithOrigin(ctx, scangov.OriginMCP)
			ctx = context.WithValue(ctx, MCPPrincipalKey, p)
			ctx = withConnectionLabel(ctx, p)
			notePrincipal(ctx)
			if ctxLogger := logger.FromContext(ctx); ctxLogger != nil {
				ctx = logger.ToContext(ctx, ctxLogger.WithContext(ctx))
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// authorizationToken returns the scheme and token of the Authorization
// header for the two schemes an MCP access token may use (Bearer, DPoP).
func authorizationToken(r *http.Request) (scheme, token string) {
	scheme, rest, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || (!strings.EqualFold(scheme, "Bearer") && !strings.EqualFold(scheme, "DPoP")) {
		return "", ""
	}
	return scheme, strings.TrimSpace(rest)
}
