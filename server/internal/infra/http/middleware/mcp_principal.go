package middleware

import (
	"context"
	"slices"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// withMCPPrincipal makes ctx the context of a call of p's application.
func withMCPPrincipal(ctx context.Context, p *mcpoauthapp.Principal) context.Context {
	perms := p.Permissions
	if perms == nil {
		perms = []string{}
	}
	ctx = context.WithValue(ctx, TenantIDKey, p.TenantID)
	ctx = context.WithValue(ctx, UserIDKey, p.UserID)
	ctx = context.WithValue(ctx, PermissionsKey, perms)
	ctx = context.WithValue(ctx, IsAdminKey, false)
	ctx = context.WithValue(ctx, AuthProviderKey, AuthProviderMCPOAuth)
	ctx = scangov.WithOrigin(ctx, scangov.OriginMCP)
	ctx = context.WithValue(ctx, MCPPrincipalKey, p)
	return withConnectionLabel(ctx, p)
}

// ActAsConnection is the context in which a change that the person confirmed
// in their browser session runs for p's application. It takes nothing of the
// session: neither its role nor its permissions reach the call, so the
// connection never does more than it could by itself. It is not canceled
// with the request.
func ActAsConnection(session context.Context, p *mcpoauthapp.Principal) context.Context {
	ctx := context.WithValue(context.Background(), RequestIDKey, GetRequestID(session))
	return withMCPPrincipal(logger.ToContext(ctx, logger.FromContext(session)), p)
}

// WithRightsOfNow is the context of the same request of an application with p,
// its connection as just read, in place of what the request came in with.
func WithRightsOfNow(ctx context.Context, p *mcpoauthapp.Principal) context.Context {
	return withMCPPrincipal(ctx, p)
}

type signedInAgainKey struct{}

// SignInTiers are the rules a press of tier must pass. A critical act passes
// the sensitive rule too: an organization can make that one the stricter.
func SignInTiers(tier stepup.Tier) []stepup.Tier {
	switch tier {
	case "":
		return nil
	case stepup.TierCritical:
		return []stepup.Tier{stepup.TierCritical, stepup.TierSensitive}
	}
	return []stepup.Tier{tier}
}

// SignedInAgain checks in the person's session that they signed in as tier
// asks, and returns conn, the context of ActAsConnection, in which a service
// with the same rule does not refuse this one change. Only the press may call
// it.
func SignedInAgain(session, conn context.Context, checker RecentAuthChecker, policies StepUpPolicyProvider, tier stepup.Tier) (context.Context, error) {
	if tier == "" {
		return conn, nil
	}
	if stepup.StateFrom(session) == nil { // one proof is spent once for all rules
		session = stepup.WithRequestState(session)
	}
	for _, t := range SignInTiers(tier) {
		if err := CheckStepUp(session, checker, policies, t); err != nil {
			return nil, err
		}
	}
	return context.WithValue(conn, signedInAgainKey{}, tier), nil
}

func signedInAgain(ctx context.Context, tier stepup.Tier) bool {
	got, _ := ctx.Value(signedInAgainKey{}).(stepup.Tier)
	return slices.Contains(SignInTiers(got), tier)
}
