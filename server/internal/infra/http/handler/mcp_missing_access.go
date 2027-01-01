package handler

// Whose right is missing when a connection may not do something. A connection
// carries only what its person allowed it, so "this connection may not" says
// nothing about the person: an answer that mixes the two sends people to an
// administrator for a right they hold.

import (
	"context"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// missingAccess is why a caller may not use a permission.
type missingAccess string

// From the easiest to get to the hardest.
const (
	missingNothing missingAccess = ""
	// missingOnConnection: the person holds it and may allow it.
	missingOnConnection missingAccess = "connection"
	// missingByPolicy: the person holds it; the organization keeps it from AI.
	missingByPolicy missingAccess = "policy"
	// missingPageOnly: the person holds it; no application may ever use it.
	missingPageOnly missingAccess = "page"
	// missingUnknown: a key, or a connection whose person's rights are not at hand.
	missingUnknown missingAccess = "unknown"
	// missingRight: the person does not hold it.
	missingRight missingAccess = "right"
)

var missingRank = []missingAccess{missingNothing, missingOnConnection, missingByPolicy, missingPageOnly, missingUnknown, missingRight} //nolint:gochecknoglobals // fixed order

// whatIsMissing tells why the caller may not use perm. What the person holds
// is what the authorization server read for this request, never the scopes of
// the token; it is always the caller's own person.
func whatIsMissing(ctx context.Context, perm string) missingAccess {
	if middleware.HasPermission(ctx, perm) {
		return missingNothing
	}
	p := middleware.GetMCPPrincipal(ctx)
	switch {
	case p == nil && !middleware.IsDelegatedCredential(ctx):
		return missingRight // the person's own session
	case p == nil, !p.HeldAll && len(p.Held) == 0:
		return missingUnknown
	case !p.HeldAll && !slices.Contains(p.Held, perm):
		return missingRight
	case len(mcpoauth.ScopesFor(perm)) == 0:
		return missingPageOnly
	case middleware.KeptFromAIAgents(ctx, perm),
		!slices.ContainsFunc(mcpoauth.ScopesFor(perm), func(s mcpoauth.Scope) bool { return offeredByPolicy(ctx, s) }):
		return missingByPolicy
	}
	return missingOnConnection
}

// offeredByPolicy reports whether the organization lets its people allow s: its
// list names s, or a wider scope that contains it.
func offeredByPolicy(ctx context.Context, s mcpoauth.Scope) bool {
	offered := mcpPolicyOf(ctx).Scopes
	return len(offered) == 0 || slices.ContainsFunc(offered, func(o string) bool { return mcpoauth.Contains(mcpoauth.Scope(o), s) })
}

// whatIsMissingOfAny is for permissions of which one is enough: the easiest to get.
func whatIsMissingOfAny(ctx context.Context, perms ...string) missingAccess {
	return pickMissing(ctx, perms, slices.MinFunc[[]missingAccess])
}

// whatIsMissingOfAll is for permissions that are all needed: the hardest to get.
func whatIsMissingOfAll(ctx context.Context, perms ...string) missingAccess {
	return pickMissing(ctx, perms, slices.MaxFunc[[]missingAccess])
}

func pickMissing(ctx context.Context, perms []string, pick func([]missingAccess, func(a, b missingAccess) int) missingAccess) missingAccess {
	if len(perms) == 0 {
		return missingNothing
	}
	all := make([]missingAccess, 0, len(perms))
	for _, p := range perms {
		all = append(all, whatIsMissing(ctx, p))
	}
	return pick(all, func(a, b missingAccess) int { return slices.Index(missingRank, a) - slices.Index(missingRank, b) })
}

const (
	eitherPermission = " or "
	// connectAgainWith says how the user gives a connection more access. Many
	// applications ask for the same access again until they are connected anew.
	connectAgainWith = "To let this connection do it, the user disconnects and connects this application again (Settings, Outside AI apps (MCP)) and allows "
)

// connectAgain names the scopes a new connection would need for perms. Empty
// when none would help.
func connectAgain(ctx context.Context, write bool, perms ...string) string {
	var scopes []mcpoauth.Scope
	for _, perm := range perms {
		if whatIsMissing(ctx, perm) != missingOnConnection {
			continue
		}
		for _, s := range scopesToAskFor(mcpPolicyOf(ctx).Scopes, perm, write) {
			if offeredByPolicy(ctx, s) && !slices.Contains(scopes, s) {
				scopes = append(scopes, s)
			}
		}
	}
	if len(scopes) == 0 {
		return ""
	}
	return connectAgainWith + mcpoauth.Join(scopes) + "."
}

// sayMissing tells, in words an assistant can repeat, whose gap it is that the
// caller may not use needs: permissions that are all needed, "a or b" where
// one of two is enough. write says that the call changes something.
func sayMissing(ctx context.Context, write bool, needs ...string) string {
	worst := missingNothing
	names, perms := make([]string, 0, len(needs)), make([]string, 0, len(needs))
	for _, need := range needs {
		either := splitNeed(need)
		m := whatIsMissingOfAny(ctx, either...)
		switch d := slices.Index(missingRank, m) - slices.Index(missingRank, worst); {
		case m == missingNothing, d < 0:
			continue
		case d > 0:
			worst, names, perms = m, names[:0], perms[:0]
		}
		names, perms = append(names, need), append(perms, either...)
	}
	named := " (" + strings.Join(names, " and ") + ")"
	page := " They can do it themselves in " + brand.Name() + "."
	switch worst {
	case missingNothing:
		return ""
	case missingRight:
		return "The user does not have this right" + named + "; an administrator can give it."
	case missingUnknown:
		return "This connection does not carry the permission" + named + ". Whether the user has it is not known here."
	case missingByPolicy:
		return "The user has this right" + named + ", but their organization does not let AI applications use it." + page
	case missingPageOnly:
		return "The user has this right" + named + ", but no AI application may use it." + page
	}
	return strings.TrimSpace("The user has this right" + named + "; only this connection does not carry it." + page + " " + connectAgain(ctx, write, perms...))
}

// sayNoScope is sayMissing for a tool that is opened by a kind of access, not
// by a permission alone: the user may do it, and one of scopes would allow it.
func sayNoScope(ctx context.Context, scopes []mcpoauth.Scope) string {
	page := " They can do it themselves in " + brand.Name() + "."
	for _, s := range scopes {
		if offeredByPolicy(ctx, s) {
			return "The user may do this; only this connection was not allowed to." + page + " " + connectAgainWith + string(s) + "."
		}
	}
	return "The user may do this, but their organization does not let AI applications do it." + page
}

// Why a move is not possible for this connection though its person holds the
// permission.
const (
	blockConnectionLacksRight = "connection_lacks_right"
	blockOrganizationLimitsAI = "organization_limits_ai"
	blockPageOnly             = "only_on_the_page"
	blockParamMessage         = "message"
)

// sayWhoLacks corrects the moves the transition engine refused for want of a
// permission: the engine saw what the connection carries.
func sayWhoLacks(ctx context.Context, moves []findinglifecycle.Decision) {
	for i := range moves {
		for j, b := range moves[i].Blocked {
			perm := b.Params["permission"]
			if b.Code != vulnerability.BlockMissingPermission || perm == "" {
				continue
			}
			need := perm
			if perm == string(permission.FindingsWrite) {
				need += eitherPermission + string(permission.FindingsRequest) // either files a request
			}
			m := whatIsMissingOfAny(ctx, splitNeed(need)...)
			if m == missingRight || m == missingNothing {
				continue
			}
			switch m {
			case missingOnConnection:
				b.Code = blockConnectionLacksRight
			case missingByPolicy:
				b.Code = blockOrganizationLimitsAI
			case missingPageOnly:
				b.Code = blockPageOnly
			}
			b.Params = map[string]string{"permission": perm, blockParamMessage: sayMissing(ctx, true, need)}
			moves[i].Blocked[j] = b
		}
	}
}

// splitNeed is each permission of a need, any of which is enough.
func splitNeed(need string) []string { return strings.Split(need, eitherPermission) }
