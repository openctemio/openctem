package handler

// Whose right is missing when a connection may not do something. A connection
// carries only what its person allowed it, so "this connection may not" says
// nothing about the person: an answer that mixes the two sends people to an
// administrator for a right they hold.

import (
	"cmp"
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
	if len(perms) == 0 {
		return missingNothing
	}
	all := make([]missingAccess, 0, len(perms))
	for _, p := range perms {
		all = append(all, whatIsMissing(ctx, p))
	}
	return slices.MinFunc(all, harder)
}

// whatIsMissingOfAll is for needs (each "a or b" where one of two is enough)
// that are all needed: the hardest to get.
func whatIsMissingOfAll(ctx context.Context, needs ...string) missingAccess {
	worst := missingNothing
	for _, need := range needs {
		if m := whatIsMissingOfAny(ctx, splitNeed(need)...); harder(m, worst) > 0 {
			worst = m
		}
	}
	return worst
}

// harder compares how hard a and b are to get.
func harder(a, b missingAccess) int {
	return slices.Index(missingRank, a) - slices.Index(missingRank, b)
}

const (
	eitherPermission = " or "
	// connectAgainWith says how the user gives a connection more access. Many
	// applications ask for the same access again until they are connected anew.
	connectAgainWith = "To let this connection do it, the user disconnects and connects this application again (Settings, Outside AI apps (MCP)) and allows "
)

// connectAgainFor says how to get scopes. Empty without any.
func connectAgainFor(scopes []mcpoauth.Scope) string {
	if len(scopes) == 0 {
		return ""
	}
	return connectAgainWith + mcpoauth.Join(scopes) + "."
}

// scopesToAskFor names the narrowest scopes that would let the caller use
// needs (each "a or b" where one of two is enough). What no scope would help
// with is left out.
func scopesToAskFor(ctx context.Context, needs ...string) []mcpoauth.Scope {
	var giving [][]mcpoauth.Scope
	for _, need := range needs {
		if g := scopesGiving(ctx, need); len(g) > 0 {
			giving = append(giving, g)
		}
	}
	return narrowestOfAll(giving)
}

// scopesGiving are the scopes the person could allow so that the caller may
// use need. None when something else is missing.
func scopesGiving(ctx context.Context, need string) []mcpoauth.Scope {
	var out []mcpoauth.Scope
	either := splitNeed(need)
	if whatIsMissingOfAny(ctx, either...) != missingOnConnection {
		return nil
	}
	for _, perm := range either {
		if whatIsMissing(ctx, perm) == missingOnConnection {
			out = append(out, mcpoauth.ScopesFor(perm)...)
		}
	}
	return allowable(ctx, out)
}

// allowable are those of scopes the person could allow a connection now: the
// organization offers them and the person holds a right they stand for.
func allowable(ctx context.Context, scopes []mcpoauth.Scope) []mcpoauth.Scope {
	p := middleware.GetMCPPrincipal(ctx)
	return slices.DeleteFunc(slices.Clone(scopes), func(s mcpoauth.Scope) bool {
		return !offeredByPolicy(ctx, s) || p == nil ||
			!p.HeldAll && !slices.ContainsFunc(mcpoauth.Permissions([]mcpoauth.Scope{s}), func(perm string) bool { return slices.Contains(p.Held, perm) })
	})
}

// narrowestOfAll picks from each list one scope: the narrowest that is in all
// of them where there is one, else the narrowest of each. A wider scope is never
// picked where a narrower one does.
func narrowestOfAll(giving [][]mcpoauth.Scope) []mcpoauth.Scope {
	var inAll, each []mcpoauth.Scope
	for i, g := range giving {
		if s := narrowest(g); !slices.Contains(each, s) {
			each = append(each, s)
		}
		if i == 0 {
			inAll = slices.Clone(g)
		}
		inAll = slices.DeleteFunc(inAll, func(s mcpoauth.Scope) bool { return !slices.Contains(g, s) })
	}
	if len(each) > 1 && len(inAll) > 0 {
		return []mcpoauth.Scope{narrowest(inAll)}
	}
	slices.Sort(each)
	return each
}

// scopesToAsk names the narrowest scopes the person could allow so that the
// caller may run t. None when that is not all that is missing.
func (t *mcpTool) scopesToAsk(ctx context.Context) []mcpoauth.Scope {
	var giving [][]mcpoauth.Scope
	for _, need := range t.lacks(ctx) {
		giving = append(giving, scopesGiving(ctx, need))
	}
	if !t.inScope(ctx) {
		giving = append(giving, allowable(ctx, t.Scopes))
	}
	if slices.ContainsFunc(giving, func(g []mcpoauth.Scope) bool { return len(g) == 0 }) {
		return nil
	}
	return narrowestOfAll(giving)
}

// sayMissing tells whose gap it is that the caller may not run t.
func (t *mcpTool) sayMissing(ctx context.Context) string {
	needs, again := t.lacks(ctx), connectAgainFor(t.scopesToAsk(ctx))
	switch {
	case len(needs) > 0 && (again != "" || whatIsMissingOfAll(ctx, needs...) != missingOnConnection):
		return sayMissingWith(ctx, again, needs...)
	case again != "":
		return "The user may do this; only this connection was not allowed to." + onThePage() + " " + again
	}
	return "The user may do this, but their organization does not let AI applications do it." + onThePage()
}

func onThePage() string { return " They can do it themselves in " + brand.Name() + "." }

// narrowest is the scope that gives the fewest permissions.
func narrowest(of []mcpoauth.Scope) mcpoauth.Scope {
	return slices.MinFunc(of, func(a, b mcpoauth.Scope) int {
		size := func(s mcpoauth.Scope) int { return len(mcpoauth.Permissions([]mcpoauth.Scope{s})) }
		return cmp.Or(cmp.Compare(size(a), size(b)), cmp.Compare(a, b))
	})
}

// sayMissing tells, in words an assistant can repeat, whose gap it is that the
// caller may not use needs: permissions that are all needed, "a or b" where
// one of two is enough.
func sayMissing(ctx context.Context, needs ...string) string {
	return sayMissingWith(ctx, connectAgainFor(scopesToAskFor(ctx, needs...)), needs...)
}

// sayMissingWith is sayMissing with again, how a new connection would get it.
func sayMissingWith(ctx context.Context, again string, needs ...string) string {
	worst, names := missingNothing, make([]string, 0, len(needs))
	for _, need := range needs {
		m := whatIsMissingOfAny(ctx, splitNeed(need)...)
		switch d := harder(m, worst); {
		case m == missingNothing, d < 0:
			continue
		case d > 0:
			worst, names = m, names[:0]
		}
		names = append(names, need)
	}
	named := " (" + strings.Join(names, " and ") + ")"
	page := onThePage()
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
	return strings.TrimSpace("The user has this right" + named + "; only this connection does not carry it." + page + " " + again)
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
			b.Params = map[string]string{"permission": perm, blockParamMessage: sayMissing(ctx, need)}
			moves[i].Blocked[j] = b
		}
	}
}

// splitNeed is each permission of a need, any of which is enough.
func splitNeed(need string) []string { return strings.Split(need, eitherPermission) }
