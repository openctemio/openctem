package mcpoauth

import (
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// How much an application may do is one choice of the person on the consent
// page, from everything it asks for down to reading only.

// AccessLevel is one of those choices.
type AccessLevel string

const (
	// AccessAll is all the application asked for. With mcp:write: whatever
	// the person may do.
	AccessAll AccessLevel = "all"
	// AccessFindings is everyday work and work on findings.
	AccessFindings AccessLevel = "findings"
	// AccessPropose is commenting, reporting fixes and filing requests.
	AccessPropose AccessLevel = "propose"
	// AccessRead changes nothing, and takes no work.
	AccessRead AccessLevel = "read"
)

// takesWork reports whether a connection of this level may take the work its
// person gives the application.
func (l AccessLevel) takesWork() bool { return l != AccessRead }

// AccessLevelView is a choice with the scopes it gives.
type AccessLevelView struct {
	Level  AccessLevel
	Scopes []mcpoauth.Scope
}

// narrower are the scopes for changes of the levels below AccessAll, the
// widest first.
func narrower() []AccessLevelView {
	return []AccessLevelView{
		{AccessFindings, []mcpoauth.Scope{mcpoauth.ScopeFindingsWork, mcpoauth.ScopeWork}},
		{AccessPropose, []mcpoauth.Scope{mcpoauth.ScopeWork}},
		{AccessRead, nil},
	}
}

// askedOrWider reports whether the application asked for sc, or for mcp:write
// that has everything sc allows. SECURITY: this only ever narrows an answer to
// what was asked; a connection never gets a scope through it by itself.
func askedOrWider(asked []mcpoauth.Scope, sc mcpoauth.Scope) bool {
	if slices.Contains(asked, sc) {
		return true
	}
	wide := mcpoauth.Permissions([]mcpoauth.Scope{mcpoauth.ScopeWrite})
	return slices.Contains(asked, mcpoauth.ScopeWrite) &&
		!slices.ContainsFunc(mcpoauth.Permissions([]mcpoauth.Scope{sc}), func(p string) bool { return !slices.Contains(wide, p) })
}

// accessLevels are the choices for a request of asked by this person under
// pol, the widest first: only those that differ. Fewer than two is no choice.
func accessLevels(pol tenantdom.MCPSettings, asked []mcpoauth.Scope, all bool, held []string) []AccessLevelView {
	can := grantable(allowedScopes(pol, asked), false, all, held)
	changes := func(scopes []mcpoauth.Scope) []mcpoauth.Scope {
		return slices.DeleteFunc(slices.Clone(scopes), func(sc mcpoauth.Scope) bool { return !mcpoauth.IsWrite(sc) })
	}
	reads := slices.DeleteFunc(slices.Clone(can), mcpoauth.IsWrite)
	out := []AccessLevelView{}
	if len(changes(can)) > 0 {
		out = append(out, AccessLevelView{AccessAll, can})
	}
	for _, l := range narrower() {
		own := slices.DeleteFunc(slices.Clone(l.Scopes), func(sc mcpoauth.Scope) bool { return !askedOrWider(asked, sc) })
		scopes := slices.Concat(reads, grantable(allowedScopes(pol, own), false, all, held))
		slices.Sort(scopes)
		// A level that lost the scope it is named for is the next one.
		if len(l.Scopes) > 0 && !slices.Contains(scopes, l.Scopes[0]) || len(scopes) == 0 {
			continue
		}
		if len(out) > 0 && slices.Equal(changes(out[len(out)-1].Scopes), changes(scopes)) {
			continue
		}
		out = append(out, AccessLevelView{l.Level, scopes})
	}
	return out
}

// startLevel is the level the page starts at: the widest, except for an
// application nobody vouches for, which can call itself anything. That one
// starts at reading, and the person picks more.
func startLevel(levels []AccessLevelView, verified bool) AccessLevel {
	switch {
	case len(levels) < 2:
		return ""
	case verified:
		return levels[0].Level
	}
	return levels[len(levels)-1].Level
}

// scopesOfLevel are the scopes to grant from for the chosen level; an empty
// one is a page that listed the scopes asked for, and they are what it allows.
func scopesOfLevel(pol tenantdom.MCPSettings, asked []mcpoauth.Scope, all bool, held []string, level AccessLevel) ([]mcpoauth.Scope, error) {
	if level == "" {
		return allowedScopes(pol, asked), nil
	}
	levels := accessLevels(pol, asked, all, held)
	i := slices.IndexFunc(levels, func(l AccessLevelView) bool { return l.Level == level })
	if i < 0 {
		return nil, fmt.Errorf("%w: this choice of access is not offered here", shared.ErrValidation)
	}
	return levels[i].Scopes, nil
}
