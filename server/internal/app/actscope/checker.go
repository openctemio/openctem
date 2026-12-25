// Package actscope decides which scan targets an actor may scan (research/15
// L-06, owner decision D9). Architecture: docs/architecture/active-probe-gate.md.
//
//   - A target that is an inventory asset may be scanned only by an actor who
//     can act on that asset (datascope.Enforcer.CanActOnAssets).
//   - A free-text target that is not an inventory asset may be scanned only by
//     an unrestricted actor, and only when the tenant's scope authority covers
//     it: an active scope entry (scopeauth, the same answer the ownership
//     gate gives an inventory asset; RFC-054 §4.2). Exclusions are applied by the dispatch
//     gate on top of this.
//   - A restricted actor may scan only inventory assets in their data scope.
//
// Every lookup error refuses (fail closed).
package actscope

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/scopeauth"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ActEnforcer is the one "may this actor act on these assets" check
// (*datascope.Enforcer).
type ActEnforcer interface {
	CanActOnAssets(ctx context.Context, tenantID shared.ID, fallbackUser *shared.ID, assetIDs []shared.ID) (func(shared.ID) bool, bool, error)
	// HasActor reports whether the context carries a user the check can act
	// as: without one (and without a fallback user) CanActOnAssets would
	// answer "the system, unrestricted".
	HasActor(ctx context.Context) bool
}

// ErrActorRequired is returned when a check that must be made for a person
// has no person: no user in the context and no fallback user. Nothing may be
// dispatched then; a missing actor never means "unrestricted". A platform
// policy asks for the system authority explicitly (Input.System).
var ErrActorRequired = errors.New("act-scope check has no actor: nothing dispatched")

// AssetNames finds the tenant's assets by name (*postgres.AssetRepository).
type AssetNames interface {
	GetByNames(ctx context.Context, tenantID shared.ID, names []string) (map[string]*asset.Asset, error)
}

// ScopeTargets lists the tenant's active scope targets (*scope.Service).
type ScopeTargets interface {
	ListActiveTargets(ctx context.Context, tenantID string) ([]*scopedom.Target, error)
}

// ScopeRoots lists the tenant's root-domain seeds and verified domains
// (*postgres.EASMSeedRepository).
type ScopeRoots = scopeauth.Roots

// Input is what an actor asks to scan.
type Input struct {
	TenantID shared.ID
	// FallbackUser acts when the context carries no user (a scheduled run:
	// the scan owner). Nil with no user in the context is the system.
	FallbackUser *shared.ID
	Targets      []string    // free-text targets, as typed
	AssetIDs     []shared.ID // inventory assets (asset-group members)
	// System is the explicit authority of a platform policy (continuous
	// coverage, enrichment): no member's act scope applies, the tenant's
	// scope entries still do. It excludes FallbackUser.
	System bool
	// RequireActor refuses the check when it has neither a user in the
	// context, a FallbackUser nor System, instead of acting as the system.
	RequireActor bool
	// AsPerson asks what the signed-in person may act on, whatever credential
	// the request came with. An API key's reads stay on its user's own scope
	// rows; for this check a key of an administrator, or of a person with a
	// full-data role, counts as that person.
	AsPerson bool
}

// Decision lists what the actor may not scan, with the reason.
type Decision struct {
	RefusedTargets map[string]string // target as given -> reason
	RefusedAssets  map[shared.ID]bool
	// Unrestricted: the actor may act on every asset of the tenant.
	Unrestricted bool
	// Caller is the signed-in user the check acted as, "" for none.
	Caller string
}

// Refused reports whether anything was refused.
func (d *Decision) Refused() bool {
	return d != nil && (len(d.RefusedTargets) > 0 || len(d.RefusedAssets) > 0)
}

// Reasons shown to the caller.
const (
	ReasonOutOfDataScope = "the asset is outside your data scope"
	ReasonNotAnAsset     = "not an asset in your data scope; restricted members may scan only their assets"
	ReasonNoScopeTarget  = "no scope entry covers it; add it to Scoping before scanning it"
	// ReasonProviderHeld: only entries the organization holds on a
	// provider's shared addresses cover it (research/531 D3).
	ReasonProviderHeld = "it is a provider's shared address; answer it on the Scope page (move out of scope or keep scanning) before scanning it"
)

// ProgramMembers lists the bug-bounty programs whose group has a user
// (*postgres.BountyProgramRepository, RFC-065 §7).
type ProgramMembers interface {
	MemberProgramIDs(ctx context.Context, tenantID, userID shared.ID) ([]shared.ID, error)
}

// ActingUser names the user a request acts as (*datascope.Enforcer).
type ActingUser interface {
	CallerUserID(ctx context.Context) string
}

// Checker implements the act-scope rule.
type Checker struct {
	enforcer ActEnforcer
	assets   AssetNames
	targets  ScopeTargets
	roots    ScopeRoots
	// programs lets a restricted member scan typed targets their programs
	// cover; nil: they may not.
	programs ProgramMembers
	acting   ActingUser
}

// SetPrograms lets a restricted member scan a typed target an in-effect
// entry of one of their bug-bounty programs covers (RFC-065 §7).
func (c *Checker) SetPrograms(p ProgramMembers, acting ActingUser) *Checker {
	c.programs, c.acting = p, acting
	return c
}

// memberPrograms is the set of programs the acting user belongs to (empty
// when unwired or for the system).
func (c *Checker) memberPrograms(ctx context.Context, tenantID shared.ID, fallback *shared.ID) (map[shared.ID]bool, error) {
	if c.programs == nil {
		return nil, nil
	}
	var user shared.ID
	if c.acting != nil {
		if id, err := shared.IDFromString(c.acting.CallerUserID(ctx)); err == nil {
			user = id
		}
	}
	if user.IsZero() && fallback != nil {
		user = *fallback
	}
	if user.IsZero() {
		return nil, nil
	}
	ids, err := c.programs.MemberProgramIDs(ctx, tenantID, user)
	if err != nil {
		return nil, fmt.Errorf("program memberships: %w", err)
	}
	out := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// New wires the checker. Every dependency is required: a nil one refuses
// every target (fail closed).
func New(enforcer ActEnforcer, assets AssetNames, targets ScopeTargets, roots ScopeRoots) *Checker {
	return &Checker{enforcer: enforcer, assets: assets, targets: targets, roots: roots}
}

// Restricted reports whether the request's caller has limited data access. A
// context without a user is the system, which has none.
func (c *Checker) Restricted(ctx context.Context, tenantID shared.ID) (bool, error) {
	if c == nil || c.enforcer == nil {
		return false, fmt.Errorf("act-scope check is not configured")
	}
	_, unrestricted, err := c.enforcer.CanActOnAssets(ctx, tenantID, nil, nil)
	if err != nil {
		return false, err
	}
	return !unrestricted, nil
}

// withoutCaller is a request's context without its values: what runs in it acts
// for nobody in particular. Deadline and cancellation stay.
type withoutCaller struct{ context.Context }

// Value returns nothing.
func (withoutCaller) Value(any) any { return nil }

// RestrictedPerson is Restricted for a stored person with the access they hold
// now, whoever makes the request.
func (c *Checker) RestrictedPerson(ctx context.Context, tenantID, person shared.ID) (bool, error) {
	if c == nil || c.enforcer == nil {
		return false, fmt.Errorf("act-scope check is not configured")
	}
	if person.IsZero() {
		return false, ErrActorRequired
	}
	_, unrestricted, err := c.enforcer.CanActOnAssets(withoutCaller{ctx}, tenantID, &person, nil)
	if err != nil {
		return false, err
	}
	return !unrestricted, nil
}

// CheckPerson is Check for a stored person with the access they hold now,
// whoever makes the request.
func (c *Checker) CheckPerson(ctx context.Context, person shared.ID, in Input) (*Decision, error) {
	if person.IsZero() {
		return nil, ErrActorRequired
	}
	in.FallbackUser, in.System = &person, false
	return c.Check(withoutCaller{ctx}, in)
}

// Check decides which targets and assets the actor may scan. It returns an
// error only when the decision cannot be made; nothing may be dispatched then.
func (c *Checker) Check(ctx context.Context, in Input) (*Decision, error) {
	if c == nil || c.enforcer == nil || c.assets == nil || c.targets == nil || c.roots == nil {
		return nil, fmt.Errorf("act-scope check is not configured; nothing dispatched")
	}
	if in.TenantID.IsZero() {
		return nil, fmt.Errorf("%w: tenant is required", shared.ErrValidation)
	}
	if in.System && in.FallbackUser != nil {
		return nil, fmt.Errorf("%w: a system check names no user", shared.ErrValidation)
	}
	if in.RequireActor && !in.System && in.FallbackUser == nil && !c.enforcer.HasActor(ctx) {
		return nil, ErrActorRequired
	}
	out := &Decision{RefusedTargets: map[string]string{}, RefusedAssets: map[shared.ID]bool{}}

	// Free-text targets that name an inventory asset are checked as that asset.
	byTarget, err := c.resolveAssets(ctx, in.TenantID, in.Targets)
	if err != nil {
		return nil, err
	}
	ids := make([]shared.ID, 0, len(in.AssetIDs)+len(byTarget))
	ids = append(ids, in.AssetIDs...)
	for _, id := range byTarget {
		ids = append(ids, id)
	}
	canAct, unrestricted := func(shared.ID) bool { return true }, true
	if !in.System {
		if canAct, unrestricted, err = c.canAct(ctx, in, ids); err != nil {
			return nil, err
		}
	}

	out.Unrestricted = unrestricted
	if u, ok := c.enforcer.(ActingUser); ok {
		out.Caller = u.CallerUserID(ctx)
	}
	for _, id := range in.AssetIDs {
		if !canAct(id) {
			out.RefusedAssets[id] = true
		}
	}

	var auth *scopeauth.Authority
	var programs map[shared.ID]bool
	programsLoaded := false
	for _, t := range in.Targets {
		if strings.TrimSpace(t) == "" {
			continue
		}
		if id, ok := byTarget[t]; ok {
			if !canAct(id) {
				// The same answer as for a name that is no asset: the caller
				// learns nothing about assets outside their data scope.
				out.RefusedTargets[t] = ReasonNotAnAsset
			}
			continue
		}
		if !unrestricted {
			// A restricted member may scan typed text one of their
			// programs covers (RFC-065 §7); anything else stays refused.
			if !programsLoaded {
				programsLoaded = true
				if programs, err = c.memberPrograms(ctx, in.TenantID, in.FallbackUser); err != nil {
					return nil, err
				}
			}
			if len(programs) > 0 {
				if auth == nil {
					if auth, err = scopeauth.Load(ctx, in.TenantID, c.targets, c.roots); err != nil {
						return nil, err
					}
				}
				if auth.CoveredByPrograms(t, programs) {
					continue
				}
			}
			out.RefusedTargets[t] = ReasonNotAnAsset
			continue
		}
		if auth == nil {
			if auth, err = scopeauth.Load(ctx, in.TenantID, c.targets, c.roots); err != nil {
				return nil, err
			}
		}
		if _, ok := auth.Covers(t); !ok {
			out.RefusedTargets[t] = ReasonNoScopeTarget
			if auth.Held(t) {
				out.RefusedTargets[t] = ReasonProviderHeld
			}
		}
	}
	return out, nil
}

// personScopes resolves a person's own data scope (*datascope.Enforcer).
type personScopes interface {
	ActingUser
	ForUser(ctx context.Context, tenantID, userID shared.ID) (*shared.DataScope, error)
	Filter(ctx context.Context, scope *shared.DataScope, assetIDs []shared.ID) (func(shared.ID) bool, error)
}

// canAct is the enforcer's answer for the actor, or for the person behind the
// request (Input.AsPerson).
func (c *Checker) canAct(ctx context.Context, in Input, ids []shared.ID) (func(shared.ID) bool, bool, error) {
	if p, ok := c.enforcer.(personScopes); ok && in.AsPerson {
		if user, err := shared.IDFromString(p.CallerUserID(ctx)); err == nil && !user.IsZero() {
			scope, err := p.ForUser(ctx, in.TenantID, user)
			if err != nil {
				return nil, false, fmt.Errorf("resolve act scope: %w", err)
			}
			if !scope.Restricted() {
				return func(shared.ID) bool { return true }, true, nil
			}
			pred, err := p.Filter(ctx, scope, ids)
			return pred, false, err
		}
	}
	return c.enforcer.CanActOnAssets(ctx, in.TenantID, in.FallbackUser, ids)
}

// resolveAssets maps each free-text target that names one of the tenant's
// assets (as typed, lower-cased, or by the host of a URL / host:port) to it.
func (c *Checker) resolveAssets(ctx context.Context, tenantID shared.ID, targets []string) (map[string]shared.ID, error) {
	out := map[string]shared.ID{}
	if len(targets) == 0 {
		return out, nil
	}
	forms := map[string][]string{}
	names := make([]string, 0, len(targets)*3)
	for _, t := range targets {
		f := MatchForms(t)
		forms[t] = f
		names = append(names, f...)
	}
	found, err := c.assets.GetByNames(ctx, tenantID, names)
	if err != nil {
		return nil, fmt.Errorf("resolve scan targets to assets: %w", err)
	}
	for t, fs := range forms {
		for _, f := range fs {
			if a, ok := found[f]; ok && a != nil {
				out[t] = a.ID()
				break
			}
		}
	}
	return out, nil
}

// MatchForms is the target as typed, lower-cased, and the host of a URL or
// host:port (scopeauth.MatchForms).
func MatchForms(target string) []string { return scopeauth.MatchForms(target) }
