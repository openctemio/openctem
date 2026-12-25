package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Who sees every target of a scan definition: the question scan approval asks
// before somebody approves it.

// callerLimits says whether the request's caller has limited data access
// (*actscope.Checker).
type callerLimits interface {
	Restricted(ctx context.Context, tenantID shared.ID) (bool, error)
}

// personLimits answers for a stored person what ActScopeChecker and
// callerLimits answer for the request's caller (*actscope.Checker).
type personLimits interface {
	RestrictedPerson(ctx context.Context, tenantID, person shared.ID) (bool, error)
	CheckPerson(ctx context.Context, person shared.ID, in actscope.Input) (*actscope.Decision, error)
}

var (
	_ callerLimits = (*actscope.Checker)(nil)
	_ personLimits = (*actscope.Checker)(nil)
)

// definedTargets is everything a definition targets now.
type definedTargets struct {
	names  []string
	assets []shared.ID
	// unknown: what its groups or its rule choose cannot be told, so nobody
	// with limited data access sees all of it.
	unknown bool
}

func (t definedTargets) seen(d *actscope.Decision) bool {
	if t.unknown {
		return false
	}
	for _, n := range t.names {
		switch d.RefusedTargets[n] {
		case actscope.ReasonOutOfDataScope, actscope.ReasonNotAnAsset:
			return false
		}
	}
	for _, id := range t.assets {
		if d.RefusedAssets[id] {
			return false
		}
	}
	return true
}

// definedTargets resolves what def targets now: its targets as written, the
// members of its asset groups, and what its rule matches for the person the
// rule runs as. groups keeps the members read for other definitions.
func (s *Service) definedTargets(ctx context.Context, tenantID shared.ID, def scangov.Definition, groups map[string][]shared.ID) (definedTargets, error) {
	out := definedTargets{names: def.Targets}
	for _, g := range def.AssetGroupIDs {
		members, read := groups[g]
		if !read {
			id, err := shared.IDFromString(g)
			if err != nil {
				return out, fmt.Errorf("asset group of the approval request: %w", err)
			}
			list, _, err := s.listGroupScanMembers(ctx, tenantID, id)
			switch _, _, refused := refusal(err); {
			case refused || errors.Is(err, shared.ErrNotFound):
				out.unknown = true
				continue
			case err != nil:
				return out, err
			}
			for _, m := range list {
				members = append(members, m.ID)
			}
			groups[g] = members
		}
		out.assets = append(out.assets, members...)
	}
	if len(def.AssetSelection) == 0 {
		return out, nil
	}
	raw, err := json.Marshal(def.AssetSelection)
	if err != nil {
		return out, err
	}
	rule, _, err := ParseAssetSelection(raw)
	if err != nil {
		out.unknown = true
		return out, nil //nolint:nilerr // a rule nobody can read has targets nobody can see
	}
	sc := &scan.Scan{TenantID: tenantID}
	sc.SetAssetSelection(rule)
	if owner, err := shared.IDFromString(def.AssetSelectionOwner); err == nil {
		sc.SetCreatedBy(owner)
	}
	matched, err := s.resolveSelection(ctx, sc)
	if err != nil {
		if _, _, refused := refusal(err); refused {
			out.unknown = true
			return out, nil
		}
		return out, err
	}
	for _, m := range matched.members {
		out.assets = append(out.assets, m.ID)
	}
	return out, nil
}

// CallerSeesTargets reports whether the request's caller sees every target of
// def now. An error means it is unknown.
func (s *Service) CallerSeesTargets(ctx context.Context, tenantID shared.ID, def scangov.Definition) (bool, error) {
	limits, ok := s.actScope.(callerLimits)
	if !ok {
		return false, ErrActScopeUnavailable
	}
	in := actscope.Input{TenantID: tenantID, RequireActor: true}
	if _, err := s.actScope.Check(ctx, in); err != nil {
		return false, err
	}
	restricted, err := limits.Restricted(ctx, tenantID)
	if err != nil || !restricted {
		return err == nil, err
	}
	t, err := s.definedTargets(ctx, tenantID, def, map[string][]shared.ID{})
	if err != nil {
		return false, err
	}
	in.Targets, in.AssetIDs = t.names, t.assets
	d, err := s.actScope.Check(ctx, in)
	if err != nil {
		return false, err
	}
	return t.seen(d), nil
}

// PeopleSeeingTargets says, for each of defs, which of people see every target
// of it, with the access they hold now. An error means it is unknown.
func (s *Service) PeopleSeeingTargets(ctx context.Context, tenantID shared.ID, defs []scangov.Definition, people []string) ([]map[string]bool, error) {
	limits, ok := s.actScope.(personLimits)
	if !ok {
		return nil, ErrActScopeUnavailable
	}
	out := make([]map[string]bool, len(defs))
	for i := range out {
		out[i] = make(map[string]bool, len(people))
	}
	var (
		targets []definedTargets // read once somebody needs them
		all     actscope.Input
	)
	for _, p := range people {
		id, err := shared.IDFromString(p)
		if err != nil {
			return nil, fmt.Errorf("approver id: %w", err)
		}
		restricted, err := limits.RestrictedPerson(ctx, tenantID, id)
		if err != nil {
			return nil, err
		}
		if !restricted {
			for i := range out {
				out[i][p] = true
			}
			continue
		}
		if targets == nil {
			all.TenantID = tenantID
			groups := map[string][]shared.ID{}
			for _, def := range defs {
				t, err := s.definedTargets(ctx, tenantID, def, groups)
				if err != nil {
					return nil, err
				}
				targets = append(targets, t)
				all.Targets, all.AssetIDs = append(all.Targets, t.names...), append(all.AssetIDs, t.assets...)
			}
		}
		d, err := limits.CheckPerson(ctx, id, all)
		if err != nil {
			return nil, err
		}
		for i, t := range targets {
			out[i][p] = t.seen(d)
		}
	}
	return out, nil
}
