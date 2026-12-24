package scan

// Who may change somebody else's scan. A scheduled run acts as the scan's
// owner, so changing the scan, or turning it on, decides what is done to its
// direct targets and to every asset of its groups. Architecture:
// docs/architecture/active-probe-gate.md.

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/actscope"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrScanGroupsOutOfScope refuses a change of somebody else's scan by a person
// with a limited data scope, when it covers assets outside that scope.
var ErrScanGroupsOutOfScope = shared.NewDomainError("SCAN_GROUPS_OUT_OF_SCOPE",
	"This scan belongs to someone else and covers assets you do not have access to, or an asset group that is empty or has archived assets. Clone it to scan the assets you can see, or ask its owner to change it.",
	shared.ErrForbidden)

// refuseForeignScanOutOfScope lets a person with a limited data scope change
// sc only when it is their own (its runs then act with their scope), or when
// every given target and every asset of the given groups is in their scope. A
// group without members is not: it can be filled later, and is then scanned
// as the owner. A group with archived members is not either: they are scanned
// once restored. An API key counts as the person it belongs to.
func (s *Service) refuseForeignScanOutOfScope(ctx context.Context, sc *scan.Scan, targets []string, groups []shared.ID) error {
	if s.actScope == nil {
		return nil
	}
	check := func(in actscope.Input) (*actscope.Decision, error) {
		in.TenantID, in.AsPerson = sc.TenantID, true
		d, err := s.actScope.Check(ctx, in)
		if err != nil {
			return nil, fmt.Errorf("act-scope check failed, nothing saved: %w", err)
		}
		return d, nil
	}
	who, err := check(actscope.Input{})
	if err != nil {
		return err
	}
	if who.Unrestricted || (sc.CreatedBy != nil && !sc.CreatedBy.IsZero() && who.Caller == sc.CreatedBy.String()) {
		return nil
	}
	if len(targets) > 0 {
		d, err := check(actscope.Input{Targets: targets})
		if err != nil {
			return err
		}
		if d.Refused() {
			return ErrScanGroupsOutOfScope
		}
	}
	seen := map[shared.ID]bool{}
	for _, g := range groups {
		if g.IsZero() || seen[g] {
			continue
		}
		seen[g] = true
		members, archived, err := s.listGroupScanMembers(ctx, sc.TenantID, g)
		if err != nil {
			return fmt.Errorf("list asset group %s members: %w", g, err)
		}
		ids := make([]shared.ID, 0, len(members))
		for _, m := range members {
			ids = append(ids, m.ID)
		}
		// Archived members are left out of the list, and scanned once restored.
		if len(ids) == 0 || archived > 0 {
			return ErrScanGroupsOutOfScope
		}
		d, err := check(actscope.Input{AssetIDs: ids})
		if err != nil {
			return err
		}
		if d.Refused() {
			return ErrScanGroupsOutOfScope
		}
	}
	return nil
}
