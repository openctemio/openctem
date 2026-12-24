package scope

// The addresses an excluded name stands for (docs/how-to/mark-out-of-scope.md,
// section 2). Excluding a name also leaves out each dedicated address the
// inventory records for it: as a bare address, a URL or host:port on it, and
// inside a range. The set is kept apart from ExcludedAddressSet: an address
// exclusion also reaches the names that resolve to the address, a derived
// address never does, so other names on it stay in scope.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	"github.com/openctemio/openctem/server/pkg/domain/lookalike"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// RecordedAddressReader reads the addresses the tenant's live assets named in
// names, or under one of parents, resolve to or record
// (*postgres.AttributionRepository).
type RecordedAddressReader interface {
	RecordedAddresses(ctx context.Context, tenantID shared.ID, names, parents []string) ([]scopedom.RecordedAddress, error)
}

// SetRecordedAddresses wires the addresses recorded for names. Without it a
// name exclusion leaves out the name only.
func (s *Service) SetRecordedAddresses(r RecordedAddressReader) { s.recorded = r }

// DerivedAddresses are the addresses left out because a name that resolves to
// them is excluded.
type DerivedAddresses struct {
	set    ipset.Set
	addrs  []netip.Addr // sorted
	causes map[netip.Addr]scopedom.RuleRef
	readAt time.Time
	// keepUntil: usable until then, whatever readAt says (a slow read).
	keepUntil time.Time
}

// Set is the addresses as one set.
func (d *DerivedAddresses) Set() ipset.Set {
	if d == nil {
		return ipset.Set{}
	}
	return d.set
}

// Causes names, for the derived addresses inside r, the exclusions they come
// from: at most limit, the lowest address first. count is how many derived
// addresses each exclusion has in r.
func (d *DerivedAddresses) Causes(r ipset.Range, limit int) (refs []scopedom.RuleRef, count map[string]int) {
	if d == nil {
		return nil, nil
	}
	at, _ := slices.BinarySearchFunc(d.addrs, r.Lo, netip.Addr.Compare)
	for _, a := range d.addrs[at:] {
		if a.Compare(r.Hi) > 0 {
			break
		}
		ref := d.causes[a]
		if count == nil {
			count = map[string]int{}
		}
		if count[ref.Pattern]++; count[ref.Pattern] == 1 && len(refs) < limit {
			refs = append(refs, ref)
		}
	}
	return refs, count
}

// DerivedAddresses returns the addresses the tenant's name exclusions in
// effect leave out. Only a name exclusion derives: a URL, path, repository or
// address exclusion says something narrower, or an address already. A
// published shared front end is never derived (PropagatingAddresses). One read
// is shared for derivedTTL (derivedCache). A read that fails or takes too
// long is ErrDerivedUnavailable: the caller dispatches nothing and tries again.
func (s *Service) DerivedAddresses(ctx context.Context, tenantID string) (*DerivedAddresses, error) {
	id, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	none := &DerivedAddresses{readAt: time.Now()}
	if s.recorded == nil {
		return none, nil
	}
	exclusions, err := s.effectiveExclusions(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("list active scope exclusions: %w", err)
	}
	rules := newNameRules(exclusions)
	if rules.empty() {
		return none, nil
	}
	return s.derived.get(ctx, s.logger, id, rules, func(ctx context.Context) (*DerivedAddresses, error) {
		return s.readDerived(ctx, id, rules)
	})
}

// readDerived reads the addresses recorded for the names of rules.
func (s *Service) readDerived(ctx context.Context, tenantID shared.ID, rules nameRules) (*DerivedAddresses, error) {
	out := &DerivedAddresses{readAt: time.Now()}
	names, parents := rules.lookup()
	recorded, err := s.recorded.RecordedAddresses(ctx, tenantID, names, parents)
	if err != nil {
		return nil, fmt.Errorf("addresses of excluded names: %w", err)
	}
	out.causes = make(map[netip.Addr]scopedom.RuleRef, len(recorded))
	edges := edgeaddr.Default()
	served := map[netip.Addr]bool{} // shared front ends
	for _, r := range recorded {
		p, ok := ipset.Parse(r.Address)
		if !ok || p.Lo != p.Hi || served[p.Lo] {
			continue
		}
		prev, seen := out.causes[p.Lo]
		if seen && !r.SeenAt.After(resolvedAt(prev)) {
			continue
		}
		by := rules.of(r.Name)
		if by == nil {
			continue
		}
		if !seen {
			if _, front := edges.SharedFrontEnd(p.Lo.String()); front {
				served[p.Lo] = true
				continue
			}
		}
		out.causes[p.Lo] = by.RefForAddress(r)
	}
	ranges := make([]ipset.Range, 0, len(out.causes))
	for a := range out.causes {
		ranges, out.addrs = append(ranges, ipset.Range{Lo: a, Hi: a}), append(out.addrs, a)
	}
	slices.SortFunc(out.addrs, netip.Addr.Compare)
	out.set = ipset.Of(ranges...)
	return out, nil
}

func resolvedAt(r scopedom.RuleRef) time.Time {
	if r.ResolvedAt == nil {
		return time.Time{}
	}
	return *r.ResolvedAt
}

// nameRules are name exclusions by the name they hold.
type nameRules struct {
	exact, under map[string]*scopedom.Exclusion
}

func newNameRules(exclusions []*scopedom.Exclusion) nameRules {
	r := nameRules{exact: map[string]*scopedom.Exclusion{}, under: map[string]*scopedom.Exclusion{}}
	for _, e := range exclusions {
		name, wildcard, ok := e.HostName()
		if !ok {
			continue
		}
		m := r.exact
		if wildcard {
			m = r.under
		}
		if m[name] == nil {
			m[name] = e
		}
	}
	return r
}

func (r nameRules) empty() bool { return len(r.exact) == 0 && len(r.under) == 0 }

// lookup is the names to read, and the parents to read everything under: each
// in ASCII and in Unicode, as the inventory keeps the spelling a name arrived
// in. A wildcard covers its own name too.
func (r nameRules) lookup() (names, parents []string) {
	add := func(list []string, n string) []string {
		list = append(list, n)
		if u := strings.ToLower(lookalike.Display(n)); u != n {
			list = append(list, u)
		}
		return list
	}
	for n := range r.exact {
		names = add(names, n)
	}
	for n := range r.under {
		names, parents = add(names, n), add(parents, n)
	}
	slices.Sort(names)
	slices.Sort(parents)
	return slices.Compact(names), slices.Compact(parents)
}

// of is the exclusion that covers name, or nil.
func (r nameRules) of(name string) *scopedom.Exclusion {
	n, ok := scopedom.HostName(name)
	if !ok {
		return nil
	}
	if e := r.exact[n]; e != nil {
		return e
	}
	for {
		if e := r.under[n]; e != nil {
			return e
		}
		_, rest, more := strings.Cut(n, ".")
		if !more {
			return nil
		}
		n = rest
	}
}
