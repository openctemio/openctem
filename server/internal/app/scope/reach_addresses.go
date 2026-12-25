package scope

// An exclusion of one exact name also leaves out the dedicated addresses the
// inventory records for the name (derived_addresses.go), so whoever changes it
// has to see the assets on them too. The other names on such an address are
// not left out and do not count.
// Rules: server/docs/specs/exclusion-access-addresses.md.

import (
	"context"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/edgeaddr"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// reachAddresses are the addresses the exact name exclusions of a reach check
// leave out.
type reachAddresses struct {
	items []BulkExclusionItem // one address each
	of    map[int][]int       // positions in items, by position of the entry
	all   []ExclusionMatch    // the assets on each in the whole organization
}

// hiddenOnAddresses reports, by position of the entry, the exclusions that
// leave out an asset on an address of their name that is not within ds. The
// addresses, and the assets on them in the whole organization, are read once
// however many people are asked about.
func (c *reachCheck) hiddenOnAddresses(ctx context.Context, ds *shared.DataScope) (map[int]bool, error) {
	if c.addresses == nil {
		a, err := c.readAddresses(ctx)
		if err != nil {
			return nil, err
		}
		c.addresses = a
	}
	a := c.addresses
	if len(a.items) == 0 {
		return nil, nil
	}
	visible, err := c.s.matchCounts(ctx, c.tenantID, ds, a.items, MatchParts{})
	if err != nil {
		return nil, err
	}
	if a.all == nil { // after the person's own view, as in within
		if a.all, err = c.s.matchCounts(ctx, c.tenantID, nil, a.items, MatchParts{}); err != nil {
			return nil, err
		}
	}
	out := map[int]bool{}
	for i, at := range a.of {
		out[i] = slices.ContainsFunc(at, func(k int) bool { return a.all[k].Matched > visible[k].Matched })
	}
	return out, nil
}

// readAddresses reads the addresses of all exact name exclusions at once.
func (c *reachCheck) readAddresses(ctx context.Context) (*reachAddresses, error) {
	out := &reachAddresses{of: map[int][]int{}}
	if c.s.recorded == nil {
		return out, nil // a name exclusion then leaves out the name only
	}
	entries := map[string][]int{}
	rules := nameRules{exact: map[string]*scopedom.Exclusion{}}
	for _, i := range c.at {
		e := c.entries[i]
		if !e.exclusion || e.kind == scopedom.ExclusionTypeIPAddress {
			continue
		}
		if n, ok := scopedom.HostName(e.pattern); ok {
			entries[n], rules.exact[n] = append(entries[n], i), nil
		}
	}
	if len(entries) == 0 {
		return out, nil
	}
	names, _ := rules.lookup()
	recorded, err := c.s.recorded.RecordedAddresses(ctx, c.tenantID, names, nil)
	if err != nil {
		return nil, fmt.Errorf("addresses of excluded names: %w", err)
	}
	edges := edgeaddr.Default()
	position := map[string]int{}
	for _, r := range recorded {
		n, ok := scopedom.HostName(r.Name)
		if !ok || len(entries[n]) == 0 {
			continue
		}
		p, ok := ipset.Parse(r.Address)
		if !ok || p.Lo != p.Hi {
			continue
		}
		address := p.Lo.String()
		if _, front := edges.SharedFrontEnd(address); front {
			continue
		}
		k, known := position[address]
		if !known {
			k = len(out.items)
			position[address] = k
			out.items = append(out.items, BulkExclusionItem{ExclusionType: string(scopedom.ExclusionTypeIPAddress), Pattern: address})
		}
		for _, i := range entries[n] {
			if !slices.Contains(out.of[i], k) {
				out.of[i] = append(out.of[i], k)
			}
		}
	}
	return out, nil
}
