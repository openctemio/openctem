package scope

import (
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// coverRule is what CoveredExclusions compares of one exclusion.
type coverRule struct {
	*Exclusion
	name  namePattern
	addrs ipSet
}

// sameSet reports whether a and b name exactly the same thing.
func (a coverRule) sameSet(b coverRule) bool { return a.name == b.name && a.addrs == b.addrs }

// endsNoEarlier reports whether a holds at least as long as b.
func (a coverRule) endsNoEarlier(b coverRule) bool {
	x, y := a.ExpiresAt(), b.ExpiresAt()
	return x == nil || y != nil && !x.Before(*y)
}

// covers reports whether a makes b redundant: the same reason, everything b
// names, for at least as long. Of two that say the same the older one covers,
// so of any set at least one stays.
func (a coverRule) covers(b coverRule) bool {
	if a.ID() == b.ID() || a.Kind() != b.Kind() || !a.endsNoEarlier(b) {
		return false
	}
	if a.sameSet(b) {
		if !b.endsNoEarlier(a) {
			return true
		}
		if c := a.CreatedAt().Compare(b.CreatedAt()); c != 0 {
			return c < 0
		}
		return a.ID().String() < b.ID().String()
	}
	if a.name.name != "" {
		return a.name.below && (a.name.name == b.name.name || strings.HasSuffix(b.name.name, "."+a.name.name))
	}
	return a.addrs.contains(b.addrs)
}

// CoveredExclusions answers, for each exclusion that another one in effect
// makes redundant, the exclusion that does (docs/specs/out-of-scope-list.md
// R11). Only names and addresses are compared; an exclusion that is not in
// effect neither covers nor is covered. Removing every covered one at
// once changes nothing that is out of scope: what covers it, or what covers
// that, stays.
func CoveredExclusions(exclusions []*Exclusion) map[shared.ID]*Exclusion {
	byName := map[string][]coverRule{}
	byAddrs := map[ipSet][]coverRule{}
	var ranges, rules []coverRule
	for _, e := range exclusions {
		if e == nil || !e.InEffect() {
			continue
		}
		r := coverRule{Exclusion: e}
		p := strings.ToLower(strings.TrimSpace(e.Pattern()))
		switch e.ExclusionType() {
		case ExclusionTypeDomain, ExclusionTypeSubdomain:
			name := strings.TrimSuffix(p, ".")
			root := strings.TrimPrefix(strings.TrimPrefix(name, "**."), "*.")
			if root == "" || strings.Contains(root, "*") {
				continue
			}
			r.name = namePattern{name: root, below: root != name}
			byName[root] = append(byName[root], r)
		case ExclusionTypeIPAddress, ExclusionTypeIPRange, ExclusionTypeCIDR:
			set, ok := parseIPSet(p)
			if !ok {
				continue
			}
			r.addrs = set
			byAddrs[set] = append(byAddrs[set], r)
			if set.lo != set.hi {
				ranges = append(ranges, r)
			}
		default:
			continue
		}
		rules = append(rules, r)
	}
	out := map[shared.ID]*Exclusion{}
	cover := func(b coverRule, by []coverRule) bool {
		i := slices.IndexFunc(by, func(a coverRule) bool { return a.covers(b) })
		if i >= 0 {
			out[b.ID()] = by[i].Exclusion
		}
		return i >= 0
	}
	for _, b := range rules {
		if b.name.name == "" {
			if !cover(b, ranges) {
				cover(b, byAddrs[b.addrs])
			}
			continue
		}
		for n := b.name.name; n != ""; _, n, _ = strings.Cut(n, ".") {
			if cover(b, byName[n]) {
				break
			}
		}
	}
	return out
}
