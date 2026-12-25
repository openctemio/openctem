package scope

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// Pattern is what one scope entry or exclusion names.
type Pattern struct {
	Type    TargetType
	Pattern string
}

// namePattern is a name, alone or with every name below it.
type namePattern struct {
	name  string
	below bool
}

func (a namePattern) contains(b namePattern) bool {
	return a.name == b.name || a.below && strings.HasSuffix(b.name, "."+a.name)
}

// hostOf reads the host a pattern names: a name or an address set. A pattern
// without a host (a repository, a cloud account) has neither.
func (p Pattern) hostOf() (name namePattern, addrs ipSet, isName, isAddrs bool) {
	host := strings.ToLower(strings.TrimSpace(p.Pattern))
	switch p.Type {
	case TargetTypeDomain, TargetTypeSubdomain, TargetTypeHost, TargetTypeIPAddress, TargetTypeIPRange, TargetTypeCIDR:
	case TargetTypeURL, TargetTypeAPI, TargetTypeWebsite:
		// "*://host" is that host with any scheme. The path does not narrow
		// the overlap: both entries reach the same host.
		if _, rest, ok := strings.Cut(host, "://"); ok {
			host = "https://" + strings.TrimSuffix(rest, "*")
		}
		host = asset.HostOf(host)
	default:
		return name, addrs, false, false
	}
	host = strings.Trim(host, "[]")
	if addrs, ok := parseIPSet(host); ok {
		return name, addrs, false, true
	}
	below := strings.HasPrefix(host, "*.") || strings.HasPrefix(host, "**.")
	host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(host, "*"), "*"), ".")
	host = strings.TrimPrefix(host, ".")
	return namePattern{name: host, below: below}, addrs, host != "", false
}

// Overlaps reports whether a and b can name the same thing: one contains the
// other, they share an address, or they are on the same host. Ports and paths
// are not compared.
func (a Pattern) Overlaps(b Pattern) bool {
	an, ai, aName, aAddrs := a.hostOf()
	bn, bi, bName, bAddrs := b.hostOf()
	switch {
	case aName && bName:
		return an.contains(bn) || bn.contains(an)
	case aAddrs && bAddrs:
		return ai.overlaps(bi)
	case aName || bName || aAddrs || bAddrs:
		return false
	}
	return a.Type == b.Type && (MatchesPattern(a.Type, a.Pattern, b.Pattern) || MatchesPattern(b.Type, b.Pattern, a.Pattern))
}
