package scanzone

// The platform resolves a tenant's host names only to place them (zone
// routing, the shared-sensor check, the ingest name probe). It must never
// answer from its own namespace: the container network's service names,
// the hosts file, the resolver's search domains, or special-use names.
// Those answers describe the platform's network, not the tenant's, and
// any difference in the reply (an address, a refusal code, "resolves" or
// "does not resolve") would let a signed-in user map the platform's
// internal hosts. Names that only resolve inside a network belong to the
// tenant's sensors, which resolve them where they run.

import (
	"context"
	"errors"
	"net/netip"
	"strings"
)

// ErrNotPlatformResolvable is returned, without a lookup, for a name the
// platform never resolves (PlatformResolver). It is not a DNS answer: a
// caller must not read it as "does not exist" (a safety check treats such
// a name as internal; zone routing leaves it to the sensors).
var ErrNotPlatformResolvable = errors.New("not resolved by the platform: the name only resolves inside a network")

// specialUseSuffixes are names that never resolve in public DNS
// (RFC 6761, RFC 6762, RFC 8375, the reserved .internal TLD) and the
// cluster DNS suffixes of container orchestrators.
var specialUseSuffixes = []string{
	"localhost", "local", "internal", "home.arpa", "arpa", "invalid",
	"cluster.local", "svc",
}

// PlatformResolver wraps the platform's resolver for tenant-chosen names:
//
//   - a name with one label ("postgres", "redis"), a label outside
//     letters, digits and hyphens (an underscore, non-ASCII), a numeric last
//     label (inet_aton forms), a special-use suffix, or a name the platform
//     keeps in its own hosts file is refused with ErrNotPlatformResolvable,
//     without any query;
//   - every other name is looked up rooted ("name."), so the resolver's
//     search domains are never appended.
//
// reserved are names the platform's host knows locally (its hosts file),
// compared case-insensitively without a trailing dot.
func PlatformResolver(r Resolver, reserved []string) Resolver {
	if r == nil {
		return nil
	}
	set := make(map[string]bool, len(reserved))
	for _, n := range reserved {
		if n = normalizeName(n); n != "" {
			set[n] = true
		}
	}
	return platformResolver{next: r, reserved: set}
}

type platformResolver struct {
	next     Resolver
	reserved map[string]bool
}

func (p platformResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	name := normalizeName(host)
	if !PlatformResolvable(name) || p.reserved[name] {
		return nil, ErrNotPlatformResolvable
	}
	return p.next.LookupNetIP(ctx, network, name+".")
}

func normalizeName(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// PlatformResolvable reports whether the platform may resolve name at all
// (see PlatformResolver; the hosts file is checked there).
func PlatformResolvable(name string) bool {
	name = normalizeName(name)
	if name == "" || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if !ldhLabel(l) {
			return false
		}
	}
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" ||
		(strings.HasPrefix(last, "0x") && strings.Trim(last[2:], "0123456789abcdef") == "") {
		return false
	}
	for _, s := range specialUseSuffixes {
		if name == s || strings.HasSuffix(name, "."+s) {
			return false
		}
	}
	return true
}

// ldhLabel: 1 to 63 ASCII letters, digits and hyphens, not starting or
// ending with a hyphen (punycode "xn--" labels pass).
func ldhLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
