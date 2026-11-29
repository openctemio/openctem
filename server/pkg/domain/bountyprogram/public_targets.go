package bountyprogram

import (
	"net/netip"
	"net/url"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A program covers targets on the public internet only. Its entries take
// effect on the importer's acceptance of the terms, with no scope approver,
// so an entry that reaches the organization's own network (a private,
// loopback, link-local, unique-local or carrier-grade NAT range, or a name
// that exists only inside a network) would let a program holder scan it with
// the organization's sensors. Such targets go to scope directly, where the
// organization's own rules apply. Program exclusions are not checked: an
// exclusion only takes targets out.

// CodeTargetNotPublic is the refusal code of a program entry that is not a
// public internet target.
const CodeTargetNotPublic = "PROGRAM_TARGET_NOT_PUBLIC"

// nonPublicBlocks are the address blocks a program entry may not touch: an
// entry is refused when it overlaps any of them, so "10.0.0.0/7" or
// "0.0.0.0/0" is refused as well as "10.0.0.5".
var nonPublicBlocks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("10.0.0.0/8"),     // private
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT (shared address space)
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local
	netip.MustParsePrefix("172.16.0.0/12"),  // private
	netip.MustParsePrefix("192.0.0.0/24"),   // protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"), // private
	netip.MustParsePrefix("198.18.0.0/15"),  // network benchmarking
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved and broadcast
	netip.MustParsePrefix("::/127"),         // unspecified and loopback
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use translation
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("fc00::/7"),       // unique local
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

// internalNameSuffixes are names that exist only inside a network (special
// use and private-use suffixes that the public DNS never delegates).
var internalNameSuffixes = []string{"localhost", "local", "localdomain", "internal", "intranet", "lan", "corp", "private", "home.arpa"}

// PublicTarget reports whether a program entry of type t and pattern
// reaches only the public internet: no non-public address block and no
// internal-only name. A value it cannot read is not public.
func PublicTarget(t scope.TargetType, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	switch t {
	case scope.TargetTypeIPAddress, scope.TargetTypeCIDR, scope.TargetTypeIPRange:
		lo, hi, ok := addrRange(pattern)
		return ok && publicRange(lo, hi)
	case scope.TargetTypeURL:
		u, err := url.Parse(strings.TrimSuffix(pattern, "*"))
		if err != nil || u.Hostname() == "" {
			return false
		}
		return publicHost(u.Hostname())
	case scope.TargetTypeDomain, scope.TargetTypeSubdomain:
		return publicHost(pattern)
	}
	return publicHost(pattern)
}

// CheckPublicTargets refuses program entries that are not public internet
// targets (ErrValidation: the API answers 400 with CodeTargetNotPublic).
func CheckPublicTargets(entries []Planned) error {
	var refused []string
	for _, e := range entries {
		if !PublicTarget(e.TargetType, e.Pattern) {
			refused = append(refused, e.Pattern)
		}
	}
	if len(refused) == 0 {
		return nil
	}
	return NotPublicError(refused)
}

// maxNamedRefusals bounds the targets a refusal names.
const maxNamedRefusals = 5

// NotPublicError is the refusal of the given program entries, naming up to
// five of them.
func NotPublicError(targets []string) error {
	named := targets
	more := ""
	if len(named) > maxNamedRefusals {
		named, more = named[:maxNamedRefusals], " and others"
	}
	return shared.NewDomainError(CodeTargetNotPublic,
		"a program can only cover public internet targets; "+strings.Join(named, ", ")+more+
			" is a private, internal or reserved network or name. Remove it from the program's scope, or add it to the organization's scope directly",
		shared.ErrValidation)
}

func publicHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	h = strings.TrimPrefix(h, "*.")
	if h == "" {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		return publicRange(a, a)
	}
	if !strings.Contains(h, ".") {
		return false // a single label resolves only inside a network
	}
	for _, s := range internalNameSuffixes {
		if h == s || strings.HasSuffix(h, "."+s) {
			return false
		}
	}
	return true
}

// addrRange reads an address, a CIDR or an "a-b" range into its first and
// last address (IPv4-mapped addresses as IPv4).
func addrRange(s string) (netip.Addr, netip.Addr, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Addr(), lastAddr(p), true
	}
	if lo, hi, ok := strings.Cut(s, "-"); ok {
		a, e1 := netip.ParseAddr(strings.TrimSpace(lo))
		b, e2 := netip.ParseAddr(strings.TrimSpace(hi))
		if e1 != nil || e2 != nil {
			return netip.Addr{}, netip.Addr{}, false
		}
		a, b = a.Unmap(), b.Unmap()
		if a.Is4() != b.Is4() || b.Less(a) {
			return netip.Addr{}, netip.Addr{}, false
		}
		return a, b, true
	}
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	a = a.Unmap()
	return a, a, true
}

// publicRange reports whether no address of [lo, hi] is in a non-public
// block.
func publicRange(lo, hi netip.Addr) bool {
	for _, b := range nonPublicBlocks {
		if b.Addr().Is4() != lo.Is4() {
			continue
		}
		if !hi.Less(b.Addr()) && !lastAddr(b).Less(lo) {
			return false
		}
	}
	return true
}

// lastAddr is the last address of p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8)) //nolint:gosec // i%8 is 0..7
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
