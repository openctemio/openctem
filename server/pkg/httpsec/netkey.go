package httpsec

import (
	"net/netip"
)

// ipv6NetworkBits is the prefix one IPv6 caller is counted by: a single host
// or office normally holds at least a whole /64.
const ipv6NetworkBits = 64

// NetworkKey is the address a per-address sign-in limit counts by: an IPv4
// address as it is (also when written as IPv4-mapped IPv6), an IPv6 address
// as its /64. A value that is not an address is returned unchanged. It is a
// counting key only: logs and audit records keep the address itself.
func NetworkKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.WithZone("").Prefix(ipv6NetworkBits)
	if err != nil {
		return ip
	}
	return prefix.String()
}
