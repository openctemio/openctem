package scope

import "time"

// RecordedAddress is an address the inventory records for a name. SeenAt is
// when the link was last confirmed (zero: not known).
type RecordedAddress struct {
	Name    string
	Address string
	SeenAt  time.Time
}

// HostName is a host name as exclusions compare it: lower case, ASCII, no
// trailing dot. ok is false for anything else (a URL, host:port, a wildcard).
func HostName(s string) (name string, ok bool) {
	wildcard, name := splitDomainWildcard(s)
	return name, !wildcard && name != "" && hostnameOnly(name)
}

// HostName is the name a name exclusion holds, and whether it covers what is
// under the name too. ok is false for every other kind: a URL or path
// exclusion is about part of a site, not about the machine.
func (e *Exclusion) HostName() (name string, wildcard, ok bool) {
	if e == nil || (e.exclusionType != ExclusionTypeDomain && e.exclusionType != ExclusionTypeSubdomain) {
		return "", false, false
	}
	wildcard, name = splitDomainWildcard(e.pattern)
	return name, wildcard, name != "" && hostnameOnly(name)
}

// RefForAddress names the exclusion for an address left out because the
// excluded name resolves to it.
func (e *Exclusion) RefForAddress(r RecordedAddress) RuleRef {
	ref := RuleRef{Kind: RuleExclusion, ID: e.ID().String(), Pattern: e.pattern, ResolvedName: e.pattern}
	if !r.SeenAt.IsZero() {
		at := r.SeenAt.UTC()
		ref.ResolvedAt = &at
	}
	return ref
}
