package scope

import "time"

// RecordedAddress is an address the inventory records for a name. SeenAt is
// when the link was last confirmed (zero: not known). Other says that Name is
// another name of the asset ("": its present one).
type RecordedAddress struct {
	Name    string
	Address string
	SeenAt  time.Time
	Other   OtherNameKind
}

// OtherNameKind is how an asset has a name besides its present one.
type OtherNameKind string

const (
	OtherNameFormer   OtherNameKind = "former"   // it was renamed
	OtherNameMerged   OtherNameKind = "merged"   // an asset merged into it had the name
	OtherNameRecorded OtherNameKind = "recorded" // its host name property holds it
)

// OtherName is a name that the asset now called Asset has besides that one.
type OtherName struct {
	Asset string
	Name  string
	Kind  OtherNameKind
}

func (k OtherNameKind) text() string {
	switch k {
	case OtherNameFormer:
		return "a former name of this asset"
	case OtherNameMerged:
		return "the name of an asset merged into this one"
	case OtherNameRecorded:
		return "the host name recorded for this asset"
	}
	return ""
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
	ref := RuleRef{Kind: RuleExclusion, ID: e.ID().String(), Pattern: e.pattern, ResolvedName: e.pattern, OtherName: r.Other}
	if !r.SeenAt.IsZero() {
		at := r.SeenAt.UTC()
		ref.ResolvedAt = &at
	}
	return ref
}
