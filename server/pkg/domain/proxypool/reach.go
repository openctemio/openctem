package proxypool

import (
	"net/netip"

	"github.com/openctemio/contract/addrscope"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// UnansweredPool is a pool sensors use and nobody said where it leads.
type UnansweredPool struct {
	TenantID shared.ID
	ID       shared.ID
	Name     string
	Sensors  int
}

// NeedsReachConfirm reports whether a new endpoint list adds a proxy that may
// be outside (a public address, or a name, whose address nobody can tell
// here) to a pool that carries every target: internal targets would go
// through it, so a person says again where the pool leads.
func (p *Pool) NeedsReachConfirm(entries []ListEntry) bool {
	if p.Carries != AppliesAll {
		return false
	}
	have := make(map[string]bool, len(p.Endpoints))
	for _, e := range p.Endpoints {
		have[endpointKey(e.Scheme, e.Host, e.Port)] = true
	}
	for _, e := range entries {
		if have[endpointKey(e.Scheme, e.Host, e.Port)] {
			continue
		}
		if a, err := netip.ParseAddr(e.Host); err != nil || !addrscope.IsInternal(a) {
			return true
		}
	}
	return false
}
