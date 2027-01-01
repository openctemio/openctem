package httpsec

import "time"

// byNameFor is how long a proxy that refused an address and accepted the name
// is asked by name at once.
const byNameFor = 10 * time.Minute

func (p *routeProxy) rememberByName() { p.byNameUntil.Store(statusNow().Add(byNameFor).Unix()) }

func (p *routeProxy) decidesByName() bool { return statusNow().Unix() < p.byNameUntil.Load() }

// DecidesByName reports that the proxy refused an address and then accepted
// the name, and is asked by name for now (this server only).
func (r *Routes) DecidesByName(id string) bool {
	if r == nil {
		return false
	}
	p := r.proxies[id]
	return p != nil && p.decidesByName()
}
