package runlog

import (
	"errors"
	"net/netip"
	"strings"
	"time"
)

// ErrTooSlow is a lookup read that was stopped for time: nothing is known
// about what it did not read.
var ErrTooSlow = errors.New("the run log read took too long")

// Held is whether a job's own target list holds the host or address of a
// lookup. A run log names only what a connection reached, so a host that did
// not respond is known from the job alone.
type Held int

const (
	HeldNo Held = iota
	HeldYes
	// HeldUnknown: the list cannot be read, it names a parent domain of the
	// host, or it names an address where the question names a host (or the
	// reverse) and nothing links the two. Also a job for the host that a sensor
	// gave back to the queue: when it had it is not known.
	HeldUnknown
)

// JobTargets is what TargetsHold judges.
type JobTargets struct {
	Targets []string
	// Logged are the names among the job's hosts whose addresses its run log
	// holds: for an address lookup, a name among them went elsewhere.
	Logged []string
}

// TargetsHold judges the targets of one job for lookup q. known are the
// addresses the inventory holds for a looked up host, or the names it holds
// for a looked up address.
func TargetsHold(j JobTargets, q Query, known []string) Held {
	if len(j.Targets) == 0 {
		return HeldUnknown
	}
	names, addrs := map[string]bool{}, []netip.Addr{}
	if q.Addr.IsValid() {
		addrs = append(addrs, q.Addr.Unmap())
		for _, n := range known {
			names[NormalizeHost(n)] = true
		}
	} else {
		names[NormalizeHost(q.Host)] = true
		for _, k := range known {
			if a, err := netip.ParseAddr(k); err == nil {
				addrs = append(addrs, a.Unmap())
			}
		}
	}
	delete(names, "")
	logged := map[string]bool{}
	for _, n := range j.Logged {
		logged[NormalizeHost(n)] = true
	}
	held := HeldNo
	for _, t := range j.Targets {
		switch h := targetHolds(t, q, names, addrs, logged); h {
		case HeldYes:
			return HeldYes
		case HeldUnknown:
			held = HeldUnknown
		case HeldNo:
		}
	}
	return held
}

func targetHolds(target string, q Query, names map[string]bool, addrs []netip.Addr, logged map[string]bool) Held {
	target = strings.TrimSpace(target)
	if in, ok := addressRange(target); ok {
		for _, a := range addrs {
			if in(a) {
				return HeldYes
			}
		}
		if len(addrs) == 0 {
			return HeldUnknown // a name without a known address
		}
		return HeldNo
	}
	if suffix, ok := strings.CutPrefix(strings.ToLower(target), "*."); ok {
		if underDomain(names, suffix) {
			return HeldYes
		}
		if q.Addr.IsValid() {
			return HeldUnknown
		}
		return HeldNo
	}
	host := NormalizeHost(target)
	switch {
	case host == "":
		return HeldUnknown
	case names[host]:
		return HeldYes
	case underDomain(names, host):
		return HeldUnknown // a job on a domain may go on to the names under it
	case q.Addr.IsValid() && !logged[host]:
		return HeldUnknown // a name whose address then is not recorded
	}
	return HeldNo
}

// underDomain reports whether any of names is under domain.
func underDomain(names map[string]bool, domain string) bool {
	for n := range names {
		if strings.HasSuffix(n, "."+domain) {
			return true
		}
	}
	return false
}

// addressRange reads a target that names addresses: one address (also with a
// port or in a URL), a CIDR, or "first-last" ("10.0.0.1-10.0.0.9",
// "10.0.0.1-9").
func addressRange(s string) (func(netip.Addr) bool, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		return p.Contains, true
	}
	if a, err := netip.ParseAddr(NormalizeHost(s)); err == nil {
		return func(x netip.Addr) bool { return x == a }, true
	}
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		return nil, false
	}
	lo, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil {
		return nil, false
	}
	last = strings.TrimSpace(last)
	if !strings.ContainsAny(last, ".:") {
		last = lo.String()[:strings.LastIndexAny(lo.String(), ".:")+1] + last
	}
	hi, err := netip.ParseAddr(last)
	if err != nil {
		return nil, false
	}
	return func(x netip.Addr) bool { return x.BitLen() == lo.BitLen() && lo.Compare(x) <= 0 && x.Compare(hi) <= 0 }, true
}

// JobMatch is a job a sensor took whose target list holds the looked up
// host, or may hold it.
type JobMatch struct {
	Task Task
	Held Held
	// Status is the job's (commands.status).
	Status string
	// From and To bound the time it could send requests: from when a sensor
	// took it to its end, or to now.
	From, To time.Time
}
