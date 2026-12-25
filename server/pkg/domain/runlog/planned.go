package runlog

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// ErrTooSlow is a lookup read that was stopped for time: nothing is known
// about what it did not read.
var ErrTooSlow = errors.New("the run log read took too long")

// Held is whether a job's own target list holds the host or address of a
// lookup. A run log names only what a connection reached, so a host that did
// not respond is known from the job alone.
type Held uint8

const (
	HeldNo Held = iota
	HeldYes
	// HeldUnknown: the list cannot be read, it names a parent domain of the
	// host, or it names an address where the question names a host (or the
	// reverse) and nothing links the two. Also a job for the host that a sensor
	// gave back to the queue: when it had it is not known.
	HeldUnknown
)

// JobTargets is what a Matcher judges.
type JobTargets struct {
	Targets []string
	// Logged are the names among the job's hosts whose addresses its run log
	// holds: for an address lookup, a name among them went elsewhere.
	Logged []string
}

// Subject is what a question asks about, with what the inventory knows of it.
type Subject struct {
	// Exactly one of Host and Addr is set.
	Host string
	Addr netip.Addr
	// Known are the addresses the inventory holds for the host, or the names it
	// holds for the address.
	Known []string
}

// Matcher judges the targets of a job for many subjects at once: a target is
// looked up, not compared with each subject.
type Matcher struct {
	n int
	// names are the subjects under each of their names, parents those with a
	// name under a domain; addrs are their addresses, sorted.
	names, parents map[string][]int
	addrs          []subjectAddr
	// byAddr are the subjects that are an address, unplaced the hosts without a
	// known address.
	byAddr, unplaced []int
}

type subjectAddr struct {
	addr netip.Addr
	i    int
}

// NewMatcher returns a matcher for the subjects, answered in their order.
func NewMatcher(subjects []Subject) *Matcher {
	m := &Matcher{n: len(subjects), names: map[string][]int{}, parents: map[string][]int{}}
	for i, s := range subjects {
		names, addrs := []string{s.Host}, []netip.Addr{}
		if s.Addr.IsValid() {
			names, addrs = s.Known, append(addrs, s.Addr.Unmap())
			m.byAddr = append(m.byAddr, i)
		} else {
			for _, k := range s.Known {
				if a, err := netip.ParseAddr(k); err == nil {
					addrs = append(addrs, a.Unmap())
				}
			}
			if len(addrs) == 0 {
				m.unplaced = append(m.unplaced, i)
			}
		}
		for _, n := range names {
			if n = NormalizeHost(n); n != "" {
				m.addName(n, i)
			}
		}
		for _, a := range addrs {
			m.addrs = append(m.addrs, subjectAddr{a, i})
		}
	}
	slices.SortFunc(m.addrs, func(a, b subjectAddr) int { return a.addr.Compare(b.addr) })
	return m
}

func (m *Matcher) addName(name string, i int) {
	add := func(to map[string][]int, k string) {
		if l := to[k]; len(l) == 0 || l[len(l)-1] != i {
			to[k] = append(l, i)
		}
	}
	add(m.names, name)
	for {
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return
		}
		if name = parent; name != "" {
			add(m.parents, name)
		}
	}
}

// Match judges the targets of one job for every subject; nil when it holds
// none and may hold none.
func (m *Matcher) Match(j JobTargets) []Held {
	v := verdict{m: m}
	if len(j.Targets) == 0 {
		v.all(HeldUnknown)
		return v.held
	}
	var logged map[string]bool
	if len(m.byAddr) > 0 {
		logged = make(map[string]bool, len(j.Logged))
		for _, n := range j.Logged {
			logged[NormalizeHost(n)] = true
		}
	}
	for _, t := range j.Targets {
		m.target(strings.TrimSpace(t), logged, &v)
	}
	if v.unloggedName {
		v.set(m.byAddr, HeldUnknown)
	}
	if v.address {
		v.set(m.unplaced, HeldUnknown) // a name without a known address
	}
	return v.held
}

func (m *Matcher) target(target string, logged map[string]bool, v *verdict) {
	if lo, hi, ok := addressRange(target); ok {
		v.address = true
		at, _ := slices.BinarySearchFunc(m.addrs, lo, func(s subjectAddr, a netip.Addr) int { return s.addr.Compare(a) })
		for ; at < len(m.addrs) && m.addrs[at].addr.Compare(hi) <= 0; at++ {
			v.one(m.addrs[at].i, HeldYes)
		}
		return
	}
	name, wildcard := strings.CutPrefix(target, "*.")
	host := NormalizeHost(name)
	switch {
	case host == "":
		v.all(HeldUnknown)
		return
	case wildcard:
		v.set(m.parents[host], HeldYes)
		v.unloggedName = true
		return
	}
	v.set(m.names[host], HeldYes)
	v.set(m.parents[host], HeldUnknown) // a job on a domain may go on to the names under it
	if len(m.byAddr) > 0 && !logged[host] {
		v.unloggedName = true // a name whose address then is not recorded
	}
}

// verdict collects one job's answers: yes wins over unknown.
type verdict struct {
	m    *Matcher
	held []Held
	// address: a target names addresses. unloggedName: a target is a name whose
	// address is not recorded.
	address, unloggedName bool
}

func (v *verdict) one(i int, h Held) {
	if v.held == nil {
		v.held = make([]Held, v.m.n)
	}
	if v.held[i] != HeldYes {
		v.held[i] = h
	}
}

func (v *verdict) set(is []int, h Held) {
	for _, i := range is {
		v.one(i, h)
	}
}

func (v *verdict) all(h Held) {
	for i := range v.m.n {
		v.one(i, h)
	}
}

// addressRange reads a target that names addresses, as the first and the last
// of them: one address (also with a port or in a URL), a CIDR, or "first-last"
// ("10.0.0.1-10.0.0.9", "10.0.0.1-9").
func addressRange(s string) (lo, hi netip.Addr, ok bool) {
	if s == "" || !strings.ContainsAny(s, ".:") {
		return lo, hi, false
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			p = p.Masked()
			return p.Addr(), lastAddr(p), true
		}
	}
	if a, err := netip.ParseAddr(NormalizeHost(s)); err == nil {
		return a, a, true
	}
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		return lo, hi, false
	}
	lo, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil {
		return lo, hi, false
	}
	last = strings.TrimSpace(last)
	if !strings.ContainsAny(last, ".:") {
		last = lo.String()[:strings.LastIndexAny(lo.String(), ".:")+1] + last
	}
	if hi, err = netip.ParseAddr(last); err != nil || hi.BitLen() != lo.BitLen() {
		return lo, hi, false
	}
	return lo, hi, true
}

// lastAddr is the last address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for bit := p.Bits(); bit < len(b)*8; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// JobMatch is a job a sensor took whose target list holds, or may hold, the
// host of at least one question.
type JobMatch struct {
	Task Task
	// Held is one entry for each question, in their order.
	Held []Held
	// Status is the job's (commands.status).
	Status string
	// From and To bound the time it could send requests: from when a sensor
	// took it to its end, or to now.
	From, To time.Time
}
