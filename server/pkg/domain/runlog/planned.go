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
	// KnownCut: the inventory holds more than Known.
	KnownCut bool
}

// Matcher judges the targets of a job for many subjects at once: a target is
// looked up, not compared with each subject.
type Matcher struct {
	n int
	// names are the subjects under each of their names, parents those with a
	// name under a domain; addrs are their addresses, sorted.
	names, parents map[string][]int
	addrs          []subjectAddr
	// byAddr are the subjects that are an address. unplaced are the hosts whose
	// addresses are not known, or not all; unnamed the addresses whose names are
	// not all known.
	byAddr, unplaced, unnamed []int
}

type subjectAddr struct {
	addr netip.Addr
	i    int
}

// NewMatcher returns a matcher for the subjects, answered in their order.
func NewMatcher(subjects []Subject) *Matcher {
	m := &Matcher{n: len(subjects), names: map[string][]int{}, parents: map[string][]int{}}
	for i, s := range subjects {
		names, addrs, cut := []string{s.Host}, []netip.Addr{}, s.KnownCut
		if s.Addr.IsValid() {
			names, addrs = s.Known, append(addrs, s.Addr.Unmap())
			m.byAddr = append(m.byAddr, i)
		} else {
			for _, k := range s.Known {
				if a, err := netip.ParseAddr(k); err == nil && a.Zone() == "" {
					addrs = append(addrs, a.Unmap())
				} else {
					cut = true
				}
			}
			if cut || len(addrs) == 0 {
				m.unplaced = append(m.unplaced, i)
			}
		}
		for _, n := range names {
			if n = NormalizeHost(n); n != "" {
				m.addName(n, i)
			} else {
				cut = true
			}
		}
		if cut && s.Addr.IsValid() {
			m.unnamed = append(m.unnamed, i)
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
	if v.name {
		v.set(m.unnamed, HeldUnknown) // it may be one of the names not known
	}
	if v.address {
		v.set(m.unplaced, HeldUnknown) // a name without a known address
	}
	return v.held
}

func (m *Matcher) target(target string, logged map[string]bool, v *verdict) {
	lo, hi, kind := addressRange(target)
	switch kind {
	case unreadable:
		v.all(HeldUnknown)
		return
	case addresses:
		v.address = true
		at, _ := slices.BinarySearchFunc(m.addrs, lo, func(s subjectAddr, a netip.Addr) int { return s.addr.Compare(a) })
		for ; at < len(m.addrs) && m.addrs[at].addr.Compare(hi) <= 0; at++ {
			v.one(m.addrs[at].i, HeldYes)
		}
		return
	case noAddress:
	}
	name, wildcard := strings.CutPrefix(target, "*.")
	host := NormalizeHost(name)
	switch {
	case host == "":
		v.all(HeldUnknown)
		return
	case numeric(host):
		// Addresses in a form that is not read ("10.0.1-5.1"), no name.
		v.set(m.names[host], HeldYes)
		v.all(HeldUnknown)
		return
	case wildcard:
		v.name = true
		v.set(m.parents[host], HeldYes)
		v.unloggedName = true
		return
	}
	v.name = true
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
	// address: a target names addresses. name: a target is a name; unloggedName:
	// one whose address is not recorded.
	address, name, unloggedName bool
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

// What a target names, as addressRange reads it.
type targetKind int

const (
	noAddress targetKind = iota
	addresses
	// unreadable: it names addresses that cannot be compared with others.
	unreadable
)

// addressRange reads a target that names addresses, as the first and the last
// of them: one address (also with a port or in a URL), a CIDR, or "first-last"
// ("10.0.0.1-10.0.0.9", "10.0.0.1-9"). An IPv4 address written as IPv6 is read as
// IPv4. An address of one network interface ("fe80::1%eth0"), a range that ends
// before it starts and one of two families cannot be compared.
func addressRange(s string) (lo, hi netip.Addr, kind targetKind) {
	if s == "" || !strings.ContainsAny(s, ".:") {
		return lo, hi, noAddress
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			if a, bits := p.Addr(), p.Bits(); a.Is4In6() {
				if bits < 96 {
					return lo, hi, unreadable
				}
				p = netip.PrefixFrom(a.Unmap(), bits-96)
			}
			p = p.Masked()
			return p.Addr(), lastAddr(p), addresses
		}
	}
	if a, err := netip.ParseAddr(NormalizeHost(s)); err == nil {
		if a.Zone() != "" {
			return lo, hi, unreadable
		}
		return a, a, addresses
	}
	first, last, ok := strings.Cut(s, "-")
	if !ok {
		return lo, hi, noAddress
	}
	lo, err := netip.ParseAddr(strings.TrimSpace(first))
	if err != nil {
		return lo, hi, noAddress
	}
	lo = lo.Unmap()
	last = strings.TrimSpace(last)
	if !strings.ContainsAny(last, ".:") {
		last = lo.String()[:strings.LastIndexAny(lo.String(), ".:")+1] + last
	}
	hi, err = netip.ParseAddr(last)
	hi = hi.Unmap()
	if err != nil || lo.Zone() != "" || hi.Zone() != "" || hi.BitLen() != lo.BitLen() || hi.Less(lo) {
		return lo, hi, unreadable
	}
	return lo, hi, addresses
}

// numeric reports whether the last label of host is a number or a range of
// numbers: no host name of the internet ends so.
func numeric(host string) bool {
	last := host[strings.LastIndex(host, ".")+1:]
	return last != "" && last[0] >= '0' && last[0] <= '9' && strings.Trim(last, "0123456789-") == ""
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
