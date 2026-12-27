package ingestreport

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// FindingPlace is where a finding was seen.
type FindingPlace struct {
	// Location is the finding's own location. Only an absolute URL is read.
	Location string
	// Asset is the name of the finding's asset: its host when Location is
	// not a URL.
	Asset string
	// Port is the finding's network port, 0 when unknown.
	Port int
}

// Host is the host the finding was seen at: a name or an address, empty when
// the place names none.
func (p FindingPlace) Host() string { return placeOf(p).host }

// RunPlaces answers for one run, place by place, whether it looked there
// again. Each target is read once for the run and found by its host or range,
// so the work grows with the findings plus the targets, not with their product.
type RunPlaces struct {
	earlier  map[string][]string // the targets of the earlier jobs, by scan
	jobs     map[string]*earlierJob
	covered  bool // the run covered a target
	same     map[jobTarget]bool
	origins  map[jobTarget]bool // scheme, host and port of a covered target without a path
	ranges   targetRanges
	excluded []exclusion
	left     map[string]bool // hosts by whether an exclusion holds them
	asked    map[placeKey]bool
	// steps counts the targets, exclusions and places read (a guard test).
	steps int
}

// placeKey is all of a place that counts: a job answers the same for every
// finding at one origin.
type placeKey struct{ scan, scheme, host, port string }

// earlierJob is the job that last saw findings, its targets by host.
type earlierJob struct {
	readable bool
	byHost   map[string][]jobTarget
	ranges   targetRanges
	all      again
}

// again is what has to be covered again for a group of targets.
type again struct {
	ranges     bool // one of the targets is a range
	lost       bool // one is not covered, wherever the finding is
	rangeLeft  bool // a range, not covered as it was
	hostLeft   bool // a bare host, not covered as it was
	targetsNum int
}

// NewRunPlaces prepares the answers for one run: the targets of the earlier
// jobs by the scan that last saw a finding, the targets the run covered, and
// the addresses it was told to leave out.
func NewRunPlaces(earlier map[string][]string, covered, excluded []string) *RunPlaces {
	r := &RunPlaces{
		earlier: earlier, jobs: map[string]*earlierJob{}, covered: len(covered) > 0,
		same: map[jobTarget]bool{}, origins: map[jobTarget]bool{},
		left: map[string]bool{}, asked: map[placeKey]bool{},
	}
	for _, raw := range covered {
		r.steps++
		t, ok := parseJobTarget(raw)
		if !ok {
			continue
		}
		r.same[t] = true
		switch {
		case t.prefix.IsValid():
			r.ranges.add(t)
		case t.path == "":
			r.origins[t] = true
		}
	}
	for _, e := range excluded {
		r.steps++
		r.excluded = append(r.excluded, parseExclusion(e))
	}
	return r
}

// Covered reports whether the run looked again at the place of a finding
// last seen by scan: every target of the earlier job that could have found it
// is covered again.
//
// A target could have found it when it names the finding's host (or a range
// or parent domain of it) and not another port. When no earlier target names
// the host (a redirect, an address behind a name) any of them could have, so
// all of them count. A target is covered again by the same target, and a
// host or range also by the finding's own origin or address. An excluded
// address was not looked at. Without targets on either side nothing is known.
func (r *RunPlaces) Covered(p FindingPlace, scan string) bool {
	r.steps++
	own := placeOf(p)
	if own.host == "" || !r.covered || len(r.earlier[scan]) == 0 {
		return false
	}
	key := placeKey{scan: scan, scheme: own.scheme, host: own.host, port: own.port}
	if known, ok := r.asked[key]; ok {
		return known
	}
	is := !r.leftOut(own.host) && r.coveredAgain(own, r.job(scan))
	r.asked[key] = is
	return is
}

func (r *RunPlaces) coveredAgain(own jobTarget, job *earlierJob) bool {
	if !job.readable {
		return false
	}
	addr, err := netip.ParseAddr(own.host)
	isName := err != nil
	var could again
	for host := own.host; host != ""; {
		for _, t := range job.byHost[host] {
			r.steps++
			if t.port == "" || own.port == "" || t.port == own.port {
				could.add(t, r.same)
			}
		}
		_, host, _ = strings.Cut(host, ".")
	}
	if !isName {
		for _, t := range job.ranges.holding(addr) {
			could.add(t, r.same)
		}
	}
	if could.targetsNum == 0 {
		could = job.all
	}
	switch {
	// A name found through a range: its address may be a left out one.
	case isName && could.ranges && len(r.excluded) > 0, could.lost:
		return false
	case !could.rangeLeft && !could.hostLeft:
		return true
	}
	// The finding's own origin, or for a range the address on its own or
	// another range that holds it.
	if own.scheme != "" && r.origins[jobTarget{scheme: own.scheme, host: own.host, port: own.port}] {
		return true
	}
	if could.hostLeft {
		return false
	}
	return r.origins[jobTarget{host: own.host}] || (!isName && len(r.ranges.holding(addr)) > 0)
}

// job reads the targets of an earlier job once.
func (r *RunPlaces) job(scan string) *earlierJob {
	if j, ok := r.jobs[scan]; ok {
		return j
	}
	j := &earlierJob{readable: true, byHost: map[string][]jobTarget{}}
	r.jobs[scan] = j
	for _, raw := range r.earlier[scan] {
		r.steps++
		t, ok := parseJobTarget(raw)
		if !ok {
			j.readable = false
			return j
		}
		j.all.add(t, r.same)
		if t.prefix.IsValid() {
			j.ranges.add(t)
		} else {
			j.byHost[t.host] = append(j.byHost[t.host], t)
		}
	}
	return j
}

func (r *RunPlaces) leftOut(host string) bool {
	if known, ok := r.left[host]; ok {
		return known
	}
	r.left[host] = excludesHost(r.excluded, host)
	return r.left[host]
}

func (a *again) add(t jobTarget, same map[jobTarget]bool) {
	a.targetsNum++
	isRange := t.prefix.IsValid()
	a.ranges = a.ranges || isRange
	switch {
	case same[t]:
	case isRange:
		a.rangeLeft = true
	case t.scheme == "" && t.port == "" && t.path == "":
		a.hostLeft = true
	default:
		a.lost = true
	}
}

// targetRanges finds the ranges that hold an address by their length.
type targetRanges map[int]map[netip.Prefix]jobTarget

func (m *targetRanges) add(t jobTarget) {
	if *m == nil {
		*m = targetRanges{}
	}
	n := t.prefix.Bits()
	if (*m)[n] == nil {
		(*m)[n] = map[netip.Prefix]jobTarget{}
	}
	(*m)[n][t.prefix] = t
}

func (m targetRanges) holding(a netip.Addr) []jobTarget {
	if a.Zone() != "" { // a range holds no address with a zone
		return nil
	}
	var out []jobTarget
	for n, of := range m {
		if p, err := a.Prefix(n); err == nil {
			if t, ok := of[p]; ok {
				out = append(out, t)
			}
		}
	}
	return out
}

// jobTarget is a target of a job, or the place of a finding.
type jobTarget struct {
	scheme string
	host   string
	port   string // "" = the target names none
	path   string
	prefix netip.Prefix
}

func placeOf(p FindingPlace) jobTarget {
	if strings.Contains(p.Location, "://") {
		if t, ok := parseJobTarget(p.Location); ok {
			return t
		}
	}
	t, _ := parseJobTarget(p.Asset)
	if p.Port > 0 {
		t.port = strconv.Itoa(p.Port)
	}
	return t
}

func parseJobTarget(raw string) (jobTarget, bool) {
	s := strings.TrimSpace(raw)
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return jobTarget{prefix: pfx.Masked()}, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return jobTarget{host: a.Unmap().String()}, true
	}
	var t jobTarget
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return t, false
	}
	t.scheme = strings.ToLower(u.Scheme)
	t.host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if a, err := netip.ParseAddr(t.host); err == nil {
		t.host = a.Unmap().String()
	}
	t.port = u.Port()
	if t.port == "" {
		switch t.scheme {
		case "http":
			t.port = "80"
		case "https":
			t.port = "443"
		}
	}
	t.path = strings.TrimSuffix(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		t.path += "?" + u.RawQuery
	}
	return t, t.host != ""
}

// exclusion is one address, range or name a job was told to leave out.
type exclusion struct {
	prefix netip.Prefix
	lo, hi netip.Addr
	name   string
	all    bool // cannot be read: excludes everything
}

func parseExclusion(e string) exclusion {
	e = strings.TrimSpace(e)
	if pfx, err := netip.ParsePrefix(e); err == nil {
		return exclusion{prefix: pfx}
	}
	first, last, _ := strings.Cut(e, "-")
	if last == "" {
		last = first
	}
	lo, lerr := netip.ParseAddr(strings.TrimSpace(first))
	hi, herr := netip.ParseAddr(strings.TrimSpace(last))
	if lerr == nil && herr == nil {
		return exclusion{lo: lo.Unmap(), hi: hi.Unmap()}
	}
	if h, _, err := net.SplitHostPort(e); err == nil {
		e = h
	}
	e = strings.TrimSuffix(strings.ToLower(e), ".")
	return exclusion{name: e, all: e == "" || strings.ContainsAny(e, "-*/")}
}

// excludesHost reports whether an exclusion (an address, a range,
// "first-last", or a name with everything under it) holds host. The platform
// sends addresses and ranges only (scan.JobExclusions) and the sensor refuses
// anything else; a name is read for the day that changes. One it cannot read
// excludes everything.
func excludesHost(excluded []exclusion, host string) bool {
	a, err := netip.ParseAddr(host)
	for _, e := range excluded {
		switch {
		case e.prefix.IsValid():
			if err == nil && e.prefix.Contains(a) {
				return true
			}
		case e.lo.IsValid():
			if err == nil && e.lo.Compare(a) <= 0 && a.Compare(e.hi) <= 0 {
				return true
			}
		case e.all || e.name == host || strings.HasSuffix(host, "."+e.name):
			return true
		}
	}
	return false
}
