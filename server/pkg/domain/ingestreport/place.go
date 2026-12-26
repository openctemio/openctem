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

// PlaceCovered reports whether a run looked again at the place of a finding:
// every target of the earlier job that could have found it is covered again.
//
// A target could have found it when it names the finding's host (or a range
// or parent domain of it) and not another port. When no earlier target names
// the host (a redirect, an address behind a name) any of them could have, so
// all of them count. A target is covered again by the same target, and a
// host or range also by the finding's own origin or address. An excluded
// address was not looked at. Without targets on either side nothing is known.
func PlaceCovered(p FindingPlace, earlier, covered, excluded []string) bool {
	own := placeOf(p)
	if own.host == "" || len(earlier) == 0 || len(covered) == 0 || excludesHost(excluded, own.host) {
		return false
	}
	now := make([]jobTarget, 0, len(covered))
	for _, t := range covered {
		if jt, ok := parseJobTarget(t); ok {
			now = append(now, jt)
		}
	}
	var could, all []jobTarget
	for _, t := range earlier {
		jt, ok := parseJobTarget(t)
		if !ok {
			return false
		}
		all = append(all, jt)
		if jt.names(own) {
			could = append(could, jt)
		}
	}
	if len(could) == 0 {
		could = all
	}
	_, err := netip.ParseAddr(own.host)
	for _, t := range could {
		// A name found through a range: its address may be a left out one.
		if err != nil && t.prefix.IsValid() && len(excluded) > 0 {
			return false
		}
		if !t.coveredBy(now, own) {
			return false
		}
	}
	return true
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

// names reports whether the target could have led to the place.
func (t jobTarget) names(p jobTarget) bool {
	if t.prefix.IsValid() {
		a, err := netip.ParseAddr(p.host)
		return err == nil && t.prefix.Contains(a)
	}
	if t.host != p.host && !strings.HasSuffix(p.host, "."+t.host) {
		return false
	}
	return t.port == "" || p.port == "" || t.port == p.port
}

func (t jobTarget) coveredBy(now []jobTarget, p jobTarget) bool {
	bare := t.prefix.IsValid() || (t.scheme == "" && t.port == "" && t.path == "")
	for _, n := range now {
		if n == t {
			return true
		}
		if !bare {
			continue
		}
		if n.prefix.IsValid() || n.host != p.host || n.path != "" {
			// A range covers the same address of another range.
			if t.prefix.IsValid() && n.prefix.IsValid() && n.names(p) {
				return true
			}
			continue
		}
		// The address of a range on its own, or the finding's own origin.
		if (n.port == "" && n.scheme == "" && t.prefix.IsValid()) ||
			(n.scheme != "" && n.scheme == p.scheme && n.port == p.port) {
			return true
		}
	}
	return false
}

// excludesHost reports whether an exclusion (an address, a range,
// "first-last", or a name with everything under it) holds host. The platform
// sends addresses and ranges only (scan.JobExclusions) and the sensor refuses
// anything else; a name is read for the day that changes. One it cannot read
// excludes everything.
func excludesHost(excluded []string, host string) bool {
	a, err := netip.ParseAddr(host)
	for _, e := range excluded {
		e = strings.TrimSpace(e)
		if pfx, perr := netip.ParsePrefix(e); perr == nil {
			if err == nil && pfx.Contains(a) {
				return true
			}
			continue
		}
		first, last, _ := strings.Cut(e, "-")
		if last == "" {
			last = first
		}
		lo, lerr := netip.ParseAddr(strings.TrimSpace(first))
		hi, herr := netip.ParseAddr(strings.TrimSpace(last))
		if lerr != nil || herr != nil {
			if h, _, serr := net.SplitHostPort(e); serr == nil {
				e = h
			}
			e = strings.TrimSuffix(strings.ToLower(e), ".")
			if e == "" || e == host || strings.HasSuffix(host, "."+e) || strings.ContainsAny(e, "-*/") {
				return true
			}
			continue
		}
		if err == nil && lo.Unmap().Compare(a) <= 0 && a.Compare(hi.Unmap()) <= 0 {
			return true
		}
	}
	return false
}
