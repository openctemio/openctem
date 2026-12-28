package ingest

import (
	"net/netip"
	"strings"
)

// coverPlaces answers coverTarget.coversLocator for all targets of a scope at
// once. Each target is read once; a locator is found by its host, its parent
// names, its address and the ranges that hold it, so the work does not grow
// with the number of targets. It decides which assets a report may change:
// the answer must be exactly that of asking the targets one by one.
type coverPlaces struct {
	hosts    map[string]*hostPaths
	addrs    map[netip.Addr]addrTarget
	prefixes map[int]map[netip.Prefix]bool // by length
	// steps counts the lookups (a guard test).
	steps int
}

// hostPaths are the targets on one host.
type hostPaths struct {
	whole bool // a target without a path: the host and every name under it
	paths map[string]bool
}

// addrTarget is a target whose host is an address, as it was written.
type addrTarget struct {
	host    string
	several bool // written in more than one way
}

func newCoverPlaces(targets []coverTarget) *coverPlaces {
	c := &coverPlaces{hosts: map[string]*hostPaths{}, addrs: map[netip.Addr]addrTarget{}, prefixes: map[int]map[netip.Prefix]bool{}}
	for _, t := range targets {
		if t.prefix != nil {
			n := t.prefix.Bits()
			if c.prefixes[n] == nil {
				c.prefixes[n] = map[netip.Prefix]bool{}
			}
			c.prefixes[n][*t.prefix] = true
			continue
		}
		h := c.hosts[t.host]
		if h == nil {
			h = &hostPaths{paths: map[string]bool{}}
			c.hosts[t.host] = h
		}
		if t.path == "" {
			h.whole = true
		} else {
			h.paths[t.path] = true
		}
		if ip, err := netip.ParseAddr(t.host); err == nil {
			ip = ip.Unmap()
			known, ok := c.addrs[ip]
			c.addrs[ip] = addrTarget{host: t.host, several: known.several || (ok && known.host != t.host)}
		}
	}
	return c
}

// covers reports whether any target covers the locator.
func (c *coverPlaces) covers(host, path string) bool {
	if c == nil {
		return false
	}
	c.steps++
	// The host itself: a host-level asset is covered by any target on it, a
	// path must be a target's path or below it.
	if h := c.hosts[host]; h != nil {
		if h.whole || path == "" || h.paths[path] {
			return true
		}
		for i := range len(path) {
			if path[i] == '/' && h.paths[path[:i]] {
				return true
			}
		}
	}
	// A name under a target without a path.
	for rest := host; ; {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok {
			break
		}
		c.steps++
		if h := c.hosts[parent]; h != nil && h.whole {
			return true
		}
		rest = parent
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	// The same address written another way; written the same way it was
	// decided above, with its path.
	if t, ok := c.addrs[ip]; ok && (t.several || t.host != host) {
		return true
	}
	if ip.Zone() != "" { // a range holds no address with a zone
		return false
	}
	for n, of := range c.prefixes {
		c.steps++
		if p, err := ip.Prefix(n); err == nil && of[p] {
			return true
		}
	}
	return false
}
