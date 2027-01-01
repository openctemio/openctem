package httpsec

import (
	"errors"
	"net/url"
	"slices"
	"strings"
)

// ErrRouteHeld refuses a connection whose saved proxy cannot be used: it is
// neither sent to the proxy nor around it.
var ErrRouteHeld = errors.New("outbound connections are on hold: the saved proxy cannot be used")

// HeldRoutes is the table of settings that cannot be compiled: a class set to
// connect directly, and a destination on the reach-directly list, still do;
// every other connection is refused with ErrRouteHeld.
func HeldRoutes(s RouteSettings) *Routes {
	held := &routeProxy{id: "held", url: &url.URL{Scheme: schemeHTTP, Host: "held.invalid:80"},
		addr: "held.invalid:80", held: true}
	r := &Routes{source: RouteSourceConsole, proxies: map[string]*routeProxy{}, routes: map[Class]*routeProxy{}}
	defaultDirect := s.Default == "" || s.Default == RouteDirect
	for _, c := range allClasses {
		switch v := s.Routes[c]; {
		case v == RouteDirect, (v == "" || v == RouteDefault) && defaultDirect:
			r.routes[c] = nil
		default:
			r.routes[c] = held
		}
	}
	// The lists keep their readable entries.
	noProxy := slices.DeleteFunc(slices.Clone(s.NoProxy), func(e string) bool {
		return checkNoProxyEntry(strings.ToLower(strings.TrimSpace(e))) != nil
	})
	lookup := slices.DeleteFunc(slices.Clone(s.ProxyLookup), func(e string) bool {
		_, err := normalizeLookupEntry(e)
		return err != nil
	})
	// Neither list can fail now.
	_ = r.compileLists(noProxy, lookup, true)
	r.gen = routeGen.Add(1)
	return r
}

// HeldClasses lists the classes whose connections are refused.
func (r *Routes) HeldClasses() []Class {
	var out []Class
	for _, c := range allClasses {
		if p := r.routeFor(c); p != nil && p.held {
			out = append(out, c)
		}
	}
	return out
}
