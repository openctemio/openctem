package httpsec

// Per-class outcome counters of this server's outbound requests, for the
// console's Outbound connections status (last success, last failure, counts
// in the last 24 hours). In memory, per server; the console setting merges
// the servers' figures.

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// statusBuckets is the window of the counters, one bucket per hour.
const statusBuckets = 24

// ClassStatus is one class's outcomes on this server.
type ClassStatus struct {
	Class       Class     `json:"class"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastFailure time.Time `json:"last_failure,omitzero"`
	// LastProblem is the EgressProblem code of the last failure.
	LastProblem string `json:"last_problem,omitempty"`
	OK24h       int    `json:"ok_24h"`
	Failed24h   int    `json:"failed_24h"`
}

type classCounters struct {
	lastOK, lastFail time.Time
	lastProblem      string
	hour             [statusBuckets]int64 // hour index of each bucket
	ok, failed       [statusBuckets]int
}

var (
	statusMu  sync.Mutex
	statusMap = map[Class]*classCounters{}
	statusNow = time.Now
)

// recordOutcome counts one request of class c. A request that got any HTTP
// answer is a success: the route works, whatever the server said.
func recordOutcome(c Class, err error) {
	if errors.Is(err, context.Canceled) {
		return // the caller gave up; says nothing about the route
	}
	now := statusNow()
	h := now.Unix() / 3600
	i := int(h % statusBuckets)
	statusMu.Lock()
	defer statusMu.Unlock()
	cc := statusMap[c]
	if cc == nil {
		cc = &classCounters{}
		statusMap[c] = cc
	}
	if cc.hour[i] != h {
		cc.hour[i], cc.ok[i], cc.failed[i] = h, 0, 0
	}
	if err == nil {
		cc.lastOK = now
		cc.ok[i]++
		return
	}
	cc.lastFail = now
	cc.lastProblem = string(ClassifyEgress(err))
	cc.failed[i]++
}

// EgressStatus returns this server's outcomes of every class.
func EgressStatus() []ClassStatus {
	h := statusNow().Unix() / 3600
	statusMu.Lock()
	defer statusMu.Unlock()
	out := make([]ClassStatus, 0, len(allClasses))
	for _, c := range allClasses {
		s := ClassStatus{Class: c}
		if cc := statusMap[c]; cc != nil {
			s.LastSuccess, s.LastFailure, s.LastProblem = cc.lastOK, cc.lastFail, cc.lastProblem
			for i := range statusBuckets {
				if h-cc.hour[i] < statusBuckets {
					s.OK24h += cc.ok[i]
					s.Failed24h += cc.failed[i]
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// EgressProblem is why a request on an outbound route failed, in words a
// platform administrator acts on. It never carries any part of the cause.
type EgressProblem string

// Egress problems.
const (
	EgressOK               EgressProblem = "ok"
	EgressDNS              EgressProblem = "dns"
	EgressLookupNotAllowed EgressProblem = "lookup_not_allowed"
	EgressBlocked          EgressProblem = "blocked"
	EgressProxyUnreachable EgressProblem = "proxy_unreachable"
	EgressProxyAuth        EgressProblem = "proxy_auth"
	// EgressProxyAuthWindows: the proxy asks for an NTLM or Kerberos
	// sign-in and offers no user name and password one.
	EgressProxyAuthWindows EgressProblem = "proxy_auth_windows"
	EgressProxyRefused     EgressProblem = "proxy_refused"
	EgressTLSUntrusted     EgressProblem = "tls_untrusted"
	EgressTimeout          EgressProblem = "timeout"
	EgressUnreachable      EgressProblem = "unreachable"
	EgressHeld             EgressProblem = "held"
	EgressFailed           EgressProblem = "failed"
)

// ClassifyEgress maps a request error to an EgressProblem (EgressOK for nil).
func ClassifyEgress(err error) EgressProblem {
	if err == nil {
		return EgressOK
	}
	var lookup *ProxyLookupError
	var refused *ProxyRefusedError
	var unreachable *ProxyUnreachableError
	switch {
	case errors.Is(err, ErrRouteHeld):
		return EgressHeld
	case errors.As(err, &lookup):
		return EgressLookupNotAllowed
	case errors.As(err, &refused):
		if refused.Status == 407 {
			windows := slices.Contains(refused.Schemes, schemeNTLM) || slices.Contains(refused.Schemes, schemeNegotiate)
			if windows && !slices.Contains(refused.Schemes, schemeBasic) {
				return EgressProxyAuthWindows
			}
			return EgressProxyAuth
		}
		return EgressProxyRefused
	case errors.As(err, &unreachable):
		return EgressProxyUnreachable
	case errors.Is(err, ErrBlockedDestination):
		return EgressBlocked
	}
	switch classifyOutbound(err) {
	case OutboundUnreachable:
		if errors.Is(err, ErrUnresolvable) {
			return EgressDNS
		}
		return EgressUnreachable
	case OutboundCertificate:
		return EgressTLSUntrusted
	case OutboundTimeout:
		return EgressTimeout
	}
	return EgressFailed
}
