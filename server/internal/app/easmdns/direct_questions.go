package easmdns

// Direct questions and scope exclusions. An exclusion means "do not test this
// system". A question to the platform's resolver does not touch the system;
// the lame delegation check also sends questions to name servers themselves,
// and those may be the excluded machine.
//
// So a question is not sent to a name server when the name it is about, any
// name that led to the server's address, or the address itself is excluded.
// The guard sits right before the DNS client: the address it compares is the
// address that would be dialed. When the exclusions cannot be read, no
// question is sent to any name server (fail closed).

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"github.com/openctemio/contract/dnsposture"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Why a question was not sent to a name server, as the reason of its answer.
const (
	reasonNameExcluded     = "name_excluded"
	reasonServerExcluded   = "server_excluded"
	reasonExclusionsUnread = "exclusions_unread"
)

// The same reasons as the checks read them.
var (
	errNameExcluded     = errors.New("dns: the name is excluded from scope")
	errServerExcluded   = errors.New("dns: the name server is excluded from scope")
	errExclusionsUnread = errors.New("the scope exclusions could not be read, so no name server was asked")
)

// errHeldBack is a question the guard did not send. To the collector it is an
// unusable answer, not a silent server: the server may still be asked about
// another name.
var errHeldBack = fmt.Errorf("dns: not sent: %w", dnsposture.ErrMalformed)

// directGuard is the Asker of one collection for one organization.
type directGuard struct {
	dns      dnsposture.Asker
	excluded *scopeapp.ExclusionMatcher // nil: not read, no direct question

	mu    sync.Mutex
	names map[netip.Addr][]string // address -> the names that led to it
}

// newDirectGuard reads the exclusions when the collection may ask name
// servers directly, which only the delegation set does.
func newDirectGuard(ctx context.Context, dns dnsposture.Asker, src ExclusionSource, tenantID shared.ID, sets []dnsposture.Set) *directGuard {
	g := &directGuard{dns: dns, names: map[netip.Addr][]string{}}
	if src != nil && slices.Contains(sets, dnsposture.SetDelegation) {
		if m, err := src.LoadExclusionMatcher(ctx, tenantID); err == nil {
			g.excluded = m
		}
	}
	return g
}

// Ask implements dnsposture.Asker.
func (g *directGuard) Ask(ctx context.Context, q dnsposture.Question) (dnsposture.Reply, error) {
	if q.Server != "" {
		if g.heldBack(q) != "" {
			return dnsposture.Reply{}, errHeldBack
		}
		return g.dns.Ask(ctx, q)
	}
	rep, err := g.dns.Ask(ctx, q)
	if err == nil {
		g.learn(q.Name, rep.Records)
	}
	return rep, err
}

// learn keeps which names lead to an address: the one asked, and every alias
// on the way.
func (g *directGuard) learn(name string, records []dnsposture.Record) {
	names := []string{name}
	var addrs []netip.Addr
	for _, r := range records {
		switch r.Type {
		case "CNAME":
			names = append(names, r.Data)
		case "A", "AAAA":
			if a, err := netip.ParseAddr(r.Data); err == nil {
				addrs = append(addrs, a.Unmap())
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, a := range addrs {
		g.names[a] = append(g.names[a], names...)
	}
}

// heldBack is the reason not to send a question to its name server, "" when
// it may be sent.
func (g *directGuard) heldBack(q dnsposture.Question) string {
	if g.excluded == nil {
		return reasonExclusionsUnread
	}
	if g.excluded.Excluded(q.Name) {
		return reasonNameExcluded
	}
	values := []string{q.Server}
	if a, err := netip.ParseAddr(q.Server); err == nil {
		values = append(values, a.Unmap().String())
		g.mu.Lock()
		values = append(values, g.names[a.Unmap()]...)
		g.mu.Unlock()
	}
	if g.excluded.Excluded(values...) {
		return reasonServerExcluded
	}
	return ""
}

// mark writes the reason on every answer of a name server that was held back.
// An answer the collector gave without asking (the server was silent before)
// is marked too, so that it is not read as an observation.
func (g *directGuard) mark(out *dnsposture.Output) {
	for i, a := range out.Answers {
		if a.Server == "" {
			continue
		}
		if reason := g.heldBack(a.Question); reason != "" {
			out.Answers[i] = dnsposture.Answer{Question: a.Question, State: dnsposture.StateNotAsked, Reason: reason}
		}
	}
}

// heldBackByScope reports whether err is one of the guard's reasons.
func heldBackByScope(err error) bool {
	return errors.Is(err, errNameExcluded) || errors.Is(err, errServerExcluded) || errors.Is(err, errExclusionsUnread)
}

// leftOut is what a check did not learn because a name server was not asked.
type leftOut struct {
	private  []string // name servers with a private address
	excluded []string // name servers that are excluded from scope
	name     bool     // the name itself is excluded
	unread   bool     // the exclusions could not be read
}

// note records why ns was not asked. It reports whether err is such a reason.
func (l *leftOut) note(ns string, err error) bool {
	switch {
	case errors.Is(err, errNameExcluded):
		l.name = true
	case errors.Is(err, errExclusionsUnread):
		l.unread = true
	case errors.Is(err, errServerExcluded):
		if !slices.Contains(l.excluded, ns) {
			l.excluded = append(l.excluded, ns)
		}
	default:
		return false
	}
	return true
}

// byScope reports whether something was left out because of the exclusions:
// then the delegation is not judged at all.
//
// Known limit: one excluded name server is enough. When another server of the
// same delegation was asked and does not serve the zone, that is not reported
// either. "Not checked" is the safe answer.
func (l *leftOut) byScope() bool { return l.name || l.unread || len(l.excluded) > 0 }
