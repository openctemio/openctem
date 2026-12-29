package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strconv"
	"strings"
	"time"

	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

const (
	// LeavingAttemptTTL is how long a sign-in may take after Continue.
	LeavingAttemptTTL = 10 * time.Minute
	// LeftTTL is how long a browser that signed in skips the page.
	LeftTTL = 90 * 24 * time.Hour
	// maxLeftAddresses bounds the cookie: the oldest address goes first.
	maxLeftAddresses = 8
	// maxLeavingValue is more than a full cookie value needs.
	maxLeavingValue = 1024

	leavingShown = "shown"
	leavingLeft  = "left"
	leavingKnown = "known"
)

const googleSignInHost = "accounts.google.com"

// The sign-in pages of Microsoft and Google: no page is shown before them,
// whoever set the connection up. The host must be equal.
var leavingExemptHosts = map[string]bool{
	"login.microsoftonline.com": true,
	googleSignInHost:            true,
}

// LeavingPage is what a person sees before the browser goes to a sign-in page
// an organization entered.
type LeavingPage struct {
	// Organization is the short name the person came with, or the display name
	// in a browser that completed a sign-in to the organization before. Empty
	// when neither is known: the page then says "an organization".
	Organization string `json:"organization,omitempty"`
	Host         string `json:"host"`
}

// LeavingInput is what the browser brings to the start of a sign-in.
type LeavingInput struct {
	// Confirmed: the person pressed Continue on the page. Only a request of
	// our own page may set it, never an address a link can carry.
	Confirmed bool
	// Left is the browser's signed list of addresses it signed in through.
	Left string
	// ShortName is what the person typed or the link held. It is shown back
	// only when it is the short name of the connection's organization, so a
	// link cannot put another organization's name on the page.
	ShortName string
}

// AddressOrigin says who entered the address of a connection. An error shows
// the page; the implementation logs its cause.
type AddressOrigin interface {
	AddressEnteredByOrganization(ctx context.Context, tenantID shared.ID, connectionID string) (bool, error)
}

// LeavingGate decides whether the page is shown. A nil gate, or one without an
// origin, never shows it: no organization can enter an address then.
type LeavingGate struct {
	key    []byte
	origin AddressOrigin
	now    func() time.Time
}

// LeavingKey derives the gate's key from the server's secret. Without a secret
// there is no key: one made from nothing would be known to everybody.
func LeavingKey(secret string) []byte {
	if secret == "" {
		return nil
	}
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte("openctem/sso-leaving/v1"))
	return h.Sum(nil)
}

// NewLeavingGate signs with key, which has no other use. Without a key nothing
// is kept, so the page is shown every time.
func NewLeavingGate(key []byte, origin AddressOrigin) *LeavingGate {
	return &LeavingGate{key: key, origin: origin, now: time.Now}
}

// leavingConnection is a connection as it stands now. trust holds the values
// that decide who can sign people in through it; a change shows the page again.
type leavingConnection struct {
	tenantID    shared.ID
	displayName string
	shortName   string
	id          string
	target      string
	trust       []string
}

// leavingDecision is the page to show, or nil to go on. shown is then the
// value of the attempt's cookie, empty when the page was not shown.
type leavingDecision struct {
	page  *LeavingPage
	shown string
}

func (g *LeavingGate) decide(ctx context.Context, c leavingConnection, in LeavingInput) (leavingDecision, error) {
	if g == nil || g.origin == nil {
		return leavingDecision{}, nil
	}
	if entered, err := g.origin.AddressEnteredByOrganization(ctx, c.tenantID, c.id); err == nil && !entered {
		return leavingDecision{}, nil
	}
	scheme, host, ok := leavingHost(c.target)
	if !ok {
		return leavingDecision{}, ErrSSOProviderMisconfigured
	}
	if scheme == schemeHTTPS && leavingExemptHosts[host] {
		return leavingDecision{}, nil
	}
	left := g.live(in.Left)
	for _, entry := range left {
		if g.valid(entry, leavingLeft, c) {
			return leavingDecision{}, nil
		}
	}
	if !in.Confirmed {
		return leavingDecision{page: &LeavingPage{Organization: g.nameFor(c, in.ShortName, left), Host: host}}, nil
	}
	if len(g.key) == 0 {
		return leavingDecision{}, nil
	}
	// The list goes along, so the answer of a provider can add to it without
	// reading a second cookie.
	return leavingDecision{shown: strings.Join(append([]string{g.sign(leavingShown, LeavingAttemptTTL, c)}, left...), "~")}, nil
}

// nameFor is the organization's name as this browser may see it. A first visit
// learns nothing it did not bring along.
func (g *LeavingGate) nameFor(c leavingConnection, given string, left []string) string {
	for _, entry := range left {
		if g.knows(entry, c.tenantID) {
			return c.displayName
		}
	}
	if given != "" && strings.EqualFold(given, c.shortName) {
		return given
	}
	return ""
}

// leftAfter is the browser's new list after a completed sign-in through c, or
// "" when the page was not shown for c as it stands now.
func (g *LeavingGate) leftAfter(c leavingConnection, shown string) string {
	if g == nil || len(g.key) == 0 {
		return ""
	}
	entries := g.live(shown)
	if len(entries) == 0 || !g.valid(entries[0], leavingShown, c) {
		return ""
	}
	left := entries[1:]
	if over := len(left) - (maxLeftAddresses - 1); over > 0 {
		left = left[over:]
	}
	return strings.Join(append(append([]string{}, left...), g.signLeft(c)), "~")
}

// live splits a cookie value into the entries that have not expired. Whether
// one was signed here is checked where it is used.
func (g *LeavingGate) live(value string) []string {
	if value == "" || len(value) > maxLeavingValue {
		return nil
	}
	var out []string
	for i, entry := range strings.Split(value, "~") {
		exp, mac, ok := strings.Cut(entry, ".")
		unix, err := strconv.ParseInt(exp, 10, 64)
		if !ok || mac == "" || err != nil || !g.now().Before(time.Unix(unix, 0)) {
			if i == 0 {
				// The first entry of an attempt is the attempt itself.
				out = append(out, "")
			}
			continue
		}
		out = append(out, entry)
	}
	return out
}

func (g *LeavingGate) valid(entry, kind string, c leavingConnection) bool {
	exp, rest, ok := strings.Cut(entry, ".")
	if !ok || len(g.key) == 0 {
		return false
	}
	mac, _, _ := strings.Cut(rest, ".")
	return hmac.Equal([]byte(mac), []byte(g.mac(kind, exp, c)))
}

// knows reports whether entry was given for a completed sign-in to the
// organization, through whatever connection it had then.
func (g *LeavingGate) knows(entry string, tenantID shared.ID) bool {
	parts := strings.Split(entry, ".")
	return len(parts) == 3 && len(g.key) > 0 &&
		hmac.Equal([]byte(parts[2]), []byte(g.macOf(leavingKnown, parts[0], tenantID.String())))
}

// signLeft is the entry of a completed sign-in: one signature for the
// connection, which skips the page, and one for the organization, which only
// lets the page show its display name.
func (g *LeavingGate) signLeft(c leavingConnection) string {
	entry := g.sign(leavingLeft, LeftTTL, c)
	exp, _, _ := strings.Cut(entry, ".")
	return entry + "." + g.macOf(leavingKnown, exp, c.tenantID.String())
}

func (g *LeavingGate) sign(kind string, ttl time.Duration, c leavingConnection) string {
	exp := strconv.FormatInt(g.now().Add(ttl).Unix(), 10)
	return exp + "." + g.mac(kind, exp, c)
}

func (g *LeavingGate) mac(kind, exp string, c leavingConnection) string {
	scheme, host, _ := leavingHost(c.target)
	return g.macOf(append([]string{kind, exp, c.tenantID.String(), c.id, scheme, host}, c.trust...)...)
}

// macOf covers every value with its length, so no two lists share one.
func (g *LeavingGate) macOf(values ...string) string {
	h := hmac.New(sha256.New, g.key)
	for _, v := range values {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		h.Write(n[:])
		h.Write([]byte(v))
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// leavingHost is the scheme and host (with a port that is not the usual one) of
// an address. A host that is not plain ASCII is refused: it can look like
// another one on the page.
func leavingHost(target string) (scheme, host string, ok bool) {
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != schemeHTTPS && u.Scheme != schemeHTTP) {
		return "", "", false
	}
	host = strings.ToLower(u.Host)
	for i := range len(host) {
		if host[i] <= ' ' || host[i] >= 0x7f {
			return "", "", false
		}
	}
	usual := ":443"
	if u.Scheme == schemeHTTP {
		usual = ":80"
	}
	return u.Scheme, strings.TrimSuffix(host, usual), true
}

// SetLeavingGate turns on the page before an address an organization entered.
func (s *SSOService) SetLeavingGate(g *LeavingGate) { s.leaving = g }

// SetLeavingGate turns on the page before an address an organization entered.
func (s *SAMLService) SetLeavingGate(g *LeavingGate) { s.leaving = g }

func oidcLeavingConnection(t *tenantdom.Tenant, rp *resolvedProvider) leavingConnection {
	target, _, _ := rp.provider.AuthEndpoints(rp.tenantIdentifier)
	return leavingConnection{
		tenantID: t.ID(), displayName: t.Name(), shortName: t.Slug(), id: rp.id, target: target,
		trust: []string{string(rp.provider), rp.clientID, rp.tenantIdentifier},
	}
}

func samlLeavingConnection(t *tenantdom.Tenant, p *samldom.SAMLProvider) leavingConnection {
	return leavingConnection{
		tenantID: t.ID(), displayName: t.Name(), shortName: t.Slug(), id: p.ID().String(), target: p.IDPSSOURL(),
		trust: []string{p.IDPEntityID(), p.IDPSSOURL(), p.IDPCertificate()},
	}
}

// LeftAfter is the browser's new list of addresses after a completed sign-in
// through the connection, or "" when there is nothing to keep. shown is the
// value the start of the sign-in gave the browser.
func (s *SAMLService) LeftAfter(ctx context.Context, key, shown string) string {
	if s.leaving == nil || shown == "" {
		return ""
	}
	p, err := s.findConnection(ctx, key)
	if err != nil {
		return ""
	}
	t, err := s.tenantRepo.GetByID(ctx, p.TenantID())
	if err != nil {
		return ""
	}
	return s.leaving.leftAfter(samlLeavingConnection(t, p), shown)
}
