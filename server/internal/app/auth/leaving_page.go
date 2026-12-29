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
)

// The sign-in pages of Microsoft and Google: no page is shown before them,
// whoever set the connection up. The host must be equal.
var leavingExemptHosts = map[string]bool{
	"login.microsoftonline.com": true,
	"accounts.google.com":       true,
}

// LeavingPage is what a person sees before the browser goes to a sign-in page
// an organization entered.
type LeavingPage struct {
	Organization string `json:"organization"`
	Host         string `json:"host"`
}

// LeavingInput is what the browser brings to the start of a sign-in.
type LeavingInput struct {
	// Confirmed: the person pressed Continue on the page. Only a request of
	// our own page may set it, never an address a link can carry.
	Confirmed bool
	// Left is the browser's signed list of addresses it signed in through.
	Left string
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

// NewLeavingGate signs with key, which has no other use. Without a key nothing
// is kept, so the page is shown every time.
func NewLeavingGate(key []byte, origin AddressOrigin) *LeavingGate {
	return &LeavingGate{key: key, origin: origin, now: time.Now}
}

// leavingConnection is a connection as it stands now. trust holds the values
// that decide who can sign people in through it; a change shows the page again.
type leavingConnection struct {
	tenantID     shared.ID
	organization string
	id           string
	target       string
	trust        []string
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
	if scheme == "https" && leavingExemptHosts[host] {
		return leavingDecision{}, nil
	}
	left := g.live(in.Left)
	for _, entry := range left {
		if g.valid(entry, leavingLeft, c) {
			return leavingDecision{}, nil
		}
	}
	if !in.Confirmed {
		return leavingDecision{page: &LeavingPage{Organization: c.organization, Host: host}}, nil
	}
	if len(g.key) == 0 {
		return leavingDecision{}, nil
	}
	// The list goes along, so the answer of a provider can add to it without
	// reading a second cookie.
	return leavingDecision{shown: strings.Join(append([]string{g.sign(leavingShown, LeavingAttemptTTL, c)}, left...), "~")}, nil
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
	return strings.Join(append(append([]string{}, left...), g.sign(leavingLeft, LeftTTL, c)), "~")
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
	exp, mac, ok := strings.Cut(entry, ".")
	if !ok || len(g.key) == 0 {
		return false
	}
	return hmac.Equal([]byte(mac), []byte(g.mac(kind, exp, c)))
}

func (g *LeavingGate) sign(kind string, ttl time.Duration, c leavingConnection) string {
	exp := strconv.FormatInt(g.now().Add(ttl).Unix(), 10)
	return exp + "." + g.mac(kind, exp, c)
}

// mac covers every value with its length, so no two connections share one.
func (g *LeavingGate) mac(kind, exp string, c leavingConnection) string {
	scheme, host, _ := leavingHost(c.target)
	h := hmac.New(sha256.New, g.key)
	for _, v := range append([]string{kind, exp, c.tenantID.String(), c.id, scheme, host}, c.trust...) {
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
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", "", false
	}
	host = strings.ToLower(u.Host)
	for i := range len(host) {
		if host[i] <= ' ' || host[i] >= 0x7f {
			return "", "", false
		}
	}
	usual := ":443"
	if u.Scheme == "http" {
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
		tenantID: t.ID(), organization: t.Name(), id: rp.id, target: target,
		trust: []string{string(rp.provider), rp.clientID, rp.tenantIdentifier},
	}
}

func samlLeavingConnection(t *tenantdom.Tenant, p *samldom.SAMLProvider) leavingConnection {
	return leavingConnection{
		tenantID: t.ID(), organization: t.Name(), id: p.ID().String(), target: p.IDPSSOURL(),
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
