package httpsec

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"syscall"
	"testing"
)

type statusErr int

func (s statusErr) Error() string {
	return fmt.Sprintf("unexpected requesting \"https://git.example.com\" status code: %d", int(s))
}
func (s statusErr) StatusCode() int { return int(s) }

func TestClassifyOutbound(t *testing.T) {
	dial := func(err error) error {
		return &url.Error{Op: "Get", URL: "https://svc.example.com/x", Err: &net.OpError{
			Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("198.51.100.23"), Port: 443}, Err: err}}
	}
	lookupTimeout := &net.DNSError{Err: "i/o timeout", Name: "svc.internal", IsTimeout: true}
	cases := map[string]struct {
		err  error
		want OutboundKind
	}{
		"refused":         {dial(syscall.ECONNREFUSED), OutboundUnreachable},
		"reset":           {dial(syscall.ECONNRESET), OutboundUnreachable},
		"guard blocked":   {fmt.Errorf("ssrf guard: %w", ErrBlockedDestination), OutboundUnreachable},
		"guard missing":   {fmt.Errorf("ssrf guard: %w", newUnresolvable(&net.DNSError{Err: "no such host", Name: "x", IsNotFound: true})), OutboundUnreachable},
		"lookup timeout":  {newUnresolvable(lookupTimeout), OutboundUnreachable}, // never "timeout": a slow lookup is not told apart
		"dns error":       {&net.DNSError{Err: "no such host", Name: "svc.example.com", IsNotFound: true}, OutboundUnreachable},
		"deadline":        {fmt.Errorf("Get: %w", context.DeadlineExceeded), OutboundTimeout},
		"unknown CA":      {fmt.Errorf("Get: %w", x509.UnknownAuthorityError{}), OutboundCertificate},
		"wrong host cert": {x509.HostnameError{Host: "svc.example.com", Certificate: &x509.Certificate{}}, OutboundCertificate},
		"401":             {&UpstreamStatusError{Provider: "p", Status: 401}, OutboundAuth},
		"403":             {&UpstreamStatusError{Provider: "p", Status: 403}, OutboundAuth},
		"404":             {&UpstreamStatusError{Provider: "p", Status: 404}, OutboundNotFound},
		"429":             {&UpstreamStatusError{Provider: "p", Status: 429}, OutboundRateLimited},
		"502":             {&UpstreamStatusError{Provider: "p", Status: 502}, OutboundServerError},
		"418":             {&UpstreamStatusError{Provider: "p", Status: 418}, OutboundBadAnswer},
		"status coder":    {fmt.Errorf("clone: %w", statusErr(500)), OutboundServerError},
		"redirect":        {errors.New("redirect from https to http refused"), OutboundUnreachable},
		"other":           {errors.New("internal-db-host-7 said no"), OutboundFailed},
	}
	for name, c := range cases {
		f := ClassifyOutbound(c.err)
		if f.Kind != c.want {
			t.Errorf("%s: kind %s, want %s", name, f.Kind, c.want)
		}
		if f.Message != OutboundMessage(c.want) {
			t.Errorf("%s: message %q is not the fixed sentence", name, f.Message)
		}
		for _, leak := range []string{"198.51.100.23", "svc.example.com", "svc.internal", "ssrf", "blocked", "internal-db-host-7", "git.example.com"} {
			if strings.Contains(f.Message, leak) {
				t.Errorf("%s: %q carries %q", name, f.Message, leak)
			}
		}
	}
	if (ClassifyOutbound(nil) != OutboundFailure{}) {
		t.Error("nil is no failure")
	}
}

func TestIsConnectionFailure(t *testing.T) {
	if !IsConnectionFailure(fmt.Errorf("x: %w", ErrBlockedDestination)) || !IsConnectionFailure(context.DeadlineExceeded) {
		t.Error("refusal and timeout are connection failures")
	}
	if IsConnectionFailure(nil) || IsConnectionFailure(errors.New("the workflow has no move")) ||
		IsConnectionFailure(&UpstreamStatusError{Status: 404}) {
		t.Error("a domain error or an upstream status is not a connection failure")
	}
}

// A refused name and a missing name are one sentence; a typed blocked
// address may say why (the caller typed it).
func TestDestinationRefusal(t *testing.T) {
	blocked := DestinationRefusal(ErrBlockedDestination, "postgres.example.com")
	missing := DestinationRefusal(newUnresolvable(nil), "postgres.example.com")
	if blocked != missing || blocked != RefusedHostMessage {
		t.Fatalf("blocked %q, missing %q", blocked, missing)
	}
	if got := DestinationRefusal(ErrBlockedDestination, "10.0.0.5"); got != RefusedAddressMessage {
		t.Errorf("typed address: %q", got)
	}
	if got := DestinationRefusal(ErrBlockedDestination, "[fd00::1]"); got != RefusedAddressMessage {
		t.Errorf("typed IPv6 address: %q", got)
	}
	if got := DestinationRefusal(errors.New("invalid URL: bad"), "x"); got != RefusedURLMessage {
		t.Errorf("other: %q", got)
	}
	if DestinationRefusal(nil, "x") != "" {
		t.Error("nil is no refusal")
	}
}
