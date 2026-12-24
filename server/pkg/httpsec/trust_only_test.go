package httpsec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A connection with its own certificate authority trusts that one and no other,
// directly and through the platform's proxy; every other client keeps its trust.
func TestTrustOnly(t *testing.T) {
	dialer := defaultDialer
	t.Cleanup(func() { defaultDialer = dialer })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(srv.Close)
	fp, _ := tunnelProxy(t, srv.Listener.Addr().String())
	defaultDialer = guardedDialer{
		resolver: &tableResolver{answers: map[string][]string{"example.com": {"203.0.113.70"}, "gw.example.net": {"203.0.113.70"}}},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			to := srv.Listener.Addr().String()
			if addr == "10.1.2.3:3128" {
				to = fp.ln.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, to)
		},
	}
	own, other := x509.NewCertPool(), x509.NewCertPool()
	own.AddCert(srv.Certificate())
	for name, routes := range map[string]*Routes{"direct": nil, "via proxy": mainProxy(t, "http://10.1.2.3:3128")} {
		t.Run(name, func(t *testing.T) {
			withRoutes(t, routes)
			for who, tc := range map[string]struct {
				opts []ClientOption
				ok   bool
			}{
				"its own authority":  {[]ClientOption{ForClass(ClassAI), TrustOnly(own)}, true},
				"another authority":  {[]ClientOption{ForClass(ClassAI), TrustOnly(other)}, false},
				"another connection": {[]ClientOption{ForClass(ClassAI)}, false},
				// The authority is trusted, the name is still checked.
				"another name": {[]ClientOption{ForClass(ClassAI), TrustOnly(own)}, false},
			} {
				host := "example.com"
				if who == "another name" {
					host = "gw.example.net"
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+"/", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := SafeHTTPClient(5*time.Second, tc.opts...).Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
				var cert *tls.CertificateVerificationError
				if tc.ok != (err == nil) || (!tc.ok && !errors.As(err, &cert)) {
					t.Errorf("%s: %v", who, err)
				}
			}
		})
	}
}
