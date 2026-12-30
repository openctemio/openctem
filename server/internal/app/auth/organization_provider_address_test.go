package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// providerServer answers the discovery document that doc returns.
func providerServer(t *testing.T, doc func(issuer string) map[string]any) (*httptest.Server, *OrganizationProviderReader) {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(doc(srv.URL))
	}))
	t.Cleanup(srv.Close)
	// The test server is on loopback, which the real client refuses: only the
	// connection is replaced, every other check stays.
	return srv, &OrganizationProviderReader{client: oidc.NewClient(srv.Client(), nil), logger: logger.NewNop()}
}

func goodProvider(issuer string) map[string]any {
	return map[string]any{
		"issuer":                 issuer,
		"authorization_endpoint": "https://idp.example.com/authorize",
		"token_endpoint":         "https://idp.example.com/token",
		"jwks_uri":               "https://idp.example.com/keys",
	}
}

func assertUnreadable(t *testing.T, err error) {
	t.Helper()
	var de *shared.DomainError
	if !errors.As(err, &de) || de.Code != "PROVIDER_ADDRESS_UNREADABLE" || !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("want PROVIDER_ADDRESS_UNREADABLE, got %v", err)
	}
	if err.Error() != ErrProviderAddressUnreadable.Error() {
		t.Fatalf("the answer says why: %q", err)
	}
	if errors.Is(err, httpsec.ErrBlockedDestination) || errors.Is(err, httpsec.ErrUnresolvable) {
		t.Fatal("the answer carries its cause")
	}
}

// SECURITY: the reader an organization's address goes through never reaches
// the platform's network.
func TestOwnerProvider_PrivateAddressRefused(t *testing.T) {
	r := NewOrganizationProviderReader(logger.NewNop())
	for _, issuer := range []string{
		"https://10.1.2.3", "https://192.168.1.1/realm", "https://127.0.0.1:8443", "https://169.254.169.254",
		"https://localhost", "https://[fd12:3456::1]", "http://idp.example.com", "https://a:b@idp.example.com", "", "idp",
	} {
		_, err := r.Read(context.Background(), issuer)
		t.Run(issuer, func(t *testing.T) { assertUnreadable(t, err) })
	}
}

// Whatever failed, the answer is the same: also a document that names an
// address of the platform's network.
func TestOwnerProvider_OneAnswerWhateverFailed(t *testing.T) {
	change := func(key string, value any) func(string) map[string]any {
		return func(issuer string) map[string]any {
			d := goodProvider(issuer)
			d[key] = value
			return d
		}
	}
	for name, doc := range map[string]func(string) map[string]any{
		"another issuer":         change("issuer", "https://other.example.com"),
		"no token endpoint":      change("token_endpoint", ""),
		"private token endpoint": change("token_endpoint", "https://10.1.2.3/token"),
		"private keys":           change("jwks_uri", "https://127.0.0.1/keys"),
		"private sign-in page":   change("authorization_endpoint", "https://192.168.0.1/"),
		"password in address":    change("token_endpoint", "https://a:b@idp.example.com/token"),
		"plain http":             change("jwks_uri", "http://idp.example.com/keys"),
	} {
		t.Run(name, func(t *testing.T) {
			srv, r := providerServer(t, doc)
			d, err := r.Read(context.Background(), srv.URL)
			if d != nil {
				t.Fatal("a refused document was returned")
			}
			assertUnreadable(t, err)
		})
	}
}

func TestOwnerProvider_ReadsAGoodDocument(t *testing.T) {
	srv, r := providerServer(t, goodProvider)
	d, err := r.Read(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if d.Issuer != srv.URL || d.TokenEndpoint != "https://idp.example.com/token" {
		t.Fatalf("document %+v", d)
	}
}
