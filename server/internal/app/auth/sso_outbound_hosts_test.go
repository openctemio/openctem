package auth

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// providerHosts are the only places a test of a draft may call.
var providerHosts = []string{
	"login.microsoftonline.com",
	"accounts.google.com",
	"oauth2.googleapis.com",
	"www.googleapis.com",
	"openidconnect.googleapis.com",
}

// hostCheck fails the test on a call to any other host, before it is sent.
type hostCheck struct {
	t     *testing.T
	next  http.RoundTripper
	mu    sync.Mutex
	hosts []string
}

func (h *hostCheck) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hosts = append(h.hosts, r.URL.Host)
	h.mu.Unlock()
	if r.URL.Scheme != "https" || !slices.Contains(providerHosts, r.URL.Host) {
		h.t.Errorf("an outbound call to %s://%s%s", r.URL.Scheme, r.URL.Host, r.URL.Path)
	}
	return h.next.RoundTrip(r)
}

func (f *ssoTestFixture) watchHosts(t *testing.T, next http.RoundTripper) *hostCheck {
	t.Helper()
	check := &hostCheck{t: t, next: next}
	client := &http.Client{Transport: check}
	f.svc.httpClient = client
	f.svc.oidcVerifier = newOIDCVerifier(client, f.svc.logger)
	return check
}

func TestDraftTest_CallsOnlyTheProvider(t *testing.T) {
	t.Run("microsoft", func(t *testing.T) {
		f := newSSOTestFixture(t, goodEntraToken())
		m, d := f.prepareEntra(t)
		check := f.watchHosts(t, f.idp)
		id, state, binding := f.openDraft(t, d)
		if got := f.finishDraft(t, id, state, binding); got.Status != SSOTestPassed || m.rows[d.ID].Test == nil {
			t.Fatalf("result %+v", got)
		}
		if len(check.hosts) == 0 {
			t.Fatal("no call was seen")
		}
	})
	t.Run("google", func(t *testing.T) {
		ctx := context.Background()
		f := newSSOTestFixture(t, goodEntraToken())
		google := mockGoogle(t, "bob@example.org", "example.org")
		target, err := url.Parse(google.srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		// The check sits before the redirect to the fake provider, so it sees
		// the address the service asked for.
		check := f.watchHosts(t, tlsRedirectTransport{target: target, base: google.srv.Client().Transport})
		secret, err := f.svc.encryptor.EncryptString("draft-secret")
		if err != nil {
			t.Fatal(err)
		}
		d := &ssodraft.Draft{ID: shared.NewID(), TenantID: f.tenant.ID(), Provider: identityproviderdom.ProviderGoogleWorkspace,
			ClientID: "client-id", SecretEncrypted: secret, Revision: 1}
		f.svc.SetDraftTests(&memDrafts{rows: map[shared.ID]*ssodraft.Draft{d.ID: d}})
		start, err := f.svc.StartDraftTest(ctx, f.tenant.ID(), preparer.String(), ssoTestAppURL, d.ID, d.Revision)
		if err != nil {
			t.Fatal(err)
		}
		res, err := f.svc.BeginProviderTest(ctx, string(d.Provider), start.Token)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(res.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(providerHosts, u.Host) {
			t.Fatalf("the browser is sent to %s", u.Host)
		}
		google.nonce = u.Query().Get("nonce")
		if err := f.svc.CompleteProviderTest(ctx, SSOTestCallback{Provider: string(d.Provider),
			State: u.Query().Get("state"), Code: "the-code", BrowserBinding: res.BrowserBinding}); err != nil {
			t.Fatal(err)
		}
		got, err := f.svc.ProviderTestResult(ctx, f.tenant.ID(), preparer.String(), start.TestID)
		if err != nil || got.Status != SSOTestPassed || len(check.hosts) == 0 {
			t.Fatalf("result %+v %v, calls %v", got, err, check.hosts)
		}
	})
}
