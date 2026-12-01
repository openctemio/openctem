package auth

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/crypto"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
)

// An Okta or Google Workspace provider set up from the console must not ask for
// Microsoft Graph's User.Read: both providers refuse the whole sign-in with
// invalid_scope. Providers stored before the per-provider defaults carry
// User.Read in their scopes, so the request drops it as well.
func TestGenerateAuthorizeURL_NoGraphScopeOutsideEntra(t *testing.T) {
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	secret, err := cipher.EncryptString("client-secret")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	legacy := []string{"openid", "email", "profile", "User.Read"}
	cases := []struct {
		name     string
		provider identityproviderdom.Provider
		tid      string
		scopes   []string
		wantRead bool
	}{
		{"okta new", identityproviderdom.ProviderOkta, "https://acme.okta.com", nil, false},
		{"okta stored with the old default", identityproviderdom.ProviderOkta, "https://acme.okta.com", legacy, false},
		{"google stored with the old default", identityproviderdom.ProviderGoogleWorkspace, "", legacy, false},
		{"entra keeps User.Read", identityproviderdom.ProviderEntraID, "11111111-2222-3333-4444-555555555555", legacy, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			svc := newPKCESSOService(t, cipher, []string{"https://app.example.com"})
			ip := identityproviderdom.Reconstruct("ip-1", "00000000-0000-0000-0000-000000000001", c.provider,
				"Company SSO", "client-id", secret, "", c.tid, c.scopes, nil,
				true, "viewer", true, nil, time.Now(), time.Now(), "")
			svc.ipRepo = &fakeIPRepo{byProvider: map[identityproviderdom.Provider]*identityproviderdom.IdentityProvider{c.provider: ip}}

			res, err := svc.GenerateAuthorizeURL(context.Background(), SSOAuthorizeInput{
				OrgSlug:     "acme",
				Provider:    string(c.provider),
				RedirectURI: "https://app.example.com/auth/sso/callback/" + string(c.provider),
			})
			if err != nil {
				t.Fatalf("GenerateAuthorizeURL: %v", err)
			}
			u, err := url.Parse(res.AuthorizationURL)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			scope := u.Query().Get("scope")
			if !strings.Contains(" "+scope+" ", " openid ") {
				t.Fatalf("scope %q misses openid", scope)
			}
			if got := strings.Contains(strings.ToLower(scope), "user.read"); got != c.wantRead {
				t.Fatalf("scope %q: User.Read present=%v, want %v", scope, got, c.wantRead)
			}
		})
	}
}
