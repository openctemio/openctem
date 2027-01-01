package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/crypto"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// Linking and signing in again with Google Workspace. See
// docs/specs/link-organization-sign-in.md.

const (
	googleWS         = string(identityproviderdom.ProviderGoogleWorkspace)
	googleWSRedirect = "https://app.example.com/auth/sso/callback/google_workspace"
)

// googleStub answers for Google's token, key and user information addresses
// the way Google documents it: auth_time only when the request named it in
// the claims parameter and the app has session age claims on.
type googleStub struct {
	key *rsa.PrivateKey

	// The verified id_token.
	email         string
	emailVerified bool
	hd            string
	issuedAt      time.Time
	// userInfoEmail is what the user information address says.
	userInfoEmail string

	sessionAgeClaims bool
	signedInAt       time.Time

	// Set by the test from the authorization request.
	nonce         string
	authTimeAsked bool
}

func newGoogleStub(t *testing.T, email string) *googleStub {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &googleStub{key: key, email: email, emailVerified: true, hd: "corp.com", userInfoEmail: email}
}

func (g *googleStub) client(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{Transport: googleTransport(func(r *http.Request) *http.Response {
		w := httptest.NewRecorder()
		switch r.URL.Host + r.URL.Path {
		case "oauth2.googleapis.com/token":
			claims := oidc.Claims{
				Nonce: g.nonce, Email: g.email, EmailVerified: oidc.FlexBool(g.emailVerified), HD: g.hd,
				RegisteredClaims: jwtv5.RegisteredClaims{
					Issuer: "https://accounts.google.com", Subject: "google-sub-1",
					Audience:  jwtv5.ClaimStrings{"client-id"},
					ExpiresAt: jwtv5.NewNumericDate(time.Now().Add(time.Hour)),
					IssuedAt:  jwtv5.NewNumericDate(time.Now()),
				},
			}
			if !g.issuedAt.IsZero() {
				claims.IssuedAt = jwtv5.NewNumericDate(g.issuedAt)
			}
			if g.sessionAgeClaims && g.authTimeAsked {
				claims.AuthTime = jwtv5.NewNumericDate(g.signedInAt)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": signIDToken(t, g.key, claims),
			})
		case "www.googleapis.com/oauth2/v3/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"sub": "google-sub-1", "email": g.userInfoEmail, "email_verified": true, "name": "Person"})
		case "www.googleapis.com/oauth2/v3/certs":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": testKID, "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(g.key.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(g.key.E)).Bytes()),
			}}})
		default:
			http.NotFound(w, r)
		}
		return w.Result()
	})}
}

type googleTransport func(*http.Request) *http.Response

func (f googleTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

// follow reads what the browser would carry to Google.
func (g *googleStub) follow(t *testing.T, authorizationURL string) url.Values {
	t.Helper()
	u, err := url.Parse(authorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	g.nonce = q.Get("nonce")
	var asked struct {
		IDToken map[string]struct {
			Essential bool `json:"essential"`
		} `json:"id_token"`
	}
	_ = json.Unmarshal([]byte(q.Get("claims")), &asked)
	_, g.authTimeAsked = asked.IDToken["auth_time"]
	return q
}

type linkAuditRows struct {
	auditdom.Repository
	rows []*auditdom.AuditLog
}

func (r *linkAuditRows) Create(_ context.Context, l *auditdom.AuditLog) error {
	r.rows = append(r.rows, l)
	return nil
}

func (*linkAuditRows) LatestChainHash(context.Context, shared.ID) (string, error) { return "", nil }

func (*linkAuditRows) AppendChainEntry(context.Context, auditdom.ChainEntry) error { return nil }

func (r *linkAuditRows) linked() []*auditdom.AuditLog {
	var out []*auditdom.AuditLog
	for _, l := range r.rows {
		if l.Action() == auditdom.ActionAuthIdentityLinked {
			out = append(out, l)
		}
	}
	return out
}

// stampedLinkSessions records every step-up window that is opened.
type stampedLinkSessions struct {
	*linkSessions
	stamps []time.Time
}

func (r *stampedLinkSessions) MarkStepUp(_ context.Context, _, _ shared.ID, _ shared.ID, at time.Time) (bool, error) {
	r.stamps = append(r.stamps, at)
	return true, nil
}

func (*stampedLinkSessions) RecentAuthAt(context.Context, shared.ID, shared.ID, shared.ID) (time.Time, error) {
	return time.Time{}, nil
}

func (*stampedLinkSessions) SpendRecentAuth(context.Context, shared.ID, shared.ID, shared.ID, time.Time) (bool, error) {
	return false, nil
}

var _ sessiondom.Repository = (*stampedLinkSessions)(nil)

type googleLinkFixture struct {
	*ssoLinkFixture
	google  *googleStub
	audit   *linkAuditRows
	stamped *stampedLinkSessions
}

// newGoogleLinkFixture: accountEmail has a password and is a member of acme,
// whose sign-in is Google Workspace on corp.com. Google says tokenEmail.
func newGoogleLinkFixture(t *testing.T, accountEmail, tokenEmail string) *googleLinkFixture {
	t.Helper()
	base := newSSOLinkFixture(t)
	f := &googleLinkFixture{ssoLinkFixture: base, google: newGoogleStub(t, tokenEmail), audit: &linkAuditRows{}}
	secret, _ := crypto.NewNoOpEncryptor().EncryptString("client-secret")
	ip := identityproviderdom.New(shared.NewID().String(), base.acme.ID().String(),
		identityproviderdom.ProviderGoogleWorkspace, "Acme Google", "client-id", secret)
	ip.SetScopes([]string{"openid", "email", "profile"})
	ip.SetAllowedDomains([]string{"corp.com"})
	base.svc.ipRepo = linkIPRepo{cbIPRepo{ip: ip}}
	if accountEmail != linkEmail {
		u, err := userdom.NewLocalUser(accountEmail, "Person", "$2a$10$hash")
		if err != nil {
			t.Fatal(err)
		}
		base.owner = u
		base.users.byEmail = map[string]*userdom.User{u.Email(): u}
		base.members.add(t, u, base.acme, "member")
		base.sid = base.sessions.open(t, u)
	}
	c := f.google.client(t)
	base.svc.httpClient = c
	base.svc.oidcVerifier = newOIDCVerifier(c, logger.NewNop())
	f.stamped = &stampedLinkSessions{linkSessions: base.sessions}
	base.svc.sessionRepo = f.stamped
	base.svc.SetAuditService(auditapp.NewAuditService(f.audit, logger.NewNop()))
	return f
}

func (f *googleLinkFixture) link() error {
	f.t.Helper()
	res, err := f.svc.StartSSOLink(context.Background(), SSOLinkStartInput{
		UserID: f.owner.ID().String(), SessionID: f.sid, OrgSlug: "acme", Provider: googleWS,
		RedirectURI: googleWSRedirect, Proof: goodProof,
	})
	if err != nil {
		f.t.Fatalf("start: %v", err)
	}
	f.google.follow(f.t, res.AuthorizationURL)
	_, err = f.svc.CompleteSSOLink(context.Background(), SSOLinkCompleteInput{
		UserID: f.owner.ID().String(), SessionID: f.sid, Provider: googleWS, Code: "the-code",
		State: res.State, BrowserBinding: res.BrowserBinding,
	})
	return err
}

func (f *googleLinkFixture) signIn(again bool) error {
	f.t.Helper()
	auth, err := f.svc.GenerateAuthorizeURL(context.Background(), SSOAuthorizeInput{
		OrgSlug: "acme", Provider: googleWS, RedirectURI: googleWSRedirect, ForceReauth: again,
	})
	if err != nil {
		f.t.Fatalf("authorize: %v", err)
	}
	f.google.follow(f.t, auth.AuthorizationURL)
	_, err = f.svc.HandleCallback(context.Background(), SSOCallbackInput{
		Provider: googleWS, Code: "the-code", State: auth.State, BrowserBinding: auth.BrowserBinding, RedirectURI: googleWSRedirect,
	})
	return err
}

func TestGoogleAgain_TheRequestNamesAuthTime(t *testing.T) {
	f := newGoogleLinkFixture(t, linkEmail, linkEmail)
	for again, want := range map[bool]string{true: `{"id_token":{"auth_time":{"essential":true}}}`, false: ""} {
		auth, err := f.svc.GenerateAuthorizeURL(context.Background(), SSOAuthorizeInput{
			OrgSlug: "acme", Provider: googleWS, RedirectURI: googleWSRedirect, ForceReauth: again,
		})
		if err != nil {
			t.Fatal(err)
		}
		q := f.google.follow(t, auth.AuthorizationURL)
		if q.Get("claims") != want {
			t.Errorf("again=%v: claims = %q, want %q", again, q.Get("claims"), want)
		}
		if q.Get("prompt") != "select_account" {
			t.Errorf("again=%v: prompt = %q", again, q.Get("prompt"))
		}
	}
}

// Google gives no time of the sign-in: the link needs the account's own
// address, the audit entry says so, and nothing is confirmed by it.
func TestGoogleLink_AddressMatchedNotFresh(t *testing.T) {
	f := newGoogleLinkFixture(t, linkEmail, linkEmail)
	if err := f.link(); err != nil {
		t.Fatalf("link: %v", err)
	}
	if keys := f.linkedKeys(); len(keys) != 1 || keys[0].Subject != "google-sub-1" {
		t.Fatalf("not bound: %+v", keys)
	}
	rows := f.audit.linked()
	if len(rows) != 1 || rows[0].Metadata()["provider_sign_in"] != "address matched, not fresh" {
		t.Fatalf("the audit entry must say how the link was accepted: %+v", rows)
	}
	if len(f.stamped.stamps) != 0 {
		t.Fatal("a link must not open the step-up window")
	}
	// The linked sign-in works, and does not open the window either.
	if err := f.signIn(false); err != nil {
		t.Fatalf("sign in after the link: %v", err)
	}
	if len(f.stamped.stamps) != 0 {
		t.Fatal("a sign-in without a time must not open the step-up window")
	}
}

func TestGoogleLink_FreshSignInIsRecordedAsFresh(t *testing.T) {
	f := newGoogleLinkFixture(t, linkEmail, "other@corp.com")
	f.google.sessionAgeClaims, f.google.signedInAt = true, time.Now()
	if err := f.link(); err != nil {
		t.Fatalf("a new sign-in at Google may link another address: %v", err)
	}
	rows := f.audit.linked()
	if len(rows) != 1 || rows[0].Metadata()["provider_sign_in"] != "fresh" {
		t.Fatalf("audit: %+v", rows)
	}
	if len(f.stamped.stamps) != 0 {
		t.Fatal("a link must not open the step-up window")
	}
}

// The address of the verified token is compared in the form accounts are
// stored in; dots, plus signs and aliases are different addresses.
func TestGoogleLink_WhichAddressCounts(t *testing.T) {
	hourAgo := time.Now().Add(-time.Hour)
	for name, tc := range map[string]struct {
		account, token string
		change         func(*googleStub)
		want           error
	}{
		"same, other case":           {"person@corp.com", " Person@Corp.com ", nil, nil},
		"same, old sign-in":          {"person@corp.com", "person@corp.com", func(g *googleStub) { g.sessionAgeClaims, g.signedInAt = true, hourAgo }, nil},
		"another person":             {"person@corp.com", "colleague@corp.com", nil, ErrSSOLinkOtherAddress},
		"another person, old":        {"person@corp.com", "colleague@corp.com", func(g *googleStub) { g.sessionAgeClaims, g.signedInAt = true, hourAgo }, ErrSSOLinkOtherAddress},
		"dots are not folded":        {"person@corp.com", "per.son@corp.com", nil, ErrSSOLinkOtherAddress},
		"plus is not folded":         {"person@corp.com", "person+x@corp.com", nil, ErrSSOLinkOtherAddress},
		"the token decides, refused": {"person@corp.com", "colleague@corp.com", func(g *googleStub) { g.userInfoEmail = "person@corp.com" }, ErrSSOLinkOtherAddress},
		"the token decides, linked":  {"person@corp.com", "person@corp.com", func(g *googleStub) { g.userInfoEmail = "colleague@corp.com" }, nil},
		"address not verified":       {"person@corp.com", "person@corp.com", func(g *googleStub) { g.emailVerified = false }, ErrSSOLinkOtherAddress},
		"no address in the token":    {"person@corp.com", "", func(g *googleStub) { g.userInfoEmail = "person@corp.com" }, ErrSSOLinkOtherAddress},
		"another Google domain":      {"person@corp.com", "person@corp.com", func(g *googleStub) { g.hd = "elsewhere.example" }, ErrSSODomainNotAllowed},
		"issued before the start":    {"person@corp.com", "person@corp.com", func(g *googleStub) { g.issuedAt = time.Now().Add(-30 * time.Minute) }, ErrSSONotFresh},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGoogleLinkFixture(t, tc.account, tc.token)
			if tc.change != nil {
				tc.change(f.google)
			}
			err := f.link()
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if tc.want == nil {
				if len(f.linkedKeys()) != 1 {
					t.Fatal("not bound")
				}
				return
			}
			if len(f.linkedKeys()) != 0 || len(f.revoker.revoked) != 0 || len(f.audit.linked()) != 0 || len(f.notifier.linked) != 0 {
				t.Fatal("a refused link must change nothing")
			}
		})
	}
}

// Signing in again to confirm an action needs a new sign-in, whatever the
// address is; an ordinary sign-in does not.
func TestGoogleSignInAgain_NeedsANewSignIn(t *testing.T) {
	for name, tc := range map[string]struct {
		claimsOn bool
		at       time.Time
		want     error
		windows  int
	}{
		"no time":     {false, time.Time{}, ErrSSONotFresh, 0},
		"an hour ago": {true, time.Now().Add(-time.Hour), ErrSSONotFresh, 0},
		"just now":    {true, time.Now(), nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGoogleLinkFixture(t, linkEmail, linkEmail)
			if err := f.link(); err != nil {
				t.Fatalf("link: %v", err)
			}
			f.google.sessionAgeClaims, f.google.signedInAt = tc.claimsOn, tc.at
			if err := f.signIn(true); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(f.stamped.stamps) != tc.windows {
				t.Fatalf("step-up windows opened: %d, want %d", len(f.stamped.stamps), tc.windows)
			}
		})
	}
}

// The address rule is Google's alone: another provider that does not confirm
// a new sign-in is refused as before, also for the same address.
func TestSSOLink_OtherProvidersStillNeedANewSignIn(t *testing.T) {
	f := newSSOLinkFixture(t)
	f.idp.authTime = nil
	res := f.mustStart()
	_, err := f.complete(res, f.owner.ID().String(), f.sid, res.BrowserBinding)
	if !errors.Is(err, ErrSSONotFresh) || !errors.Is(err, ErrSSOInvalidIDToken) {
		t.Fatalf("got %v", err)
	}
	if len(f.linkedKeys()) != 0 {
		t.Fatal("nothing may be bound")
	}
}
