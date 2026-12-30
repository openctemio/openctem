package auth

// What an organization's sign-in proves, path by path
// (docs/specs/organization-sign-in-proof.md).

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

const proofRedirect = "https://app.example.com/auth/sso/callback"

// proofMembers is cbMembers with a membership read that can fail.
type proofMembers struct {
	*cbMembers
	readErr error
}

func (m *proofMembers) GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error) {
	if m.readErr != nil {
		return nil, m.readErr
	}
	return m.cbMembers.GetMembership(ctx, userID, tenantID)
}

// proofFixture is one organization with an Okta provider, automatic admission
// on, that people sign in to any number of times.
type proofFixture struct {
	svc      *SSOService
	idp      *mockOktaIdP
	users    *cbUserRepo
	members  *proofMembers
	idents   *memIdentities
	sessions []*sessiondom.Session
	state    SSOCallbackInput
}

func newProofFixture(t *testing.T, email string, proved bool) *proofFixture {
	t.Helper()
	f := &proofFixture{
		idp:     mockOkta(t, email, idTokenValid),
		users:   &cbUserRepo{byEmail: map[string]*userdom.User{}},
		members: &proofMembers{cbMembers: &cbMembers{created: map[string]*tenantdom.Membership{}}},
		idents:  newMemIdentities(),
	}
	tn, _ := tenantdom.NewTenant("Acme", "acme", shared.NewID().String())
	enc := crypto.NewNoOpEncryptor()
	secret, _ := enc.EncryptString("client-secret")
	ip := identityproviderdom.New(shared.NewID().String(), tn.ID().String(), identityproviderdom.ProviderOkta, "Okta", "client-id", secret)
	ip.SetTenantIdentifier(f.idp.srv.URL)
	ip.SetScopes([]string{"openid", "email", "profile"})
	ip.SetAutoProvision(true)
	cfg := config.AuthConfig{
		JWTSecret: "cb-test-secret-0123456789abcdef0123456789abcdef", JWTIssuer: "t",
		AccessTokenDuration: time.Minute, RefreshTokenDuration: time.Hour, SessionDuration: time.Hour,
		AllowedRedirectURIs: []string{proofRedirect},
	}
	f.svc = NewSSOService(cbIPRepo{ip: ip}, cbTenantRepo{t: tn}, f.users, cbSessionRepo{created: &f.sessions}, cbRefreshRepo{}, enc, cfg, logger.NewNop())
	f.svc.httpClient = f.idp.srv.Client()
	f.svc.oidcVerifier = newOIDCVerifier(f.idp.srv.Client(), logger.NewNop())
	f.svc.SetTenantMemberRepo(stepMembers{f.members, f.svc})
	f.svc.SetIdentityRepo(f.idents)
	f.svc.SetDomainVerifier(&fakeDomainVerifier{verified: map[string]bool{"corp.com": proved}})
	return f
}

// signIn is one whole sign-in: authorize, then the provider's callback.
func (f *proofFixture) signIn(t *testing.T) error {
	t.Helper()
	auth, err := f.svc.GenerateAuthorizeURL(context.Background(), SSOAuthorizeInput{
		OrgSlug: "acme", Provider: string(identityproviderdom.ProviderOkta), RedirectURI: proofRedirect,
	})
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	u, _ := url.Parse(auth.AuthorizationURL)
	f.idp.nonce = u.Query().Get("nonce")
	f.state = SSOCallbackInput{
		Provider: string(identityproviderdom.ProviderOkta), Code: "the-code", State: auth.State,
		BrowserBinding: auth.BrowserBinding, RedirectURI: proofRedirect,
	}
	_, err = f.svc.HandleCallback(context.Background(), f.state)
	return err
}

// remove signs the person in, then removes them from the organization.
func (f *proofFixture) remove(t *testing.T, email string) *userdom.User {
	t.Helper()
	if err := f.signIn(t); err != nil {
		t.Fatalf("first sign-in: %v", err)
	}
	u := f.users.byEmail[email]
	if err := f.members.created[u.ID().String()].Offboard(); err != nil {
		t.Fatal(err)
	}
	return u
}

// refusedTwice signs in twice and wants the one refusal both times, never
// sooner than its shortest time, with nothing stored.
func (f *proofFixture) refusedTwice(t *testing.T) {
	t.Helper()
	users, keys, sessions := len(f.users.byEmail), len(f.idents.rows), len(f.sessions)
	want := ""
	for range 2 {
		started := time.Now()
		err := f.signIn(t)
		sameRefusal(t, &want, err)
		if took := time.Since(started); took < f.svc.refusalFloor {
			t.Errorf("refused after %v, want no sooner than %v", took, f.svc.refusalFloor)
		}
		if _, err := f.svc.HandleCallback(context.Background(), f.state); !errors.Is(err, ErrSSOInvalidState) {
			t.Errorf("the same callback again: got %v, want ErrSSOInvalidState", err)
		}
	}
	if len(f.users.byEmail) != users || len(f.idents.rows) != keys || len(f.sessions) != sessions {
		t.Errorf("a refused sign-in stored something (accounts %d->%d, identities %d->%d, sessions %d->%d)",
			users, len(f.users.byEmail), keys, len(f.idents.rows), sessions, len(f.sessions))
	}
}

func TestOrganizationSignInPaths(t *testing.T) {
	const email = "person@corp.com"
	stillRemoved := func(t *testing.T, f *proofFixture, u *userdom.User) {
		t.Helper()
		if m := f.members.created[u.ID().String()]; m == nil || !m.IsOffboarded() {
			t.Errorf("the removed person was admitted again: %+v", m)
		}
	}

	t.Run("first sign-in on a proved domain is admitted", func(t *testing.T) {
		f := newProofFixture(t, email, true)
		if err := f.signIn(t); err != nil {
			t.Fatal(err)
		}
		u := f.users.byEmail[email]
		if u == nil || f.members.created[u.ID().String()] == nil {
			t.Fatal("want an account and a membership")
		}
	})
	t.Run("first sign-in with an address only the provider states", func(t *testing.T) {
		newProofFixture(t, email, false).refusedTwice(t)
	})
	t.Run("returning person", func(t *testing.T) {
		f := newProofFixture(t, email, true)
		for range 2 {
			if err := f.signIn(t); err != nil {
				t.Fatal(err)
			}
		}
		if len(f.users.byEmail) != 1 || len(f.members.created) != 1 {
			t.Fatal("want one account and one membership")
		}
	})
	for name, proved := range map[string]bool{"proved domain": true, "domain not proved": false} {
		t.Run("invited person, "+name, func(t *testing.T) {
			f := newProofFixture(t, email, proved)
			invited, err := userdom.New(email, "Person")
			if err != nil {
				t.Fatal(err)
			}
			f.users.byEmail[email] = invited
			if !proved {
				f.refusedTwice(t)
				return
			}
			if err := f.signIn(t); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("account with a password", func(t *testing.T) {
		f := newProofFixture(t, email, true)
		u, err := userdom.NewLocalUser(email, "Person", "argon2-hash")
		if err != nil {
			t.Fatal(err)
		}
		u.VerifyEmail()
		f.users.byEmail[email] = u
		f.refusedTwice(t)
	})
	t.Run("removed earlier, signed in with the provider before", func(t *testing.T) {
		f := newProofFixture(t, email, true)
		u := f.remove(t, email)
		f.refusedTwice(t)
		stillRemoved(t, f, u)
	})
	t.Run("removed earlier, known by the address only", func(t *testing.T) {
		f := newProofFixture(t, email, true)
		u, err := userdom.New(email, "Person")
		if err != nil {
			t.Fatal(err)
		}
		f.users.byEmail[email] = u
		m, err := tenantdom.NewMembership(u.ID(), shared.NewID(), tenantdom.RoleViewer, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Offboard(); err != nil {
			t.Fatal(err)
		}
		f.members.created[u.ID().String()] = m
		f.refusedTwice(t)
		stillRemoved(t, f, u)
	})
}

func TestOrganizationSignIn_UnreadableMembershipAdmitsNobody(t *testing.T) {
	const email = "person@corp.com"
	f := newProofFixture(t, email, true)
	u := f.remove(t, email)
	sessions := len(f.sessions)
	f.members.readErr = errors.New("database unavailable")
	if err := f.signIn(t); err == nil {
		t.Fatal("signed in although the membership could not be read")
	}
	if m := f.members.created[u.ID().String()]; !m.IsOffboarded() || len(f.sessions) != sessions {
		t.Fatal("an unreadable membership must admit nobody")
	}
}

// The profile answer must name the account the verified identity token names.
func TestOIDCProfileOfAnotherSubjectRefused(t *testing.T) {
	const email = "person@corp.com"
	for name, sub := range map[string]string{"another subject": "somebody-else", "no subject": ""} {
		t.Run("okta, "+name, func(t *testing.T) {
			f := newProofFixture(t, email, true)
			f.idp.userInfoSub = &sub
			if err := f.signIn(t); !errors.Is(err, ErrSSOUserInfoFailed) {
				t.Fatalf("got %v, want ErrSSOUserInfoFailed", err)
			}
			if len(f.users.byEmail) != 0 || len(f.members.created) != 0 || len(f.idents.rows) != 0 || len(f.sessions) != 0 {
				t.Fatal("a refused profile answer must leave nothing")
			}
		})
		t.Run("google, "+name, func(t *testing.T) {
			_, users, members, err := runGoogleCallback(t, googleCase{
				email: email, hd: "corp.com", verified: map[string]bool{"corp.com": true}, userInfoSub: &sub,
			})
			if !errors.Is(err, ErrSSOUserInfoFailed) {
				t.Fatalf("got %v, want ErrSSOUserInfoFailed", err)
			}
			if len(users.byEmail) != 0 || len(members.created) != 0 {
				t.Fatal("a refused profile answer must leave nothing")
			}
		})
	}
}
