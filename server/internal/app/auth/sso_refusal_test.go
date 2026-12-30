package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/saml"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

// refusedPeople are the people an organization's identity provider names that
// it does not let in, and what the installation holds about each.
func refusedPeople(t *testing.T, email string) map[string]*userdom.User {
	t.Helper()
	withPassword, err := userdom.NewLocalUser(email, "Person", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	invited, err := userdom.New(email, "Person")
	if err != nil {
		t.Fatal(err)
	}
	social, err := userdom.NewOAuthUser(email, "Person", "", userdom.AuthProviderGoogle)
	if err != nil {
		t.Fatal(err)
	}
	sameProvider, err := userdom.NewOAuthUser(email, "Person", "", userdom.AuthProviderMicrosoft)
	if err != nil {
		t.Fatal(err)
	}
	suspended, err := userdom.NewLocalUser(email, "Person", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := userdom.NewLocalUser(email, "Person", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	locked.VerifyEmail()
	locked.RecordFailedLogin(userdom.FailedLogin{MaxAttempts: 1, Lockout: time.Hour})
	if !locked.IsLocked() {
		t.Fatal("the account is not locked")
	}
	proved, err := userdom.NewLocalUser(email, "Person", "argon2-hash")
	if err != nil {
		t.Fatal(err)
	}
	proved.VerifyEmail()
	return map[string]*userdom.User{
		"no account": nil, "password": proved, "password, address not verified": withPassword,
		"locked": locked, "suspended": suspendedCopy(suspended), "invited, no password": invited,
		"made with another provider": social, "made with the same kind of provider": sameProvider,
	}
}

func sameRefusal(t *testing.T, want *string, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("signed in, want a refusal")
	}
	// The same error value: the handlers have nothing left to tell one person
	// from another, in the status, the headers, the redirect or the text.
	if err != ErrSSOSignInRefused {
		t.Fatalf("got %v, want the one refusal itself", err)
	}
	if *want == "" {
		*want = err.Error()
	}
	if err.Error() != *want {
		t.Fatalf("the refusal differs: %q, want %q", err, *want)
	}
}

// Whatever the installation knows about the address, the refusal is the same:
// the organization runs its identity provider and could otherwise ask it about
// anybody.
func TestFederatedRefusal_SameAnswer(t *testing.T) {
	const email = "person@elsewhere.example"
	t.Run("oidc", func(t *testing.T) {
		tok := goodEntraToken()
		tok.email, tok.oid = email, "oid-person"
		want := ""
		for name, u := range refusedPeople(t, email) {
			for _, membership := range []string{"not a member", "member"} {
				if u == nil && membership == "member" {
					continue
				}
				t.Run(name+"/"+membership, func(t *testing.T) {
					f := newEntraFixture(t, entraOrgDir, tok, map[string]bool{})
					if u != nil {
						f.users.byEmail[email] = u
					}
					if membership == "member" {
						f.addMember(t, u)
					}
					before := len(f.users.byEmail)
					_, err := f.signIn(t)
					sameRefusal(t, &want, err)
					if len(f.users.byEmail) != before {
						t.Error("a refused sign-in created an account")
					}
					if u != nil && len(f.svc.identities.(*memIdentities).keysOf(u.ID())) != 0 {
						t.Error("a refused sign-in linked the identity to the account")
					}
				})
			}
		}
		t.Run("known identity, not a member", func(t *testing.T) {
			f := newEntraFixture(t, entraOrgDir, tok, map[string]bool{})
			u, _ := userdom.NewOAuthUser(email, "Person", "", userdom.AuthProviderMicrosoft)
			f.users.byEmail[email] = u
			f.svc.identities.(*memIdentities).bindTo(u, "https://login.microsoftonline.com/"+entraOrgDir+"/v2.0", "oid-person")
			_, err := f.signIn(t)
			sameRefusal(t, &want, err)
		})
		t.Run("bound to another person of the directory", func(t *testing.T) {
			f := newEntraFixture(t, entraOrgDir, tok, map[string]bool{"elsewhere.example": true})
			u, _ := userdom.NewOAuthUser(email, "Person", "", userdom.AuthProviderMicrosoft)
			f.users.byEmail[email] = u
			f.svc.identities.(*memIdentities).bindTo(u, "https://login.microsoftonline.com/"+entraOrgDir+"/v2.0", "oid-somebody-else")
			_, err := f.signIn(t)
			sameRefusal(t, &want, err)
		})
	})

	t.Run("saml", func(t *testing.T) {
		want := ""
		for name, u := range refusedPeople(t, email) {
			for _, membership := range []string{"not a member", "member"} {
				if u == nil && membership == "member" {
					continue
				}
				t.Run(name+"/"+membership, func(t *testing.T) {
					f := newSAMLACSFixture(t)
					members := &cbMembers{created: map[string]*tenantdom.Membership{}}
					users := &cbUserRepo{byEmail: map[string]*userdom.User{}}
					if u != nil {
						users.byEmail[email] = u
					}
					if membership == "member" {
						members.created[u.ID().String()] = viewerOf(t, u, f.tenant)
					}
					f.svc.sso.userRepo, f.svc.sso.tenantMemberRepo = users, members
					f.svc.sso.identities = newMemIdentities()
					f.svc.sso.domainVerifier = &fakeDomainVerifier{verified: map[string]bool{}}
					sameRefusal(t, &want, f.signInAs(t, email))
				})
			}
		}
	})
}

func viewerOf(t *testing.T, u *userdom.User, tn *tenantdom.Tenant) *tenantdom.Membership {
	t.Helper()
	m, err := tenantdom.NewMembership(u.ID(), tn.ID(), tenantdom.RoleViewer, nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (f *entraFixture) addMember(t *testing.T, u *userdom.User) {
	t.Helper()
	m, err := tenantdom.NewMembership(u.ID(), shared.NewID(), tenantdom.RoleViewer, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.members.created[u.ID().String()] = m
}

// signInAs posts a signed assertion that names email.
func (f *samlACSFixture) signInAs(t *testing.T, email string) error {
	t.Helper()
	_, resp := f.respond(t, false, time.Now(), func(a *saml.IdpAuthnRequest) {
		a.Assertion.Subject.NameID.Value = email
		for i := range a.Assertion.AttributeStatements {
			for j := range a.Assertion.AttributeStatements[i].Attributes {
				at := &a.Assertion.AttributeStatements[i].Attributes[j]
				for k := range at.Values {
					if at.Values[k].Value == "owner@acme.com" {
						at.Values[k].Value = email
					}
				}
			}
		}
	})
	body := url.Values{"SAMLResponse": {resp}}.Encode()
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/auth/saml/acme/acs", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err := f.svc.ACS(context.Background(), f.key, samlACSBase, r, []string{f.requestID}, f.forced)
	return err
}

// The answer takes at least the floor, whatever had to be looked up, and a
// person who gives up ends the wait.
func TestFederatedRefusal_SameTimingClass(t *testing.T) {
	const email = "person@elsewhere.example"
	if s := newEntraFixture(t, entraOrgDir, goodEntraToken(), nil).svc; s.refusalFloor != refusalFloor {
		t.Fatalf("the service starts with floor %v, want %v", s.refusalFloor, refusalFloor)
	}
	tok := goodEntraToken()
	tok.email, tok.oid = email, "oid-person"
	for name, u := range refusedPeople(t, email) {
		t.Run(name, func(t *testing.T) {
			f := newEntraFixture(t, entraOrgDir, tok, map[string]bool{})
			if u != nil {
				f.users.byEmail[email] = u
			}
			started := f.authorize(t)
			begin := time.Now()
			_, err := f.callback(started, entraRedirect)
			if !errors.Is(err, ErrSSOSignInRefused) {
				t.Fatalf("want the one refusal, got %v", err)
			}
			if took := time.Since(begin); took < refusalFloor {
				t.Fatalf("answered after %v, want at least %v", took, refusalFloor)
			}
		})
	}
	t.Run("the caller left", func(t *testing.T) {
		f := newEntraFixture(t, entraOrgDir, tok, nil)
		f.svc.refusalFloor = time.Hour
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		tn, _ := f.svc.tenantRepo.GetBySlug(ctx, "acme")
		if err := f.svc.refuseSignIn(ctx, tn, time.Now(), ErrSSONotAMember); !errors.Is(err, ErrSSOSignInRefused) {
			t.Fatalf("got %v", err)
		}
	})
}

// The answer carries no reason, and a failure that has nothing to do with the
// account stays what it is.
func TestFederatedRefusal_KeepsOtherFailures(t *testing.T) {
	f := newEntraFixture(t, entraOrgDir, goodEntraToken(), nil)
	f.svc.refusalFloor = 0
	tn, _ := f.svc.tenantRepo.GetBySlug(context.Background(), "acme")
	for _, reason := range accountRefusals {
		got := f.svc.refuseSignIn(context.Background(), tn, time.Now(), fmt.Errorf("wrapped: %w", reason))
		if !errors.Is(got, ErrSSOSignInRefused) || errors.Is(got, reason) {
			t.Errorf("%v: got %v, want the one refusal without its reason", reason, got)
		}
	}
	for _, other := range []error{ErrSSOAwaitingApproval, ErrSSOInvalidIDToken, errors.New("database down")} {
		if got := f.svc.refuseSignIn(context.Background(), tn, time.Now(), other); !errors.Is(got, other) || errors.Is(got, ErrSSOSignInRefused) {
			t.Errorf("%v became %v", other, got)
		}
	}
}
