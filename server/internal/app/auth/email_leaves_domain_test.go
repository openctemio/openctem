package auth

import (
	"context"
	"errors"
	"strings"
	"testing"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// domainHolders answers which organization proved a domain.
type domainHolders struct {
	of  map[string]shared.ID
	err error
}

func (d domainHolders) OwnerOfDomain(_ context.Context, domain string) (shared.ID, bool, error) {
	id, ok := d.of[strings.ToLower(domain)]
	return id, ok, d.err
}

// A provider's new address never takes an account off a domain an
// organization proved: the account would leave that organization's rules
// without anybody there agreeing. The sign-in works, the address stays.
func TestOAuthLogin_EmailStaysOnAProvedDomain(t *testing.T) {
	acme, other := shared.NewID(), shared.NewID()
	held := map[string]shared.ID{"corp.com": acme, "corp.example": acme, "other.example": other}
	for _, c := range []struct {
		name, from, to, want string
		err                  error
	}{
		{name: "to a free address", from: "a@corp.com", to: "a@gmail.com", want: "a@corp.com"},
		{name: "to a domain of another organization", from: "a@corp.com", to: "a@other.example", want: "a@corp.com"},
		{name: "holder cannot be read", from: "a@free.example", to: "b@free.example", want: "a@free.example", err: errors.New("db")},
		{name: "within the organization's domains", from: "a@corp.com", to: "b@corp.example", want: "b@corp.example"},
		{name: "from a domain nobody proved", from: "a@gmail.com", to: "b@gmail.com", want: "b@gmail.com"},
	} {
		t.Run(c.name, func(t *testing.T) {
			u, _ := userdom.NewOAuthUser(c.from, "U", "", userdom.AuthProviderGoogle)
			ids := newMemIdentities()
			ids.bindTo(u, googleIssuer, "g-1")
			s := &OAuthService{userRepo: &emailUsers{all: []*userdom.User{u}}, identities: ids, logger: logger.NewNop()}
			s.SetDomainOwnerLookup(domainHolders{of: held, err: c.err})

			got, err := s.findOrCreateUser(context.Background(),
				&OAuthUserInfo{Email: c.to, Issuer: googleIssuer, Subject: "g-1"}, OAuthProviderGoogle)
			if err != nil || got == nil || got.ID() != u.ID() {
				t.Fatalf("the person must still sign in, got %v / %v", got, err)
			}
			if u.Email() != c.want {
				t.Errorf("email = %q, want %q", u.Email(), c.want)
			}
		})
	}
}

// The same for an organization's own sign-on: it proved the new address, not
// the one the account would leave.
func TestSSOLogin_EmailStaysOnAnotherOrganizationsDomain(t *testing.T) {
	for from, want := range map[string]string{"old@partner.example": "old@partner.example", "old@corp.com": "new@corp.com"} {
		u, _ := userdom.NewFromKeycloak("kc-1", from, "Person")
		s, repo := newSSOSvc(nil)
		repo.others = []*userdom.User{u}
		idsOf(s).bindTo(u, corpOkta, "corp-sub")
		s.SetDomainOwnerLookup(domainHolders{of: map[string]shared.ID{"partner.example": shared.NewID(), "corp.com": shared.NewID()}})

		got, err := s.findOrCreateUser(context.Background(), ssoTn(t),
			&SSOUserInfo{Email: "new@corp.com", Issuer: corpOkta, Subject: "corp-sub", EmailVerified: true},
			jitRP(identityproviderdom.ProviderOkta))
		if err != nil || got == nil || got.ID() != u.ID() {
			t.Fatalf("the person must still sign in, got %v / %v", got, err)
		}
		if got.Email() != want {
			t.Errorf("from %s: email = %q, want %q", from, got.Email(), want)
		}
	}
}
