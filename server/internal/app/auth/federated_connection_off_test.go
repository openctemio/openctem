package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/saml"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// Stores of accounts, links and memberships that nobody may ask: any call
// panics.
type (
	closedUsers      struct{ userdom.Repository }
	closedIdentities struct{ useridentity.Repository }
	closedMembers    struct{ TenantMemberCreator }
)

// asksAboutPeople runs a sign-in whose stores of people are closed and says
// whether it tried to read one of them.
func asksAboutPeople(s *SSOService, signIn func() error) (asked bool, err error) {
	s.userRepo, s.identities, s.tenantMemberRepo = closedUsers{}, closedIdentities{}, closedMembers{}
	defer func() {
		if recover() != nil {
			asked = true
		}
	}()
	return false, signIn()
}

// offAtNextRead answers one read of the connection, then the connection is off.
type offAtNextRead struct {
	*fakeIPRepo
	reads int
}

func (r *offAtNextRead) GetByTenantAndProvider(ctx context.Context, tenantID string, p identityproviderdom.Provider) (*identityproviderdom.IdentityProvider, error) {
	ip, err := r.fakeIPRepo.GetByTenantAndProvider(ctx, tenantID, p)
	if r.reads++; r.reads > 1 && err == nil {
		ip.SetActive(false)
	}
	return ip, err
}

// The answer to a sign-in whose connection was turned off meanwhile comes
// sooner than the refusal of a person, and may: it is given before anything
// about the person is read, so neither the answer nor its time depends on who
// signs in.
func TestTurnedOffDuringSignIn_AnswersBeforeAnythingAboutThePerson(t *testing.T) {
	oidc := func(t *testing.T, off bool) (bool, error) {
		f := newEntraFixture(t, entraOrgDir, goodEntraToken(), contosoVerified)
		started := f.authorize(t)
		if off {
			f.svc.ipRepo = &offAtNextRead{fakeIPRepo: f.svc.ipRepo.(*fakeIPRepo)}
		}
		return asksAboutPeople(f.svc, func() error {
			_, err := f.callback(started, entraRedirect)
			return err
		})
	}
	samlSignIn := func(t *testing.T, off bool) (bool, error) {
		f := newStrictSAMLFixture(t)
		_, resp := f.respond(t, false, time.Now(), func(a *saml.IdpAuthnRequest) {
			withNameIDFormat(string(saml.PersistentNameIDFormat), "nid-new")(a)
		})
		if off {
			f.svc.repo = &samlTurnedOff{fakeSAMLRepo: f.repo}
		}
		return asksAboutPeople(f.svc.sso, func() error { return f.post(resp) })
	}
	for name, c := range map[string]struct {
		signIn func(*testing.T, bool) (bool, error)
		want   error
	}{
		"OpenID Connect": {oidc, ErrSSOProviderInactive},
		"SAML":           {samlSignIn, ErrSAMLDisabled},
	} {
		t.Run(name, func(t *testing.T) {
			// With the connection on the same sign-in does read them, so the
			// closed stores notice a read.
			if asked, err := c.signIn(t, false); !asked {
				t.Fatalf("connection on: nothing about the person was read (%v)", err)
			}
			if asked, err := c.signIn(t, true); asked || !errors.Is(err, c.want) {
				t.Fatalf("connection off: read about the person: %v, answer %v, want %v before any read", asked, err, c.want)
			}
		})
	}
}
