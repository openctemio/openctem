package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/saml"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
	samldom "github.com/openctemio/openctem/server/pkg/domain/samlprovider"
	sessiondom "github.com/openctemio/openctem/server/pkg/domain/session"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// offSessionRepo is a repository whose organization turned the connection off.
type offSessionRepo struct{ sessiondom.Repository }

func (offSessionRepo) Create(context.Context, *sessiondom.Session) error {
	return sessiondom.ErrConnectionOff
}

// Turning one connection off ends the sessions it started, so every session of
// an organization's sign-on records which connection that was, and a sign-in
// that comes back too late is refused like any sign-in through a connection
// that is off.
func TestFederatedSession_KnowsItsConnection(t *testing.T) {
	ctx := context.Background()
	service := func(repo sessiondom.Repository) *SSOService {
		return NewSSOService(cbIPRepo{}, cbTenantRepo{}, &cbUserRepo{byEmail: map[string]*userdom.User{}}, repo, cbRefreshRepo{},
			crypto.NewNoOpEncryptor(), config.AuthConfig{
				JWTSecret: strings.Repeat("s", 64), JWTIssuer: "t",
				AccessTokenDuration: time.Minute, RefreshTokenDuration: time.Hour, SessionDuration: time.Hour,
			}, logger.NewNop())
	}
	org, err := tenantdom.NewTenant("Acme", "acme", shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	person, err := userdom.New("person@acme.io", "Person")
	if err != nil {
		t.Fatal(err)
	}
	connection := shared.NewID()

	t.Run("OpenID Connect", func(t *testing.T) {
		var sessions []*sessiondom.Session
		if _, _, _, err := runOktaCallbackRecording(t, "person@acme.io", map[string]bool{"acme.io": true}, true, &sessions); err != nil {
			t.Fatal(err)
		}
		if len(sessions) != 1 || sessions[0].IDPConnectionID().IsZero() {
			t.Fatalf("the session does not know its connection: %+v", sessions)
		}
	})
	t.Run("SAML", func(t *testing.T) {
		repo := &recordingSessionRepo{}
		if _, err := service(repo).federatedSessionResult(ctx, person, org, federatedBinding{connection: connection}); err != nil {
			t.Fatal(err)
		}
		if got := repo.created[0].IDPConnectionID(); got != connection {
			t.Errorf("connection %s, want %s", got, connection)
		}
	})
	t.Run("continued with the account's own code", func(t *testing.T) {
		from, err := sessiondom.New(person.ID(), "a", "", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		from.SetAuthMethod(sessiondom.AuthMethodSSO)
		from.SetIDPTenant(org.ID())
		from.SetIDPConnection(connection)
		next, err := sessiondom.New(person.ID(), "b", "", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		next.ContinueFederation(from)
		if next.IDPConnectionID() != connection {
			t.Errorf("connection %s, want %s", next.IDPConnectionID(), connection)
		}
	})
	t.Run("turned off meanwhile", func(t *testing.T) {
		res, err := service(offSessionRepo{}).federatedSessionResult(ctx, person, org, federatedBinding{connection: connection})
		if res != nil || !errors.Is(err, ErrSSOProviderInactive) {
			t.Errorf("%+v %v, want ErrSSOProviderInactive", res, err)
		}
	})
}

// samlTurnedOff turns the connection off after its first read.
type samlTurnedOff struct {
	*fakeSAMLRepo
	reads int
}

func (r *samlTurnedOff) GetByIDUnscoped(ctx context.Context, id shared.ID) (*samldom.SAMLProvider, error) {
	p, err := r.fakeSAMLRepo.GetByIDUnscoped(ctx, id)
	if r.reads++; r.reads > 1 && err == nil {
		p.SetEnabled(false)
	}
	return p, err
}

// Turned off while a new person is at the provider: no session, and no account,
// identity or member either.
func TestTurnedOffDuringSignIn_LeavesNothingBehind(t *testing.T) {
	t.Run("OpenID Connect", func(t *testing.T) {
		cbOffAfterReads = 2 // the start and the redemption
		defer func() { cbOffAfterReads = 0 }()
		var sessions []*sessiondom.Session
		_, users, members, err := runOktaCallbackRecording(t, "new@corp.com", map[string]bool{"corp.com": true}, true, &sessions)
		if !errors.Is(err, ErrSSOProviderInactive) {
			t.Fatalf("got %v, want ErrSSOProviderInactive", err)
		}
		if len(users.byEmail)+len(members.created)+len(sessions) != 0 {
			t.Errorf("%d accounts, %d members, %d sessions", len(users.byEmail), len(members.created), len(sessions))
		}
	})
	t.Run("SAML", func(t *testing.T) {
		f := newStrictSAMLFixture(t)
		_, resp := f.respond(t, false, time.Now(), func(a *saml.IdpAuthnRequest) {
			withNameIDFormat(string(saml.PersistentNameIDFormat), "nid-new")(a)
		})
		users, ids := &cbUserRepo{byEmail: map[string]*userdom.User{}}, newMemIdentities()
		f.svc.sso.userRepo = users
		f.svc.sso.SetIdentityRepo(ids)
		f.svc.sso.SetDomainVerifier(&fakeDomainVerifier{verified: map[string]bool{"acme.com": true}})
		f.svc.repo = &samlTurnedOff{fakeSAMLRepo: f.repo}
		if err := f.post(resp); !errors.Is(err, ErrSAMLDisabled) {
			t.Fatalf("got %v, want ErrSAMLDisabled", err)
		}
		if len(users.byEmail)+len(ids.rows) != 0 {
			t.Errorf("%d accounts, %d identities", len(users.byEmail), len(ids.rows))
		}
	})
}
