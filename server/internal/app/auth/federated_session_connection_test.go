package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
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
