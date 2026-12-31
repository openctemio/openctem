package auth

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	identityproviderdom "github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// causeLog is a log to read back.
func causeLog() (*logger.Logger, *bytes.Buffer) {
	var b bytes.Buffer
	return logger.New(logger.Config{Level: "info", Format: "json", Output: &b}), &b
}

// A refusal that reaches a caller is the fixed reason and nothing else. That
// the check of the domain failed is written to the log, without the address.
func TestFederatedRefusal_DomainCheckFailureIsLoggedNotReturned(t *testing.T) {
	broken := errors.New("domain store unreachable")
	for name, verifier := range map[string]*fakeDomainVerifier{
		"not proved": {verified: map[string]bool{}}, "check failed": {err: broken},
	} {
		t.Run(name, func(t *testing.T) {
			log, out := causeLog()
			person, _ := userdom.NewFromKeycloak("kc-1", victimMail, "Person")
			s := &SSOService{userRepo: &ssoFakeUserRepo{byEmail: person}, identities: newMemIdentities(), logger: log,
				authConfig: regEnabled(), domainVerifier: verifier}
			_, err := s.findOrCreateUser(context.Background(), ssoTn(t),
				&SSOUserInfo{Email: victimMail, Issuer: evilOkta, Subject: "s-1", EmailVerified: true},
				jitRP(identityproviderdom.ProviderOkta))
			if err == nil || err.Error() != ErrAccountLinkRequiresVerification.Error() {
				t.Fatalf("got %v, want the fixed reason only", err)
			}
			if got, want := strings.Contains(out.String(), broken.Error()), verifier.err != nil; got != want {
				t.Fatalf("cause in the log: %v, want %v: %s", got, want, out)
			}
			if strings.Contains(out.String(), victimMail) {
				t.Fatalf("the log holds the address: %s", out)
			}
		})
	}
}

// A link that cannot be made says why in the log, without the address.
func TestNewIdentity_FailureIsLogged(t *testing.T) {
	person, _ := userdom.New(victimMail, "Person")
	for name, c := range map[string]struct {
		store useridentity.Repository
		want  error
	}{
		"no store":   {nil, errIdentityStoreMissing},
		"no subject": {newMemIdentities(), useridentity.ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) {
			log, out := causeLog()
			s := &SSOService{identities: c.store, logger: log}
			if _, err := s.newIdentity(person, useridentity.Key{Issuer: evilOkta}); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if !strings.Contains(out.String(), c.want.Error()) || strings.Contains(out.String(), victimMail) {
				t.Fatalf("the log must hold the cause and no address: %s", out)
			}
		})
	}
}
