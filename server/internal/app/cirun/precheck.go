package cirun

import (
	"context"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/oidc"
)

// heldKeys is the part of the verifier that knows which keys are already
// fetched (oidc.Client).
type heldKeys interface {
	HasCachedKey(issuer, kid string) bool
}

// PrecheckSignIn looks a sign-in up without any network request, for the
// rate limit of the exchange. It returns nil unless the organization has an
// enabled trust configuration for the token's issuer and the key the token
// names is already held; else the returned function reports whether the
// token verifies with that key and the trust rules admit it. It writes
// nothing and grants nothing: Exchange decides again.
func (s *Service) PrecheckSignIn(ctx context.Context, tenantID, idToken string, hints cirun.Hints) func(context.Context) bool {
	id, err := shared.IDFromString(strings.TrimSpace(tenantID))
	if err != nil || id.IsZero() {
		return nil
	}
	issuer, err := oidc.UnverifiedIssuer(idToken)
	if err != nil {
		return nil
	}
	configs, err := s.repo.EnabledTrustConfigs(ctx, id, strings.TrimRight(issuer, "/"))
	if err != nil || !s.holdsKey(configs, oidc.UnverifiedKeyID(idToken)) {
		return nil
	}
	return func(ctx context.Context) bool {
		tok, claims, err := s.verifyWith(ctx, idToken, configs, hints, true)
		if err != nil {
			return false
		}
		cfg, _ := admit(configs, tok, claims, s.now())
		return cfg != nil
	}
}

// holdsKey reports whether one of the configurations can verify kid now.
func (s *Service) holdsKey(configs []cirun.TrustConfig, kid string) bool {
	held, _ := s.verifier.(heldKeys)
	for _, c := range configs {
		keys, err := c.PastedKeys()
		switch {
		case err != nil:
		case keys != nil:
			if keys.Has(kid) {
				return true
			}
		case held != nil && held.HasCachedKey(c.Issuer, kid):
			return true
		}
	}
	return false
}
