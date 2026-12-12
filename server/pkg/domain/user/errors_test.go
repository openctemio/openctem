package user

import (
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Repository misses must match both the user sentinel and the shared one, so
// a caller testing either with errors.Is treats "no such user" as a miss and
// not as a failure (an access request approval answered 500 for a requester
// with no account because only shared.ErrNotFound matched).
func TestNotFoundErrorsMatchBothSentinels(t *testing.T) {
	for name, err := range map[string]error{
		"id":          NotFoundError(shared.NewID()),
		"email":       NotFoundByEmailError("someone@example.com"),
		"keycloak_id": NotFoundByKeycloakIDError("kc-1"),
	} {
		if !errors.Is(err, ErrUserNotFound) {
			t.Errorf("%s: errors.Is(err, ErrUserNotFound) = false", name)
		}
		if !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("%s: errors.Is(err, shared.ErrNotFound) = false", name)
		}
	}
}
