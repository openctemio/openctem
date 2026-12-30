// Package admission is the admission of a person whom an organization's
// identity provider names for the first time
// (docs/specs/organization-sign-in-one-answer.md, R8 and R9).
package admission

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/domain/useridentity"
)

// Admission is what one admission stores. Each part is optional.
type Admission struct {
	NewUser    *user.User
	Identity   *useridentity.Identity
	Membership *tenant.Membership
}

// Empty reports whether there is nothing to store.
func (a Admission) Empty() bool { return a.NewUser == nil && a.Identity == nil && a.Membership == nil }

// Store stores an admission, all of it or nothing. A full organization is
// limits.ErrLimitReached; an address, identity or membership that is taken is
// shared.ErrAlreadyExists, useridentity.ErrConflict or tenant.ErrAlreadyMember.
type Store interface {
	Admit(ctx context.Context, a Admission) error
}
