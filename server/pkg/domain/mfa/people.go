package mfa

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Person is an active member of an organization who is a person (not a service
// account), with what decides whether their way of signing in meets a
// two-factor rule.
type Person struct {
	UserID shared.ID
	// Role is the member's effective role in the organization.
	Role string
	// AboveMember: see Access.AboveMember.
	AboveMember bool
	// HasPassword, Provider and Enrolled say how the person signs in and
	// whether they have the account's own second factor.
	HasPassword bool
	Provider    string
	Enrolled    bool
	// SignedInAt is the organization whose identity provider issued the
	// person's last single sign-on session (zero: none is known), and
	// Evidence whether that provider proved a second factor then.
	SignedInAt shared.ID
	Evidence   bool
	// HomeTenantID and HomeDomain say who manages an external member's
	// address (zero: nobody does, or the member is internal).
	HomeTenantID shared.ID
	HomeDomain   string
}

// PeopleRepository lists the people a two-factor rule can cover.
type PeopleRepository interface {
	// People lists the active members of the organization who are people, in
	// one statement for any number of members.
	People(ctx context.Context, tenantID shared.ID) ([]Person, error)
}
