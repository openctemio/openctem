package identityprovider

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// UsageQuery names one sign-in connection of an organization (OpenID Connect
// or SAML) and the social sign-ins the installation has on.
type UsageQuery struct {
	TenantID     shared.ID
	ConnectionID string

	SocialGoogle, SocialMicrosoft, SocialGitHub bool

	// AsIfNotRequired counts as if the organization did not require single
	// sign-on, so a member's password is a way in.
	AsIfNotRequired bool
}

// ConnectionUsage says, in numbers only, what removing a connection means for
// the active members of its organization.
//
// An OpenID Connect identity does not name the organization it was used in, so
// neither CanSignIn nor MayLoseAccess says who uses this connection: a member
// who linked the same directory elsewhere is counted too. Text shown with the
// numbers must keep to "can sign in through it" and "may lose their way in".
type ConnectionUsage struct {
	Members       int // active members
	CanSignIn     int // have an identity this connection accepts
	MayLoseAccess int // of those, have no other known way into the organization
	OwnersStillIn int // owners who get in without this connection
	Owners        int // active owners

	// Required: the organization requires single sign-on now.
	Required bool
}

// UsageReader counts what removing a connection means. ErrNotFound when the
// connection is not one of the organization's.
type UsageReader interface {
	ConnectionUsage(ctx context.Context, q UsageQuery) (ConnectionUsage, error)
}
