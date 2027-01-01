package identityprovider

import (
	"errors"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

// OwnConnection is one sign-in connection of an organization as the
// organization reads it. It never carries the client secret.
type OwnConnection struct {
	ID          shared.ID
	Provider    string
	Name        string
	DirectoryID string
	ClientID    string
	Domains     []string
	On          bool
	// ByOrganization: the organization's own owner turned it on last.
	ByOrganization bool
	// ClientSecretExpiresOn is the day entered for it; nil: not known.
	ClientSecretExpiresOn *time.Time
}

// OwnConnections are the connections of one organization.
type OwnConnections struct {
	// Required: the organization requires single sign-on.
	Required    bool
	Connections []OwnConnection
}

// Disconnection asks to remove one connection of an organization, as an owner
// of it. The Social fields say which social sign-ins are on, which decides
// whether an owner still has a way in.
type Disconnection struct {
	TenantID, ConnectionID, ActorID             shared.ID
	SocialGoogle, SocialMicrosoft, SocialGitHub bool
}

// Disconnected is what a removal did.
type Disconnected struct {
	Provider, Name string
	// Sessions were revoked with their refresh tokens.
	Sessions []ssolock.Session
}

var (
	// ErrLastWayForOwners refuses a removal after which no active owner of
	// the organization could get in.
	ErrLastWayForOwners = errors.New("disconnecting would leave no owner with a way to sign in")
	// ErrActorNotOwner refuses a removal whose actor is not, or no longer,
	// an active owner of the organization.
	ErrActorNotOwner = errors.New("only an owner of the organization can disconnect")
)
