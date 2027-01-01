package ownersso

import "time"

// Why an organization may not set up sign-in itself.
const (
	ReasonSetByPlatform = "set_by_platform"
	ReasonLocked        = "locked"
)

// Who set a connection up: the organization through its own settings, or the
// platform administrator.
const (
	SetByOrganization = "organization"
	SetByPlatform     = "platform"
)

// Overview is what owners and administrators read on the sign-in settings.
type Overview struct {
	Setup       Setup
	SSORequired bool
	Connections []Connection
	Drafts      []Draft
	// ReturnAddresses are the addresses to register at the provider.
	ReturnAddresses ReturnAddresses
	// TurnOn is how the reader would prove who they are to turn a draft on;
	// nil for anyone but an owner.
	TurnOn *TurnOn
}

// Setup says whether the organization may set up sign-in.
type Setup struct {
	Allowed bool
	// Reason is set when Allowed is false.
	Reason string
	// Lock is set while the platform administrator holds the connections
	// locked. It never names a person.
	Lock *Lock
}

// Lock is the lock on an organization's sign-in connections.
type Lock struct {
	At     time.Time
	Reason string
}

// Connection is a live sign-in connection. It never carries a secret.
type Connection struct {
	ID          string
	Provider    string
	Name        string
	DirectoryID string
	ClientID    string
	Domains     []string
	On          bool
	SetBy       string
	// CanSignIn of Members (active people) is how many hold an identity the
	// connection accepts, whether or not it is on now.
	CanSignIn             int
	Members               int
	ClientSecretExpiresOn *time.Time
}

// Draft is a connection that is being prepared and does not sign anyone in.
type Draft struct {
	ID                    string
	Provider              string
	ClientID              string
	DirectoryID           string
	ClientSecretExpiresOn *time.Time
	Revision              int
	State                 string
	PreparedBy            string
	PreparedAt            time.Time
	Test                  *DraftTest
	SentBackAt            *time.Time
	ReplacesConnectionID  *string
}

// DraftTest is the last test of a draft.
type DraftTest struct {
	Status          string
	By              string
	Account         string
	WorkspaceDomain *string
	At              time.Time
	ExpiresAt       time.Time
}

// ReturnAddresses are the redirect URLs of the providers an organization may
// connect.
type ReturnAddresses struct {
	EntraID         string
	GoogleWorkspace string
}

// TurnOn is the proof an owner would be asked for.
type TurnOn struct {
	TurnOnWay
	// AnotherOwnerCan: another owner has a code already. It names nobody.
	AnotherOwnerCan bool
}

// TurnOnWay says how an owner proves who they are to turn a draft on: with the
// code of their authenticator app, or after setting one up.
type TurnOnWay struct {
	Way string
	// First is the proof that comes before setting up an authenticator. With
	// way "code" it is "mail" for an account without a password, which proves
	// itself that way for a new phone.
	First string
	// SignInFirst: the last sign-in at the provider is too old to mail a
	// code.
	SignInFirst bool
	// Reason says why only the platform administrator's help goes on
	// (authapp.SetupReason...).
	Reason string
}

// The ways of TurnOnWay.
const (
	WayCode  = "code"
	WaySetUp = "set_up"
	// WayPlatform: no code can be mailed, or the session is another
	// organization's.
	WayPlatform = "platform"

	FirstPassword = "password"
	// FirstSignIn: an account without a password signs in at its provider
	// again.
	FirstSignIn = "sign_in"
	// FirstMail: a code mailed to an owner who signs in only through this
	// organization's company sign-in.
	FirstMail = "mail"
)

// Removal is what disconnecting a connection would do.
type Removal struct {
	Provider       string
	CanSignIn      int
	Members        int
	MayLoseAccess  int
	EndsOwnSession bool
}

// Disconnected is what disconnecting did.
type Disconnected struct {
	SignedOut       int
	OwnSessionEnded bool
}
