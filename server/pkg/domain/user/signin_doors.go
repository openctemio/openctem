package user

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Where a try comes from decides which count it goes into
// (docs/specs/sign-in-with-the-right-password.md, "Who counts where").
const (
	// DoorBrowser is a browser the person completed a sign-in on.
	DoorBrowser = "browser"
	// DoorNetwork is one network; a completed sign-in marks it known.
	DoorNetwork = "network"
	// DoorSignedIn is the person's own checks while signed in.
	DoorSignedIn = "signed_in"
	// DoorSecondStep is the code step of a sign-in from places the account does
	// not know: only somebody past the first step reaches it, so tries of the
	// password do not count there.
	DoorSecondStep = "second_step"
)

const (
	// SharedSignInFactor scales the sign-in limit for the count all unknown
	// places of one account share: four times the failures, four times the pause.
	SharedSignInFactor = 4
	// KnownNetworkAge is how long a completed sign-in keeps a network known.
	KnownNetworkAge = 90 * 24 * time.Hour
	// KnownNetworksKept bounds the known networks of one account.
	KnownNetworksKept = 10
)

// Door is one count: a kind and the keyed hash that names it.
type Door struct {
	Kind string
	Key  []byte
}

// DoorTry is one checked password or code.
type DoorTry struct {
	Door Door
	// Unknown: the place is neither a known browser nor a known network, so the
	// try also meets the account's shared count.
	Unknown bool
	// Right: what was typed is correct. Such a try leaves every count as it was.
	Right bool
	// Rule is the limit of one door.
	Rule FailedLogin
}

// SignInStanding is what placing a try needs to know about an account.
type SignInStanding struct {
	// CredentialsChangedAt ends the known browsers remembered before it.
	CredentialsChangedAt *time.Time
	// KnownNetwork: a sign-in completed from this network lately.
	KnownNetwork bool
}

// SignInAccounts is the user store sign-in needs: the accounts and the counts
// of failed tries. One type, so a store without the counts does not compile.
type SignInAccounts interface {
	Repository
	SignInDoors
}

// SignInDoors keeps the counts of failed tries. For an id with no account
// every method runs the same statements and writes nothing.
type SignInDoors interface {
	SignInStanding(ctx context.Context, id shared.ID, networkKey []byte) (SignInStanding, error)
	// TrySignIn counts a try and reports whether it is within the limit, in one
	// transaction: of tries made at once, only as many as the limit are
	// answered true. A try past the limit, and a right one, change nothing.
	TrySignIn(ctx context.Context, id shared.ID, t DoorTry) (bool, error)
	// SignInLock is when the door (and, for an unknown place, the account's
	// shared count) opens again; nil when it is open.
	SignInLock(ctx context.Context, id shared.ID, door Door, unknown bool) (*time.Time, error)
	// ClearSignInDoor ends one door's count and pause.
	ClearSignInDoor(ctx context.Context, id shared.ID, door Door) error
	// SignedIn records a completed sign-in: it clears the door's count and
	// marks the network known. An empty door or key is skipped. The other
	// counts are left alone.
	SignedIn(ctx context.Context, id shared.ID, door Door, networkKey []byte) error
}
