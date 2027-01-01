package ssodraft

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var (
	// ErrOtherDirectory is a replacement that would point the connection at a
	// directory, or a Google Workspace, other than the one it has.
	ErrOtherDirectory = fmt.Errorf("%w: this setup belongs to another directory than the connection", shared.ErrConflict)
	// ErrChangeWaiting is a turn-on while a change of the platform
	// administrator for the same provider waits for an owner.
	ErrChangeWaiting = fmt.Errorf("%w: a change of the platform administrator waits for an owner", shared.ErrConflict)
)

// Replaced is the organization's connection that turning a draft on changes.
type Replaced struct {
	ID            shared.ID
	ClientID      string
	DirectoryID   string
	Domains       []string
	AutoProvision bool
	Role          string
	On            bool
}

// Owner is one active owner of the organization.
type Owner struct {
	ID    shared.ID
	Email string
}

// Facts is what is stored about a draft and around it.
type Facts struct {
	Draft *Draft
	// PreparedByName and PreparedByRole are empty for somebody who is no
	// longer a member.
	PreparedByName string
	PreparedByRole string
	TestedByName   string
	TestedByRole   string
	// Replaces is nil when the organization has no connection for the
	// provider.
	Replaces *Replaced
	// Connections is how many sign-in connections the organization has.
	Connections int
	SSORequired bool
	Members     int
	// ChangeWaiting: a change of the platform administrator for this provider
	// waits for an owner.
	ChangeWaiting bool
	// Owners are the active owners of the organization.
	Owners []Owner
}

// TurnOn asks to turn a draft on. The functions are called inside the
// transaction, on the values it holds, so they must not wait for another
// database connection.
type TurnOn struct {
	TenantID shared.ID
	DraftID  shared.ID
	ActorID  shared.ID
	// ActorConnection and ActorOrganization are the connection the actor's
	// session signed in through and the organization that connection belongs
	// to. Both are zero for a session of the actor's own sign-in; the
	// connection alone is zero when the session no longer names it.
	ActorConnection   shared.ID
	ActorOrganization shared.ID
	// Revision and Seen are what the owner looked at.
	Revision int
	Seen     string
	Now      time.Time
	// Review builds what an owner is shown from the facts.
	Review func(ctx context.Context, f *Facts) (Review, error)
	// SameWorkspace reports whether the Google Workspace of the test is the one
	// the connection already lets in.
	SameWorkspace func(ctx context.Context, r *Replaced, workspaceDomain string) (bool, error)
	// Room refuses a new connection the plan has no room for.
	Room func(ctx context.Context) error
}

// Check refuses what turning the draft on would refuse on these facts, and
// answers what an owner is shown from them. The service runs it before the
// owner's code is read, the store again on the values its transaction holds.
func (t TurnOn) Check(ctx context.Context, f *Facts) (Review, error) {
	var none Review
	d := f.Draft
	switch {
	case d.Revision != t.Revision:
		return none, ErrChanged
	case t.ownTestNeeded(f):
		return none, ErrOwnTestNeeded
	case !d.Tested(t.Now):
		return none, ErrTestNeeded
	case d.SecretExpired(t.Now):
		return none, ErrSecretExpired
	case f.ChangeWaiting:
		return none, ErrChangeWaiting
	}
	review, err := t.Review(ctx, f)
	if err != nil {
		return none, err
	}
	if review.Seen() != t.Seen {
		return none, ErrChanged
	}
	if f.Replaces == nil {
		return review, t.Room(ctx)
	}
	if d.Provider == identityprovider.ProviderEntraID {
		if !strings.EqualFold(f.Replaces.DirectoryID, d.DirectoryID) {
			return none, ErrOtherDirectory
		}
		return review, nil
	}
	same, err := t.SameWorkspace(ctx, f.Replaces, d.Test.WorkspaceDomain)
	if err != nil {
		return none, err
	}
	if !same {
		return none, ErrOtherDirectory
	}
	return review, nil
}

// ownTestNeeded: the only owner replaces the connection they sign in with, so
// nobody could put it right if the new one did not let them in. The test has to
// be by their own account.
func (t TurnOn) ownTestNeeded(f *Facts) bool {
	if f.Replaces == nil || len(f.Owners) != 1 || f.Owners[0].ID != t.ActorID {
		return false
	}
	uses := t.ActorConnection == f.Replaces.ID ||
		(t.ActorConnection.IsZero() && t.ActorOrganization == t.TenantID)
	if !uses {
		return false
	}
	d := f.Draft
	return !d.Tested(t.Now) || d.Test.By != t.ActorID || !strings.EqualFold(d.Test.Account, f.Owners[0].Email)
}

// TurnedOn is what turning a draft on did.
type TurnedOn struct {
	ConnectionID shared.ID
	// Created: the organization had no connection for the provider.
	Created bool
	// WasOff: the connection was off and is on now.
	WasOff bool
	Facts  Facts
	Review Review
}

// TurnOnStore turns drafts into connections.
type TurnOnStore interface {
	// Facts reads the organization's draft; ErrNotFound.
	Facts(ctx context.Context, tenantID, draftID shared.ID) (*Facts, error)
	// TurnOn writes the draft as the organization's connection and removes the
	// draft, all or nothing.
	TurnOn(ctx context.Context, t TurnOn) (*TurnedOn, error)
}
