// Package ssodraft is a sign-in setup an organization prepared and has not
// turned on yet: the values of its own Microsoft or Google Workspace
// application, what a test of them showed, and what an owner reviews before
// turning them on. A draft opens nothing: nobody signs in with it.
//
// Design: docs/specs/organization-sign-in-own-provider.md.
package ssodraft

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	// TestValidFor is how long a passed test lets a draft be turned on.
	TestValidFor = 7 * 24 * time.Hour
	// KeptFor is how long a draft nobody changes or tests is kept.
	KeptFor = 30 * 24 * time.Hour
)

var (
	// ErrNotFound is a draft that is unknown or belongs to another
	// organization.
	ErrNotFound = fmt.Errorf("%w: sign-in draft not found", shared.ErrNotFound)
	// ErrExists is a second draft for one provider of an organization.
	ErrExists = fmt.Errorf("%w: a setup for this provider is already being prepared", shared.ErrConflict)
	// ErrChanged is a write or a turn-on against a revision that moved on.
	ErrChanged = fmt.Errorf("%w: someone just changed this setup", shared.ErrConflict)
	// ErrTestNeeded is a draft without a passed test of its revision, or with
	// one older than TestValidFor.
	ErrTestNeeded = fmt.Errorf("%w: test this setup first", shared.ErrConflict)
	// ErrSecretExpired is a draft whose client secret passed its noted date.
	// ErrOwnTestNeeded is a turn-on by the only owner that would replace the
	// connection they sign in with, untested by their own account.
	ErrOwnTestNeeded = fmt.Errorf("%w: test this setup with your own account first", ErrTestNeeded)
	// ErrSecretExpired is a secret past its date.
	ErrSecretExpired = fmt.Errorf("%w: the client secret has expired", shared.ErrConflict)
)

// Draft is one prepared setup, at most one per organization and provider.
type Draft struct {
	ID       shared.ID
	TenantID shared.ID
	Provider identityprovider.Provider

	ClientID        string
	SecretEncrypted string
	// DirectoryID is the Microsoft directory; empty for Google.
	DirectoryID     string
	SecretExpiresOn *time.Time

	// Revision counts the saved versions. Every edit, a send-back and the
	// platform stopping a connection move it on, and a test belongs to one.
	Revision   int
	PreparedBy shared.ID
	PreparedAt time.Time
	// Test is the passed test of the current revision, nil without one.
	Test       *Test
	SentBackBy shared.ID
	SentBackAt *time.Time
	// NotifiedRevision is the last revision the owners were told about.
	NotifiedRevision int
	CreatedAt        time.Time
	// UpdatedAt moves with every edit and test; the sweep reads it.
	UpdatedAt time.Time
}

// Test is a passed test sign-in.
type Test struct {
	By shared.ID
	// Account is the address that signed in at the provider.
	Account string
	// WorkspaceDomain is the Google Workspace of that account; empty for
	// Microsoft. It is never typed.
	WorkspaceDomain string
	At              time.Time
}

// ExpiresAt is when the test stops counting.
func (t Test) ExpiresAt() time.Time { return t.At.Add(TestValidFor) }

// Tested reports whether the draft may be turned on at now as far as its test
// goes.
func (d *Draft) Tested(now time.Time) bool {
	return d.Test != nil && now.Before(d.Test.ExpiresAt())
}

// SecretExpired reports whether the noted day of the client secret is over.
// The secret still works on that day.
func (d *Draft) SecretExpired(now time.Time) bool {
	return d.SecretExpiresOn != nil && !now.Before(d.SecretExpiresOn.AddDate(0, 0, 1))
}

// Repository stores drafts. Every method that names a draft filters on the
// organization and the id together.
type Repository interface {
	// Create stores a new draft at revision 1; ErrExists when the
	// organization has one for the provider.
	Create(ctx context.Context, d *Draft) error
	Get(ctx context.Context, tenantID, id shared.ID) (*Draft, error)
	GetByProvider(ctx context.Context, tenantID shared.ID, provider identityprovider.Provider) (*Draft, error)
	List(ctx context.Context, tenantID shared.ID) ([]*Draft, error)
	// Save writes an edit of the draft read at d.Revision: the revision moves
	// on and the test and the send-back are dropped. ErrChanged when it moved
	// meanwhile.
	Save(ctx context.Context, d *Draft) error
	// Delete removes the draft at revision; ErrChanged when it moved on.
	Delete(ctx context.Context, tenantID, id shared.ID, revision int) error
	// RecordPass stores a passed test of revision. False: the draft moved on
	// or is gone, and nothing was written.
	RecordPass(ctx context.Context, tenantID, id shared.ID, revision int, t Test) (bool, error)
	// ClearPass drops the passed test of revision, if there is one.
	ClearPass(ctx context.Context, tenantID, id shared.ID, revision int) error
	// SendBack moves the draft on and notes who returned it.
	SendBack(ctx context.Context, tenantID, id shared.ID, revision int, by shared.ID) error
	// MarkNotified reports true for the first call for a revision.
	MarkNotified(ctx context.Context, tenantID, id shared.ID, revision int) (bool, error)
	// DeleteStaleForPlatform removes drafts not changed or tested since before, of every
	// organization, and returns what it removed.
	DeleteStaleForPlatform(ctx context.Context, before time.Time, limit int) ([]*Draft, error)
}

// TestOutcome is how a test sign-in of one revision of a draft ended.
type TestOutcome struct {
	By     shared.ID
	Passed bool
	// ClearsPass: the failure says the setup itself does not work, so an
	// earlier pass of this revision no longer counts. A canceled sign-in or
	// another browser says nothing about the setup.
	ClearsPass bool
	// Reason names a failure; empty for a pass.
	Reason          string
	Account         string
	WorkspaceDomain string
	At              time.Time
}
