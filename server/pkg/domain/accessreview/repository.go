package accessreview

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SubjectQuery picks subjects: the given accounts and keys, or all of them.
type SubjectQuery struct {
	// IDs limits the answer to these subjects. Nil means all.
	IDs []shared.ID
	// NotIn leaves out subjects that already have a row in this review.
	NotIn *shared.ID
}

// ItemQuery picks rows of a review, ordered by subject.
type ItemQuery struct {
	ToCheck    *bool
	After      shared.ID // zero starts at the beginning
	Limit      int       // 0 is no limit
	MemberIDs  []shared.ID
	SubjectIDs []shared.ID
}

// Repository stores reviews and reads the access they are about. Every call
// is scoped to one organization.
type Repository interface {
	// InTx runs fn in one transaction.
	InTx(ctx context.Context, fn func(Repository) error) error

	// Open returns the open review, or nil. With lock the row is locked until
	// the transaction ends.
	Open(ctx context.Context, tenantID shared.ID, lock bool) (*Review, error)
	LastFinished(ctx context.Context, tenantID shared.ID) (*Review, error)
	Get(ctx context.Context, tenantID, reviewID shared.ID) (*Review, error)
	// Create returns ErrAlreadyOpen when one is open.
	Create(ctx context.Context, r *Review) error
	Finish(ctx context.Context, r *Review) error

	// AddItems inserts rows; a subject that already has one is left alone.
	AddItems(ctx context.Context, tenantID shared.ID, items []Item) error
	SaveItem(ctx context.Context, tenantID shared.ID, item Item) error
	Items(ctx context.Context, tenantID, reviewID shared.ID, q ItemQuery) ([]Item, error)
	Counts(ctx context.Context, tenantID, reviewID shared.ID) (Counts, error)

	Subjects(ctx context.Context, tenantID shared.ID, q SubjectQuery) ([]Subject, error)
	// Sees counts what each account reaches. Assets hidden from viewer (a
	// private bug bounty program they are not in) are not counted; a nil
	// viewer is an owner, who sees all, and the zero id counts no private
	// program at all.
	Sees(ctx context.Context, tenantID shared.ID, userIDs []shared.ID, viewer *shared.ID) (map[shared.ID]Sees, error)
}
