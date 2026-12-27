// Package workrights answers, for work that goes on after the request that
// started it, whether its author may still do the next step, and with which
// rights (docs/architecture/work-rights.md).
//
// A long job asks before every step that changes something and runs the step
// with the context Check returns: the author's membership, permissions and
// data access as they are now, never those the job started with. The check
// and the step are not one transaction, so the step in progress may finish
// after a loss; the next one does not start.
package workrights

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Reason says which right was lost.
type Reason string

const (
	// ReasonPersonInactive: the author is no longer an active member of the
	// organization, or their account is not active.
	ReasonPersonInactive Reason = "person_inactive"
	// ReasonPermissionLost: the author no longer holds a permission the work
	// needs.
	ReasonPermissionLost Reason = "permission_lost"
)

// Refusal is the answer "the author may not go on". It is a decision, not a
// failure to decide (ErrUnread).
type Refusal struct {
	Reason Reason
	// Permission is the first missing permission (ReasonPermissionLost).
	Permission permission.Permission
}

func (r *Refusal) Error() string {
	if r.Permission != "" {
		return string(r.Reason) + ": " + r.Permission.String()
	}
	return string(r.Reason)
}

// Unwrap makes a refusal a forbidden error.
func (r *Refusal) Unwrap() error { return shared.ErrForbidden }

// AsRefusal returns the refusal in err, if it is one.
func AsRefusal(err error) (*Refusal, bool) {
	var r *Refusal
	ok := errors.As(err, &r)
	return r, ok
}

// ErrUnread: the rights could not be read, also after trying again. The step
// must not run, and nobody lost a right.
var ErrUnread = errors.New("the author's rights could not be read")

// unread is ErrUnread with its cause. Its text never holds the cause, which
// is for the log (Cause).
type unread struct{ cause error }

func (*unread) Error() string     { return ErrUnread.Error() }
func (u *unread) Unwrap() []error { return []error{ErrUnread, u.cause} }

// Cause returns what made the read fail, for the log only; another error is
// returned as it is.
func Cause(err error) error {
	if u, ok := errors.AsType[*unread](err); ok {
		return u.cause
	}
	return err
}

// Work is what the next step needs.
type Work struct {
	TenantID shared.ID
	PersonID shared.ID
	// Permissions are all needed.
	Permissions []permission.Permission
}

// Rights are a person's rights in one organization at one moment.
type Rights struct {
	TenantID    shared.ID
	PersonID    shared.ID
	Role        tenantdom.Role
	Admin       bool // owner or administrator: every permission
	Permissions []string
}

// Has reports whether the person holds p.
func (r Rights) Has(p permission.Permission) bool {
	return r.Admin || slices.Contains(r.Permissions, p.String())
}

// People tells whether a person may act now (*datascope.Enforcer).
type People interface {
	AssertMayAct(ctx context.Context, tenantID, userID shared.ID) error
}

// Members reads a membership with the role held now.
type Members interface {
	GetMembership(ctx context.Context, userID, tenantID shared.ID) (*tenantdom.Membership, error)
}

// Permissions reads a member's permissions, never from a cache.
type Permissions interface {
	GetUserPermissions(ctx context.Context, tenantID, userID string) ([]string, error)
}

// Bind returns ctx with r as the acting person's rights, replacing every
// right ctx carried (middleware.BindWorkRights).
type Bind func(ctx context.Context, r Rights) (context.Context, error)

// Checker is the one place that answers for work without a request.
type Checker struct {
	people      People
	members     Members
	permissions Permissions
	bind        Bind
	waits       []time.Duration
}

// New creates a Checker. Every part is needed: a Checker that lacks one
// answers ErrUnread, so the work does not run.
func New(people People, members Members, permissions Permissions, bind Bind) *Checker {
	return &Checker{people: people, members: members, permissions: permissions, bind: bind,
		waits: []time.Duration{500 * time.Millisecond, 2 * time.Second, 5 * time.Second}}
}

// SetRetryWaits replaces the pauses before a failed read is tried again.
func (c *Checker) SetRetryWaits(waits ...time.Duration) { c.waits = waits }

// Check reads the person's rights now. It returns the context the step must
// run with and the rights it carries, or a *Refusal when a right is gone, or
// ErrUnread when the rights could not be read (tried again first).
func (c *Checker) Check(ctx context.Context, w Work) (context.Context, Rights, error) {
	if c == nil || c.people == nil || c.members == nil || c.permissions == nil || c.bind == nil {
		return ctx, Rights{}, &unread{cause: errors.New("the check is not configured")}
	}
	// The data access answers kept so far are the last step's.
	ctx = datascope.WithNewRequestMemo(ctx)
	for try := 0; ; try++ {
		r, err := c.read(ctx, w)
		if err == nil {
			out, err := c.bind(ctx, r)
			if err != nil {
				return ctx, Rights{}, &unread{cause: fmt.Errorf("take on the rights: %w", err)}
			}
			return out, r, nil
		}
		if _, refused := AsRefusal(err); refused {
			return ctx, Rights{}, err
		}
		if try >= len(c.waits) {
			return ctx, Rights{}, &unread{cause: err}
		}
		t := time.NewTimer(c.waits[try])
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx, Rights{}, &unread{cause: ctx.Err()}
		case <-t.C:
		}
	}
}

// read is one try: the rights of now, a *Refusal, or a failed read.
func (c *Checker) read(ctx context.Context, w Work) (Rights, error) {
	if w.PersonID.IsZero() || w.TenantID.IsZero() {
		return Rights{}, &Refusal{Reason: ReasonPersonInactive}
	}
	if err := c.people.AssertMayAct(ctx, w.TenantID, w.PersonID); err != nil {
		if errors.Is(err, datascope.ErrInactivePrincipal) {
			return Rights{}, &Refusal{Reason: ReasonPersonInactive}
		}
		return Rights{}, fmt.Errorf("read the membership: %w", err)
	}
	m, err := c.members.GetMembership(ctx, w.PersonID, w.TenantID)
	if errors.Is(err, shared.ErrNotFound) {
		// Removed since the read above.
		return Rights{}, &Refusal{Reason: ReasonPersonInactive}
	}
	if err != nil {
		return Rights{}, fmt.Errorf("read the role: %w", err)
	}
	r := Rights{TenantID: w.TenantID, PersonID: w.PersonID, Role: m.Role(), Admin: m.IsOwner() || m.IsAdmin()}
	if !r.Admin {
		if r.Permissions, err = c.permissions.GetUserPermissions(ctx, w.TenantID.String(), w.PersonID.String()); err != nil {
			return Rights{}, fmt.Errorf("read the permissions: %w", err)
		}
	}
	for _, p := range w.Permissions {
		if !r.Has(p) {
			return Rights{}, &Refusal{Reason: ReasonPermissionLost, Permission: p}
		}
	}
	return r, nil
}
