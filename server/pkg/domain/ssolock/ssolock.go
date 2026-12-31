// Package ssolock is the lock a platform administrator puts on the sign-in
// connections of an organization when one of them must stop at once.
//
// Design: docs/specs/organization-sign-in-emergency-off.md.
package ssolock

import (
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrLocked refuses to add, change or turn on a connection, or to require
// single sign-on, until a platform administrator unlocks the organization.
var ErrLocked = fmt.Errorf("%w: the sign-in of this organization is locked by the platform administrator", shared.ErrConflict)

// ErrConnectionOn refuses to lock an organization by itself while one of its
// connections is on: that one is turned off instead, with the lock.
var ErrConnectionOn = fmt.Errorf("%w: a sign-in connection of this organization is on", shared.ErrConflict)

// ErrLockChanged refuses to remove a lock other than the one the request saw.
var ErrLockChanged = fmt.Errorf("%w: the organization was locked again meanwhile", shared.ErrConflict)

// ProviderSAML is the Provider of a SAML connection.
const ProviderSAML = "saml"

// Lock is why and since when an organization's sign-in is locked.
type Lock struct {
	TenantID shared.ID
	Reason   string
	// LockedBy is the platform administrator. Never shown to the organization.
	LockedBy shared.ID
	LockedAt time.Time
	// TurnedOnSince: connections that are on although they were off when the
	// organization was locked. Only an older version can turn one on.
	TurnedOnSince []Connection
}

// LockRequest asks to lock an organization that has no connection that is on.
type LockRequest struct {
	TenantID shared.ID
	Reason   string
	By       shared.ID
	At       time.Time
}

// Connection is one sign-in connection of an organization.
type Connection struct {
	Provider string // identity provider type, or ProviderSAML
	Name     string // display name; none for SAML
	On       bool
}

// TurnOff asks to stop one connection.
type TurnOff struct {
	TenantID     shared.ID
	ConnectionID string
	// Lock also locks the organization. False never removes a lock.
	Lock   bool
	Reason string
	By     shared.ID
	At     time.Time
}

// Session is a session that ended with its connection.
type Session struct {
	ID     string
	UserID string
}

// TurnedOff is what stopping a connection did.
type TurnedOff struct {
	Connection
	// Locked: the organization is locked now, by this act or an earlier one.
	Locked   bool
	Sessions []Session
	// ChangesClosed counts the changes of the connection that waited for an owner.
	ChangesClosed int
}

// People counts the different people whose sessions ended.
func (t TurnedOff) People() int { return People(t.Sessions) }

// People counts the different people of sessions.
func People(sessions []Session) int {
	seen := make(map[string]struct{}, len(sessions))
	for _, s := range sessions {
		seen[s.UserID] = struct{}{}
	}
	return len(seen)
}
