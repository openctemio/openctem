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

// ProviderSAML is the Provider of a SAML connection.
const ProviderSAML = "saml"

// Lock is why and since when an organization's sign-in is locked.
type Lock struct {
	TenantID shared.ID
	Reason   string
	// LockedBy is the platform administrator. Never shown to the organization.
	LockedBy shared.ID
	LockedAt time.Time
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
}

// People counts the different people whose sessions ended.
func (t TurnedOff) People() int {
	seen := make(map[string]struct{}, len(t.Sessions))
	for _, s := range t.Sessions {
		seen[s.UserID] = struct{}{}
	}
	return len(seen)
}
