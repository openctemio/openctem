package mfa

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What the session that approved a connected application had proved. A
// connection keeps it, because the session is gone when an organization later
// starts to require a second factor.
const (
	// ProofUnknown: approved before this was recorded.
	ProofUnknown = ""
	// ProofNone: signed in without a second factor.
	ProofNone = "none"
	// ProofProvider: signed in at the organization's own identity provider,
	// which owns the second factor but did not prove one.
	ProofProvider = "provider"
	// ProofFactor: a second factor was proved.
	ProofFactor = "proven"
)

// Access is a live connected application or API key of a member who has no
// authenticator enrolled.
type Access struct {
	ID     string
	UserID shared.ID
	// Role is the member's effective role in the organization.
	Role string
	// AboveMember: the member's roles, direct or through a team, are above
	// the built-in member role (permission.IsAboveMember).
	AboveMember bool
	// Proof is what the approving session proved; always ProofUnknown for a
	// key.
	Proof string
	// HasPassword and Provider say how the person signs in.
	HasPassword bool
	Provider    string
}

// AccessRepository finds and ends access that does not meet an
// organization's two-factor rule. Every call is bound to one organization.
type AccessRepository interface {
	// WithoutFactor lists the live connections and personal API keys of
	// members without an authenticator, connections whose session proved a
	// second factor left out.
	WithoutFactor(ctx context.Context, tenantID shared.ID) (connections, keys []Access, err error)
	// End revokes these connections and keys, in one transaction, and
	// returns how many of each it ended.
	End(ctx context.Context, tenantID, actorID shared.ID, connectionIDs, keyIDs []string) (connections, keys int, err error)
}
