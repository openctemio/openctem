package mfa

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The authenticator of an account that signs in only through a company's
// identity provider. docs/architecture/user-two-factor-authentication.md.

// Kinds of proof code.
const (
	// ProofMail is a code sent to the account's own address.
	ProofMail = "mail"
	// ProofPlatform is a setup code a platform administrator hands out.
	ProofPlatform = "platform"
)

// Limits of proof codes.
const (
	ProofMailTTL     = 10 * time.Minute
	ProofPlatformTTL = time.Hour
	ProofMaxAttempts = 5
	ProofMailPerHour = 5
	ProofMailPerDay  = 10
)

// ErrProofCodeLimit: the person was sent too many codes.
var ErrProofCodeLimit = fmt.Errorf("%w: too many codes were sent; try again later", shared.ErrConflict)

// ProofCode is one stored (hashed) code.
type ProofCode struct {
	ID       shared.ID
	UserID   shared.ID
	TenantID shared.ID
	// SessionID binds an emailed code; zero for a setup code.
	SessionID shared.ID
	Kind      string
	CodeHash  string
	ExpiresAt time.Time
	// IssuedBy is the administrator of a setup code; zero for an emailed one.
	IssuedBy shared.ID
}

// ProofAttempt is one try at the open code of a kind.
type ProofAttempt struct {
	UserID    shared.ID
	TenantID  shared.ID
	SessionID shared.ID
	Kind      string
	CodeHash  string
}

// CompanyRepository persists proof codes and the organizations an
// authenticator counts in.
type CompanyRepository interface {
	// CreateProofCode ends the person's open code of the same kind and stores
	// c. An emailed code beyond ProofMailPerHour or ProofMailPerDay is
	// ErrProofCodeLimit.
	CreateProofCode(ctx context.Context, c *ProofCode) error
	// MarkProofCodeUndelivered closes a code sent for tenantID that was never
	// delivered. It counts for the day, not for the hour.
	MarkProofCodeUndelivered(ctx context.Context, userID, tenantID, id shared.ID) error
	// ConsumeProofCode counts a try at the open code and, when it matches
	// the organization, the session (emailed codes) and the hash, marks it
	// used by that session. At most ProofMaxAttempts tries.
	ConsumeProofCode(ctx context.Context, a ProofAttempt) (bool, error)
	// UsedProofKind returns the kind of the code this session used for the
	// organization since the given time, or "".
	UsedProofKind(ctx context.Context, userID, tenantID, sessionID shared.ID, since time.Time) (string, error)
	// ActivateForOrganization is Activate for an authenticator that counts
	// only in tenantID.
	ActivateForOrganization(ctx context.Context, userID, tenantID shared.ID, pending string, step int64, codeHashes []string) (bool, error)
	// AddFactorOrganization makes an authenticator count in tenantID too.
	AddFactorOrganization(ctx context.Context, userID, tenantID shared.ID) error
	// ReplaceActiveForOrganizations is ReplaceActive that keeps the limit.
	ReplaceActiveForOrganizations(ctx context.Context, userID shared.ID, pending string, step int64, codeHashes []string) (bool, error)
}

// CountsIn reports whether the authenticator counts for tenantID, for a
// session that was not limited to the listed organizations.
func (f *Factor) CountsIn(tenantID shared.ID) bool {
	return f.CountsFor(false, tenantID)
}

// CountsFor is CountsIn for a session. limited: the session's second step used
// an authenticator that then counted only in some organizations, and that
// stays true for the session whatever the authenticator became since.
func (f *Factor) CountsFor(limited bool, tenantID shared.ID) bool {
	if f == nil || !f.Enabled {
		return false
	}
	if !f.OrganizationOnly && !limited {
		return true
	}
	return slices.Contains(f.Organizations, tenantID)
}

// AccountWide reports an enabled authenticator that counts everywhere.
func (f *Factor) AccountWide() bool { return f != nil && f.Enabled && !f.OrganizationOnly }
