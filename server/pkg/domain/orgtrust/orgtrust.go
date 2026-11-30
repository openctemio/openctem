// Package orgtrust holds trusts between organizations (RFC-058): a host
// organization trusts a named home organization, and the home organization
// accepts. External members from that home may then satisfy the host's SSO
// and 2FA policy with a session from their home identity provider, within a
// role ceiling the host sets.
package orgtrust

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Status of a trust.
type Status string

const (
	// StatusRequested: the host asked; the home has not accepted yet. A
	// requested trust grants nothing.
	StatusRequested Status = "requested"
	// StatusActive: the home accepted.
	StatusActive Status = "active"
)

// MaxRole is the highest role an external member from the home may hold in
// the host. Administrators and owners are never external.
type MaxRole string

const (
	MaxRoleViewer MaxRole = "viewer"
	MaxRoleMember MaxRole = "member"
)

// IsValid reports whether r is a known ceiling.
func (r MaxRole) IsValid() bool { return r == MaxRoleViewer || r == MaxRoleMember }

var (
	// ErrNotFound: no such trust visible to the caller.
	ErrNotFound = fmt.Errorf("%w: trust not found", shared.ErrNotFound)
	// ErrExists: the host already asked to trust that domain.
	ErrExists = fmt.Errorf("%w: this domain was already asked for", shared.ErrConflict)
	// ErrStale: the trust changed since it was read (another request accepted,
	// edited or revoked it); the caller reloads and tries again.
	ErrStale = fmt.Errorf("%w: the trust changed since you opened it", shared.ErrConflict)
	// ErrNotRequested: the trust is no longer waiting for acceptance.
	ErrNotRequested = fmt.Errorf("%w: the trust is not waiting for acceptance", shared.ErrValidation)
	// ErrSelf: an organization cannot trust itself.
	ErrSelf = fmt.Errorf("%w: an organization cannot trust itself", shared.ErrValidation)
	// ErrDailyLimit: the host made as many trust requests in the last 24
	// hours as allowed.
	ErrDailyLimit = errors.New("too many trust requests today")
	// ErrTooMany: the organization holds as many trusts as allowed.
	ErrTooMany = fmt.Errorf("%w: too many trusted organizations", shared.ErrValidation)
)

// Settings are what the host decides for members from the home.
type Settings struct {
	MaxRole            MaxRole
	AcceptHomeSSO      bool
	RequireMFAEvidence bool
	AllowAPIKeys       bool
	// DefaultExpiryDays proposes an end of access for new external members
	// from the home (nil: none).
	DefaultExpiryDays *int
}

// DefaultSettings are a new trust's settings.
func DefaultSettings() Settings {
	return Settings{MaxRole: MaxRoleMember, AcceptHomeSSO: true}
}

// Validate checks the settings.
func (s Settings) Validate() error {
	if !s.MaxRole.IsValid() {
		return fmt.Errorf("%w: max_role must be viewer or member", shared.ErrValidation)
	}
	if s.DefaultExpiryDays != nil && (*s.DefaultExpiryDays < 1 || *s.DefaultExpiryDays > 365) {
		return fmt.Errorf("%w: default_expiry_days must be between 1 and 365", shared.ErrValidation)
	}
	return nil
}

// Trust is host → home.
//
// A request whose domain no organization holds, or that the home declined,
// has no home (HomeTenantID zero). It stays on the host's list exactly like
// any other request, no other organization sees it, and it can never become
// active.
type Trust struct {
	ID           shared.ID
	HostTenantID shared.ID
	HomeTenantID shared.ID
	// HomeDomain is the domain the host asked for (normalized). The host sees
	// it instead of the home's name until the home accepts. Empty on trusts
	// made before the domain was kept.
	HomeDomain     string
	Status         Status
	Settings       Settings
	HomeAttestsMFA bool
	RequestedBy    *shared.ID
	AcceptedBy     *shared.ID
	CreatedAt      time.Time
	UpdatedAt      time.Time
	AcceptedAt     *time.Time
}

// New builds a requested trust for domain. home is zero when no organization
// holds the domain: the request is then kept for the host only.
func New(host, home shared.ID, domain string, settings Settings, requestedBy shared.ID) (*Trust, error) {
	if host == home {
		return nil, ErrSelf
	}
	if domain == "" {
		return nil, fmt.Errorf("%w: a domain is required", shared.ErrValidation)
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	by := requestedBy
	return &Trust{
		ID: shared.NewID(), HostTenantID: host, HomeTenantID: home, HomeDomain: domain,
		Status: StatusRequested, Settings: settings, RequestedBy: &by, CreatedAt: now, UpdatedAt: now,
	}, nil
}

// IsActive reports whether the home accepted.
func (t *Trust) IsActive() bool { return t != nil && t.Status == StatusActive }

// HasHome reports whether an organization can see and answer this trust.
func (t *Trust) HasHome() bool { return t != nil && !t.HomeTenantID.IsZero() }

// Accept records the home's acceptance; attestsMFA is the home owner's
// statement that its identity provider enforces MFA for everyone.
func (t *Trust) Accept(by shared.ID, attestsMFA bool, now time.Time) error {
	if t.Status != StatusRequested || !t.HasHome() {
		return ErrNotRequested
	}
	t.Status = StatusActive
	t.AcceptedBy = &by
	t.AcceptedAt = &now
	t.HomeAttestsMFA = attestsMFA
	t.UpdatedAt = now
	return nil
}

// RequestLimits bound a host's trust requests.
type RequestLimits struct {
	// PerDay caps the requests a host makes in 24 hours, withdrawn ones
	// included.
	PerDay int
	// MaxTrusts caps the trusts an organization holds (as host or home).
	MaxTrusts int
	// QuietPeriod: once the home was told of a request from this host, a new
	// request from the same host within this period does not tell it again.
	QuietPeriod time.Duration
}

// RequestOutcome is what CreateRequest decided.
type RequestOutcome struct {
	// NotifyHome: tell the home's administrators. False for a request with
	// no home, and within the quiet period.
	NotifyHome bool
}

// Repository stores trusts. Every read names the organization asking (host
// or home); a trust is visible only to its two organizations.
type Repository interface {
	// CreateRequest stores a new request in one transaction that holds the
	// host's lock. It refuses over the limits (ErrDailyLimit, ErrTooMany) and
	// a domain the host already asked for (ErrExists). A request to a home
	// the host already has a trust with is kept as a request with no home.
	// Every stored request is recorded for the daily limit and the quiet
	// period. It may clear t.HomeTenantID.
	CreateRequest(ctx context.Context, t *Trust, limits RequestLimits) (RequestOutcome, error)
	// Accept stores an acceptance (status, who and when, the home's MFA
	// statement) only if the trust is still requested by that home: a
	// compare-and-set, so a concurrent settings edit, a decline or a second
	// accept cannot be overwritten. ErrNotRequested when it no longer is;
	// ErrNotFound when it is gone.
	Accept(ctx context.Context, t *Trust) error
	// UpdateSettings writes only the host's settings columns, and only if the
	// trust still carries expectedUpdatedAt (the version the host read):
	// ErrStale otherwise, ErrNotFound when it is gone. It is scoped to the id
	// and the host, never the home, and a decline does not change the
	// version, so the host's edit answers the same whether or not the home
	// declined meanwhile. Status and acceptance are never written by it.
	UpdateSettings(ctx context.Context, t *Trust, expectedUpdatedAt time.Time) error
	// Decline detaches a requested trust from its home: the home no longer
	// sees it, the host still sees its request. It keeps updated_at, so the
	// host sees no change. A request that names no domain (made before the
	// domain was kept) is deleted instead. ErrNotFound unless home is the
	// trust's home and it is still requested.
	Decline(ctx context.Context, home, id shared.ID) error
	// GetForTenant returns the trust when tenantID is its host or its home.
	GetForTenant(ctx context.Context, tenantID, id shared.ID) (*Trust, error)
	// GetPair returns host → home, or ErrNotFound.
	GetPair(ctx context.Context, host, home shared.ID) (*Trust, error)
	// ListForTenant returns the trusts tenantID is host or home of.
	ListForTenant(ctx context.Context, tenantID shared.ID) ([]*Trust, error)
	// Delete removes the trust when tenantID is its host or its home.
	Delete(ctx context.Context, tenantID, id shared.ID) error
}
