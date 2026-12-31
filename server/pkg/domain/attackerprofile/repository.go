package attackerprofile

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Record is one stored attacker profile in the shape the API returns.
// Capabilities stays a free-form object: the API accepts and returns keys
// beyond the typed Capabilities fields, and a profile keeps them.
type Record struct {
	ID           string
	Name         string
	ProfileType  string
	Description  string
	Capabilities map[string]any
	Assumptions  string
	IsDefault    bool
	CreatedBy    string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Input is what a create or an update writes.
type Input struct {
	Name         string
	ProfileType  string
	Description  string
	Capabilities map[string]any
	Assumptions  string
	IsDefault    bool
}

// Repository stores attacker profiles. Every method takes the caller's
// tenant and touches only that tenant's rows; a row of another tenant is
// shared.ErrNotFound.
type Repository interface {
	// List returns one page of the tenant's profiles, built-in ones first,
	// and the tenant's total.
	List(ctx context.Context, tenantID shared.ID, limit, offset int) ([]Record, int64, error)
	Get(ctx context.Context, tenantID, id shared.ID) (Record, error)
	// StoredLevels returns the profile's stored network access and
	// credential level, keyed by CapNetworkAccess and CapCredentialLevel.
	StoredLevels(ctx context.Context, tenantID, id shared.ID) (map[string]string, error)
	Create(ctx context.Context, tenantID shared.ID, createdBy *shared.ID, in Input) (Record, error)
	Update(ctx context.Context, tenantID, id shared.ID, in Input) (Record, error)
	// Delete removes the profile and returns the name it had.
	Delete(ctx context.Context, tenantID, id shared.ID) (string, error)
}
