// Package businessservice holds the storage contract of business services:
// business capabilities (Payment Processing, Customer Login) that span
// several assets, distinct from a business unit (an organizational grouping).
package businessservice

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrChanged: the service's criticality changed between the read an update
// was decided on and the write, so the update did not apply.
var ErrChanged = fmt.Errorf("%w: the business service changed meanwhile; reload and try again", shared.ErrConflict)

// Record is one stored business service in the shape the API returns.
type Record struct {
	ID                 string
	Name               string
	Description        string
	Criticality        string
	ComplianceScope    []string
	HandlesPII         bool
	HandlesPHI         bool
	HandlesFinancial   bool
	AvailabilityTarget float64
	RPOMinutes         int
	RTOMinutes         int
	OwnerName          string
	OwnerEmail         string
	CreatedAt          time.Time
	UpdatedAt          time.Time
	// AssetCount is the number of distinct linked assets (within the
	// reader's scope when one is given).
	AssetCount int
}

// Input is what a create or an update writes. A nil flag keeps the stored
// value (false on create); a nil number is stored as NULL; an empty
// criticality keeps the stored one (medium on create).
type Input struct {
	Name               string
	Description        string
	Criticality        string
	ComplianceScope    []string
	HandlesPII         *bool
	HandlesPHI         *bool
	HandlesFinancial   *bool
	AvailabilityTarget *float64
	RPOMinutes         *int
	RTOMinutes         *int
	OwnerName          string
	OwnerEmail         string
}

// UpdateInput is what an update writes.
type UpdateInput struct {
	Input
	// KeepOwnerEmail keeps the stored owner e-mail (a caller who is never
	// shown it cannot send it back).
	KeepOwnerEmail bool
	// ExpectCriticality is the stored criticality the update was decided
	// on; a different stored value is ErrChanged.
	ExpectCriticality string
}

// AssetLink is one asset linked to a service.
type AssetLink struct {
	AssetID        string
	AssetName      string
	AssetType      string
	DependencyType string
	CreatedAt      time.Time
}

// Repository stores business services and their asset links. Every method
// takes the caller's tenant and touches only that tenant's services; a link
// is reached only through a service of the tenant, in the same statement. A
// service of another tenant is shared.ErrNotFound (or false).
//
// scope is the reader's data scope (nil: unrestricted): a restricted reader
// sees a service only when it links an asset in their scope, and its asset
// count holds only those assets.
type Repository interface {
	// List returns one page of the services the reader sees, newest first,
	// and their total.
	List(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit, offset int) ([]Record, int64, error)
	// Get returns a service the reader sees.
	Get(ctx context.Context, tenantID, id shared.ID, scope *shared.DataScope) (Record, error)
	// VisibleExists reports whether the service is the tenant's and visible
	// to the reader; orUnlinked also accepts a service with no linked asset.
	VisibleExists(ctx context.Context, tenantID, id shared.ID, scope *shared.DataScope, orUnlinked bool) (bool, error)
	// LinkedAssetIDs returns the ids of every asset linked to the service.
	LinkedAssetIDs(ctx context.Context, tenantID, id shared.ID) ([]shared.ID, error)
	Create(ctx context.Context, tenantID shared.ID, in Input) (Record, error)
	// Update rewrites the service; ErrChanged when it is missing or its
	// criticality is no longer in.ExpectCriticality. The returned asset
	// count follows scope.
	Update(ctx context.Context, tenantID, id shared.ID, in UpdateInput, scope *shared.DataScope) (Record, error)
	// Delete removes the service and returns the name it had.
	Delete(ctx context.Context, tenantID, id shared.ID) (string, error)
	// AssetExists reports whether the asset is a live asset of the tenant.
	AssetExists(ctx context.Context, tenantID, assetID shared.ID) (bool, error)
	// LinkAsset links a live asset of the tenant to a service of the
	// tenant; an existing link changes nothing. shared.ErrNotFound when
	// either is not the tenant's. An empty dependency type is runs_on.
	LinkAsset(ctx context.Context, tenantID, id, assetID shared.ID, dependencyType string) error
	// UnlinkAsset removes the link; shared.ErrNotFound when there is none
	// on a service of the tenant.
	UnlinkAsset(ctx context.Context, tenantID, id, assetID shared.ID) error
	// ListAssets returns at most limit live assets linked to the service,
	// newest link first.
	ListAssets(ctx context.Context, tenantID, id shared.ID, limit int) ([]AssetLink, error)
}
