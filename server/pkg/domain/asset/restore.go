package asset

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DeletedAsset is a soft-deleted asset that can still be restored.
type DeletedAsset struct {
	Name      string
	DeletedAt time.Time
	DeletedBy *shared.ID
}

// RestoredAsset is what a restore gave back.
type RestoredAsset struct {
	Name string
	// LeftOut counts the links that did not come back because what they point
	// at is gone: a deleted group, a person who left, an identity another
	// asset has now.
	LeftOut int
	// GroupIDs are the asset groups the asset is in again.
	GroupIDs []shared.ID
}

// Restorer undoes the soft delete of an asset until it is purged.
// Security: both methods require the tenant and answer ErrNotFound for an
// asset of another tenant, one that is not deleted and one whose links were
// not kept. The caller checks the data scope: a deleted asset has no scope rows.
type Restorer interface {
	DeletedAsset(ctx context.Context, tenantID, id shared.ID) (DeletedAsset, error)
	// Restore brings the asset back under its name, with its links, in one
	// transaction. ErrRestoreNameInUse when a new asset took the name.
	Restore(ctx context.Context, tenantID, id shared.ID) (RestoredAsset, error)
}
