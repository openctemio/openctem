// Package assetnoticequeue is the shared queue of assets waiting to be
// announced, one window per organization.
package assetnoticequeue

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Item is one queued asset. Queue stores the link, RunID and QueuedAt; Take
// fills the rest from the asset as it is at that moment.
type Item struct {
	notification.NoticeAsset
	RunID    shared.ID
	QueuedAt time.Time
	// FirstSeen is when the asset entered the inventory.
	FirstSeen time.Time
	// Restricted: only some members may see the asset.
	Restricted bool
}

// Owner is a person or team and the assets of a list they own.
type Owner struct {
	// Audience is notification.AudienceUser or AudienceGroup.
	Audience string
	ID       shared.ID
	AssetIDs []shared.ID
}

// Store keeps the queue. Every method works for any number of API copies.
type Store interface {
	// Queue adds assets; one already queued stays queued once.
	Queue(ctx context.Context, tenantID shared.ID, items []Item) error

	// DueTenants are the tenants whose window is over at now and who have an
	// asset queued at or before settled.
	DueTenants(ctx context.Context, now, settled time.Time) ([]shared.ID, error)

	// Take claims a due tenant, removes the assets queued at or before
	// settled, and gives send the ones that still exist and were not rejected
	// as the organization's. The window then closes at closes. Only one caller
	// at a time has a tenant; when send fails nothing is removed.
	Take(ctx context.Context, tenantID shared.ID, now, settled, closes time.Time,
		send func(context.Context, []Item) error) error

	// Owners are the people and teams who own any of assetIDs.
	Owners(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) ([]Owner, error)
}
