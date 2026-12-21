package findingimport

// Uploads sent with an import-only API key (issue #4899). Such a key belongs
// to a service account and may only send uploads. Its import scope is the
// key's, not the service account's read scope:
//
//   - no asset group limit: the upload imports like an unrestricted
//     uploader (it may create assets); every host is still judged against
//     the organization's scope, and the upload is always partial coverage;
//   - an asset group limit: findings land only on the group's assets.
//
// A key never closes findings (no full-coverage declaration is accepted).

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// GroupAssetFilter answers asset group membership within a tenant
// (postgres.AssetGroupRepository).
type GroupAssetFilter interface {
	FilterGroupAssetIDs(ctx context.Context, tenantID, groupID shared.ID, assetIDs []shared.ID) ([]shared.ID, error)
	GroupInTenant(ctx context.Context, tenantID, groupID shared.ID) (bool, error)
}

// ErrImportGroupGone refuses an upload of a key limited to an asset group
// that no longer exists.
var ErrImportGroupGone = fmt.Errorf("%w: the key's asset group no longer exists", shared.ErrNotFound)

// groupScope admits only the assets of one asset group.
type groupScope struct {
	groups   GroupAssetFilter
	tenantID shared.ID
	groupID  shared.ID
}

// AssetsInScope implements ingest.ActorScope.
func (g groupScope) AssetsInScope(ctx context.Context, ids []shared.ID) ([]shared.ID, error) {
	return g.groups.FilterGroupAssetIDs(ctx, g.tenantID, g.groupID, ids)
}

// noAssets admits nothing: the coverage scope of an import key, which never
// closes findings.
type noAssets struct{}

// AssetsInScope implements ingest.ActorScope.
func (noAssets) AssetsInScope(context.Context, []shared.ID) ([]shared.ID, error) { return nil, nil }

// ImportKeyScope is the import scope of an import-only key: nil actor (an
// unrestricted import) without a group limit, else the group's assets. The
// coverage scope admits nothing. A group limit without a filter, an
// unreadable group id or a group that is gone refuses (fail closed).
func ImportKeyScope(ctx context.Context, groups GroupAssetFilter, tenantID shared.ID, groupID string) (actor, coverage ingest.ActorScope, err error) {
	if groupID == "" {
		return nil, noAssets{}, nil
	}
	if groups == nil {
		return nil, nil, errors.New("asset group limits are not available")
	}
	gid, err := shared.IDFromString(groupID)
	if err != nil || gid.IsZero() {
		return nil, nil, ErrImportGroupGone
	}
	ok, err := groups.GroupInTenant(ctx, tenantID, gid)
	if err != nil {
		return nil, nil, fmt.Errorf("read the key's asset group: %w", err)
	}
	if !ok {
		return nil, nil, ErrImportGroupGone
	}
	return groupScope{groups: groups, tenantID: tenantID, groupID: gid}, noAssets{}, nil
}

// WithImportKeys wraps a scope resolver so that an upload of an import-only
// key is imported with the key's import scope (ImportKeyScope); every other
// upload goes to base unchanged.
func WithImportKeys(base ScopeResolver, groups GroupAssetFilter) ScopeResolver {
	return func(ctx context.Context, tenantID shared.ID, c Caller) (ingest.ActorScope, ingest.ActorScope, error) {
		if c.ImportOnly {
			return ImportKeyScope(ctx, groups, tenantID, c.ImportGroupID)
		}
		return base(ctx, tenantID, c)
	}
}
