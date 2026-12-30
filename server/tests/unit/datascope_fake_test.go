package unit

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// tenantAssets is a datascope.Repository that knows which tenant owns each
// asset and nothing else (no scope rows, no full-data roles). With no user in
// the context the enforcer is unrestricted, so AssertAssetRef and
// FilterAssetRefs reduce to the tenant check.
type tenantAssets map[shared.ID]shared.ID // asset -> tenant

func (t tenantAssets) HasAnyScopeAssignment(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (t tenantAssets) AssetIDsInScope(context.Context, shared.ID, shared.ID, []shared.ID) ([]shared.ID, error) {
	return nil, nil
}

func (t tenantAssets) FindingAssetID(context.Context, shared.ID, shared.ID) (shared.ID, error) {
	return shared.ID{}, shared.ErrNotFound
}

func (tenantAssets) MayActNow(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }

func (t tenantAssets) HasFullDataRole(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (t tenantAssets) FindingIDsInScope(context.Context, shared.ID, shared.ID, []shared.ID) ([]shared.ID, error) {
	return nil, nil
}

func (t tenantAssets) AssetIDsInTenant(_ context.Context, tenantID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	out := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if owner, ok := t[id]; ok && owner == tenantID {
			out = append(out, id)
		}
	}
	return out, nil
}

// tenantAssetEnforcer is an enforcer over tenantAssets for a context with no
// user (unrestricted, tenant check only).
func tenantAssetEnforcer(owners tenantAssets) *datascope.Enforcer {
	return datascope.New(owners, nil, logger.NewNop())
}

func (tenantAssets) HasHiddenAssets(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (tenantAssets) AssetIDsVisible(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	return ids, nil
}

func (tenantAssets) FindingIDsVisible(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	return ids, nil
}

// scopeRowsFromMock is a datascope.Repository whose scope rows come from a
// mockAccessControlRepo: an asset is in scope when the mock's CanAccessAsset
// says so (one call per check). It has no full-data roles and hides nothing.
type scopeRowsFromMock struct{ ac *mockAccessControlRepo }

func (m scopeRowsFromMock) AssetIDsInScope(ctx context.Context, _ shared.ID, userID shared.ID, ids []shared.ID) ([]shared.ID, error) {
	var out []shared.ID
	for _, id := range ids {
		ok, err := m.ac.CanAccessAsset(ctx, userID, id)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, id)
		}
	}
	return out, nil
}

func (scopeRowsFromMock) FindingAssetID(context.Context, shared.ID, shared.ID) (shared.ID, error) {
	return shared.ID{}, shared.ErrNotFound
}

func (scopeRowsFromMock) MayActNow(context.Context, shared.ID, shared.ID) (bool, error) {
	return true, nil
}

func (scopeRowsFromMock) HasFullDataRole(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (scopeRowsFromMock) FindingIDsInScope(context.Context, shared.ID, shared.ID, []shared.ID) ([]shared.ID, error) {
	return nil, nil
}

func (scopeRowsFromMock) AssetIDsInTenant(_ context.Context, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	return ids, nil
}

func (scopeRowsFromMock) HasHiddenAssets(context.Context, shared.ID, shared.ID) (bool, error) {
	return false, nil
}

func (scopeRowsFromMock) AssetIDsVisible(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	return ids, nil
}

func (scopeRowsFromMock) FindingIDsVisible(_ context.Context, _, _ shared.ID, ids []shared.ID) ([]shared.ID, error) {
	return ids, nil
}

// adminEnforcer is an enforcer whose caller is an administrator: every finding is
// theirs to see, and nothing else is asked.
func adminEnforcer() *datascope.Enforcer {
	return datascope.New(struct {
		datascope.Repository
		datascope.PentestAccessReader
	}{}, func(context.Context) datascope.Caller { return datascope.Caller{IsAdmin: true} }, logger.NewNop())
}
