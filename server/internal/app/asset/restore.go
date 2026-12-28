package asset

import (
	"context"
	"errors"
	"fmt"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Why an asset was not restored.
const (
	RestoreNotFound  = "not_found"
	RestoreNameInUse = "name_in_use"
	RestoreLimit     = "limit_reached"
	RestoreFailed    = "error"
)

// RestoreOutcome is what happened to one asset. Reason is empty when it is back.
type RestoreOutcome struct {
	ID      string
	Name    string
	LeftOut int
	Reason  string
}

// RestoreAssets undoes the delete of assets, each with everything it was
// linked to and each on its own. A deleted asset has no data scope rows, so a
// member who is limited to their scope may restore only what they deleted
// themselves; any other asset is not found for them.
func (s *AssetService) RestoreAssets(ctx context.Context, tenantID string, assetIDs []string) ([]RestoreOutcome, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	store, ok := s.repo.(assetdom.Restorer)
	if !ok {
		return nil, fmt.Errorf("%w: restore is not configured", shared.ErrInternal)
	}
	out := make([]RestoreOutcome, 0, len(assetIDs))
	asked := make(map[string]bool, len(assetIDs))
	for _, raw := range assetIDs {
		if asked[raw] {
			continue
		}
		asked[raw] = true
		res, err := s.restoreAsset(ctx, store, tid, raw)
		o := RestoreOutcome{ID: raw, Name: res.Name, LeftOut: res.LeftOut}
		var limit *limits.ErrLimitReached
		switch {
		case err == nil:
		case errors.Is(err, shared.ErrNotFound):
			o.Reason = RestoreNotFound
		case errors.Is(err, assetdom.ErrRestoreNameInUse):
			o.Reason = RestoreNameInUse
		case errors.As(err, &limit):
			o.Reason = RestoreLimit
		default:
			s.logger.Error("failed to restore asset", "error", err)
			o.Reason = RestoreFailed
		}
		out = append(out, o)
	}
	return out, nil
}

func (s *AssetService) restoreAsset(ctx context.Context, store assetdom.Restorer, tenantID shared.ID, assetID string) (assetdom.RestoredAsset, error) {
	var none assetdom.RestoredAsset
	id, err := shared.IDFromString(assetID)
	if err != nil {
		return none, shared.ErrNotFound
	}
	del, err := store.DeletedAsset(ctx, tenantID, id)
	if err != nil {
		return none, err
	}
	if !s.mayRestore(ctx, tenantID, id, del) {
		return none, assetdom.NotFoundError(id)
	}
	res, err := store.Restore(ctx, tenantID, id)
	if err != nil {
		return none, err
	}
	if s.assetGroupRepo != nil {
		for _, g := range res.GroupIDs {
			if err := s.assetGroupRepo.RecalculateCounts(ctx, tenantID, g); err != nil {
				s.logger.Warn("failed to recalculate group stats after asset restore",
					"assetID", id.String(), "groupID", g.String(), "error", err)
			}
		}
	}
	s.logger.Info("asset restored", "id", id.String(), "left_out", res.LeftOut)
	return res, nil
}

// mayRestore fails closed: an error or an unwired enforcer denies.
func (s *AssetService) mayRestore(ctx context.Context, tenantID, id shared.ID, del assetdom.DeletedAsset) bool {
	scope, err := s.dataScope.ResolveStrict(ctx, tenantID)
	if err != nil {
		s.logger.Warn("data scope check failed", "error", err)
		return false
	}
	if scope.Restricted() {
		user := s.dataScope.CallerUserID(ctx)
		return user != "" && del.DeletedBy != nil && del.DeletedBy.String() == user
	}
	visible, err := s.dataScope.InScope(ctx, scope, id)
	return err == nil && visible
}
