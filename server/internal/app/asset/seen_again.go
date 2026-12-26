package asset

// A person archives or retires an asset; later a source reports it again.
// The asset is then shown with that reason and a question, and nothing is
// undone by itself. This file is the answer "it stays hidden". The other
// answer is what it always was: activate the asset, or end the exclusion.
// Design: docs/rfcs/RFC-054-scope-model.md, section 23.

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// HiddenKeeper stores the answer. Satisfied by
// *postgres.ScopeEffectsRepository.
type HiddenKeeper interface {
	// KeepHidden returns the assets the answer applied to: the tenant's
	// archived or retired ones that were seen again.
	KeepHidden(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) ([]shared.ID, error)
}

// SetHiddenKeeper wires the store.
func (s *AssetService) SetHiddenKeeper(k HiddenKeeper) { s.hiddenKeeper = k }

// KeepHiddenResult is what an answer did.
type KeepHiddenResult struct {
	Kept   []shared.ID
	Failed int // malformed, unknown, not in the caller's data scope, or not seen again
}

// KeepAssetsHidden records that these assets stay hidden. Assets outside the
// caller's data scope or organization count as failed, like unknown ids.
func (s *AssetService) KeepAssetsHidden(ctx context.Context, tenantID string, assetIDs []string) (KeepHiddenResult, error) {
	var res KeepHiddenResult
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return res, fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	if s.hiddenKeeper == nil {
		return res, fmt.Errorf("%w: hidden assets are not configured", shared.ErrInternal)
	}
	ids := make([]shared.ID, 0, len(assetIDs))
	asked := make(map[shared.ID]bool, len(assetIDs))
	for _, raw := range assetIDs {
		id, err := shared.IDFromString(raw)
		if err != nil {
			res.Failed++
			continue
		}
		if !asked[id] {
			asked[id] = true
			ids = append(ids, id)
		}
	}
	inScope, err := s.dataScope.FilterForCaller(ctx, tid, ids)
	if err != nil {
		return res, fmt.Errorf("failed to resolve data scope: %w", err)
	}
	mine := make([]shared.ID, 0, len(ids))
	for _, id := range ids {
		if inScope(id) {
			mine = append(mine, id)
		}
	}
	if len(mine) > 0 {
		if res.Kept, err = s.hiddenKeeper.KeepHidden(ctx, tid, mine); err != nil {
			return res, err
		}
	}
	res.Failed += len(ids) - len(res.Kept)
	if len(res.Kept) > 0 && s.scopeKick != nil {
		s.scopeKick(tid)
	}
	return res, nil
}
