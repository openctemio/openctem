package asset

import (
	"context"
	"errors"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// BatchReader reads many assets of one tenant at once. It is GetByID for many
// ids: keyed by the id asked for, an id of an asset merged into another gives
// the surviving asset, a deleted asset or an asset of another tenant is not
// returned. The postgres asset repository implements it.
type BatchReader interface {
	GetByIDsFollowingMerges(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*Asset, error)
}

// SingleReader is the one-asset read every asset repository has.
type SingleReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*Asset, error)
}

// MaxBatchRead is the most ids one batch query names: each row is a whole
// asset with its properties, so a longer list is read in parts.
const MaxBatchRead = 1000

// LoadByIDs loads the given assets of one tenant, keyed by the id asked for,
// with one query per MaxBatchRead ids instead of one per asset. Ids that do
// not exist in the tenant are absent from the map. A repository without
// BatchReader is read one asset at a time with the same result.
func LoadByIDs(ctx context.Context, repo SingleReader, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*Asset, error) {
	out := make(map[shared.ID]*Asset, len(ids))
	if repo == nil || len(ids) == 0 {
		return out, nil
	}
	distinct := make([]shared.ID, 0, len(ids))
	seen := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		if id.IsZero() || seen[id] {
			continue
		}
		seen[id] = true
		distinct = append(distinct, id)
	}
	if batch, ok := repo.(BatchReader); ok {
		for part := range slices.Chunk(distinct, MaxBatchRead) {
			found, err := batch.GetByIDsFollowingMerges(ctx, tenantID, part)
			if err != nil {
				return nil, err
			}
			for id, a := range found {
				if a != nil {
					out[id] = a
				}
			}
		}
		return out, nil
	}
	for _, id := range distinct {
		a, err := repo.GetByID(ctx, tenantID, id)
		if err != nil {
			if errors.Is(err, shared.ErrNotFound) {
				continue
			}
			return nil, err
		}
		if a != nil {
			out[id] = a
		}
	}
	return out, nil
}
