package asset

// Needs attention's asset counts: every asset reason counted from the same
// params the queue lists the reason with (assetlist.AttentionReasons) and
// compiled by the list's own CompileList as the caller, so each figure is
// the list's total for the same reader and data scope, cap included.

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// AttentionCount is one reason's count; Capped means more than
// asset.CountCap match (the figure stops there, as the list's total does).
type AttentionCount struct {
	Count  int64
	Capped bool
}

// NotSeenLatelyID keys the "Not seen lately" figure in AttentionAssetCounts.
const NotSeenLatelyID = "not_seen_lately"

// AllAssetsID keys the caller's whole inventory in AttentionAssetCounts: with
// none, an empty reason means "nothing to check yet", not "all done".
const AllAssetsID = "assets"

// AttentionAssetCounts counts each asset reason (assetlist.AttentionReasons)
// for the caller, keyed by reason id, in one read transaction.
func (s *AssetService) AttentionAssetCounts(ctx context.Context, c ListCaller, scanned bool) (map[string]AttentionCount, error) {
	counter, ok := s.repo.(assetdom.CapCounter)
	if !ok {
		return nil, ErrListUnavailable
	}
	// The reasons, then the "Not seen lately" health figure (counted the
	// same way, as the inventory filter it opens) and the inventory itself.
	reasons := append(slices.Clone(assetlist.AttentionReasons),
		assetlist.AttentionReason{ID: NotSeenLatelyID, Params: assetlist.NotSeenLatelyParams},
		assetlist.AttentionReason{ID: AllAssetsID})
	wheres := make([]*filterspec.Where, len(reasons))
	for i, r := range reasons {
		q, err := url.ParseQuery(r.Params)
		if err != nil {
			return nil, fmt.Errorf("attention reason %s: %w", r.ID, err)
		}
		spec, err := filterspec.ParseValues(q, assetlist.Fields, filterspec.Options{Unknown: filterspec.UnknownStrict})
		if err != nil {
			return nil, fmt.Errorf("attention reason %s: %w", r.ID, err)
		}
		if wheres[i], err = s.CompileList(ctx, c, spec, scanned); err != nil {
			return nil, err
		}
	}
	counts, err := counter.CountCapped(ctx, wheres)
	if err != nil {
		return nil, err
	}
	out := make(map[string]AttentionCount, len(counts))
	for i, r := range reasons {
		out[r.ID] = AttentionCount{Count: counts[i].Total, Capped: counts[i].Capped}
	}
	return out, nil
}
