package handler

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// OutOfScopeReasons is how many of a list's rows each reason hides, by
// reason (not_ours, retired, do_not_scan, archived; a reason that hides none
// is left out). Present with out_of_scope=only, for the rows the caller may
// read. The rows of an asset whose state is just changing may be missing.
type OutOfScopeReasons map[string]int64

// outOfScopeReasons is an aid beside the list: when the count fails, the
// list still answers without it (logged).
func outOfScopeReasons(ctx context.Context, log *logger.Logger, count func(context.Context) (map[scope.OutOfScopeKind]int64, error)) OutOfScopeReasons {
	counts, err := count(ctx)
	if err != nil {
		log.Warn("out-of-scope reasons not counted; list answered without them", "error", logger.SanitizeError(err))
		return nil
	}
	out := make(OutOfScopeReasons, len(counts))
	for k, n := range counts {
		out[string(k)] = n
	}
	return out
}

// addOutOfScopeKinds says on each row why its asset is out of scope. A list
// that leaves those assets out has none to say it on.
func (h *AssetHandler) addOutOfScopeKinds(ctx context.Context, tenantID string, spec *filterspec.Spec, out []*AssetResponse) {
	if len(out) == 0 || !assetlist.ListsOutOfScope(spec) {
		return
	}
	ids := make([]string, len(out))
	for i, a := range out {
		ids[i] = a.ID
	}
	infos, err := h.service.GetAssetDisplayInfo(ctx, tenantID, ids)
	if err != nil {
		h.logger.Warn("out-of-scope reasons not read", "error", logger.SanitizeError(err))
		return
	}
	for _, a := range out {
		a.OutOfScopeKind = infos[a.ID].OutOfScopeKind
	}
}
