package handler

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// OutOfScopeReasons is how many of a list's rows each reason hides, by
// reason (not_ours, retired, archived; one that hides none is left out). Present with out_of_scope=only, for the rows the caller may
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
