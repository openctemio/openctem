package ingest

import (
	"context"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// severalToolsRepo is implemented by the postgres finding repository: which
// findings another tool still sees, and the mark on the records of a tool
// that no longer does (docs/specs/closing-with-several-tools.md).
type severalToolsRepo interface {
	KeepWhatOtherToolsSee(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID, mark bool) ([]shared.ID, error)
	MarkToolStopped(ctx context.Context, tenantID shared.ID, tool string, ids []shared.ID) error
}

// WithoutWhatOtherToolsSee returns, of the findings a run of tool proved it
// no longer sees, those no other tool sees: only they may close. The others
// stay open, and with mark the tool's records of them become not seen. A run
// that is held for review, or a dry run, passes mark false. When the lookup
// fails nothing may close: ok is false.
func WithoutWhatOtherToolsSee(ctx context.Context, repo any, log *logger.Logger, tenantID shared.ID, tool string, ids []shared.ID, mark bool) (rest []shared.ID, ok bool) {
	r, has := repo.(severalToolsRepo)
	if !has || len(ids) == 0 {
		return ids, true
	}
	kept, err := r.KeepWhatOtherToolsSee(ctx, tenantID, tool, ids, mark)
	if err != nil {
		log.Warn("closing: could not look for other tools that see the findings; nothing closes", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		return nil, false
	}
	if len(kept) == 0 {
		return ids, true
	}
	log.Info("closing: findings stay open, another tool still sees them", "tenant_id", tenantID.String(),
		"tool_name", sanitizeIngestLogField(tool), "count", len(kept))
	return slices.DeleteFunc(slices.Clone(ids), func(id shared.ID) bool { return slices.Contains(kept, id) }), true
}

// MarkToolStopped marks the tool's records of the findings its run closed.
// Best effort: a record left unmarked only keeps a finding open longer, when
// another tool reports it again.
func MarkToolStopped(ctx context.Context, repo any, log *logger.Logger, tenantID shared.ID, tool string, closed []shared.ID) {
	r, has := repo.(severalToolsRepo)
	if !has || len(closed) == 0 {
		return
	}
	if err := r.MarkToolStopped(ctx, tenantID, tool, closed); err != nil {
		log.Warn("closing: could not mark the tool's records not seen", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}
