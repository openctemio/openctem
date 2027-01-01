package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// openSummaryTimeout bounds one shared read. It runs apart from the request
// that started it, so it needs its own limit, below the database's.
const openSummaryTimeout = 55 * time.Second

// neverFoundDays is the period of the executive summary the card stood on
// before: with nothing open and nothing fixed in it, the figure is "not
// measured", not 0.
const neverFoundDays = 30

// OpenSummaryKeeper keeps an answer under its key for a short time, and reads
// it from the source when it has none or cannot be reached.
type OpenSummaryKeeper interface {
	GetOrSetFallback(ctx context.Context, key string,
		load func(context.Context) (*module.OpenSummary, error)) (*module.OpenSummary, error)
}

// KeepOpenSummaries wires where GetOpenSummary keeps its answers. Without one,
// only reads that run at the same time are shared.
func (r *DashboardRepository) KeepOpenSummaries(k OpenSummaryKeeper) {
	r.openKeeper = k
}

// GetOpenSummary is the open findings block of the executive summary on its
// own, for a page that shows nothing else of it. Readers of one organization
// with one scope share a running read and its kept answer.
func (r *DashboardRepository) GetOpenSummary(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (*module.OpenSummary, error) {
	query, args := openFiguresQuery(ctx, tenantID, scope, nil)
	inScope, scopeArgs := dashboardScope(scope, 2)
	//nolint:gosec // G202: fixed fragments, values bound
	fixed := `SELECT EXISTS (SELECT 1 FROM findings
		WHERE tenant_id = $1 AND NOT branch_only AND NOT asset_out_of_scope` + findingExcl(ctx, "asset_id") + ` AND ` + inScope("asset_id") + `
			AND ` + vulnerability.RemediatedSQL("") + `
			AND resolved_at >= NOW() - INTERVAL '%d days')`
	fixed = fmt.Sprintf(fixed, neverFoundDays)
	fixedArgs := append([]any{tenantID.String()}, scopeArgs...)

	load := func(ctx context.Context) (*module.OpenSummary, error) {
		o, err := r.readOpenFigures(ctx, tenantID, query, args)
		if err != nil {
			return nil, err
		}
		s := &module.OpenSummary{Open: o}
		if o.Work+o.Informational+o.Held == 0 {
			var fixedLately bool
			if err := r.db.QueryRowContext(ctx, fixed, fixedArgs...).Scan(&fixedLately); err != nil {
				return nil, fmt.Errorf("open findings figures: fixed in the period: %w", err)
			}
			s.NeverFound = !fixedLately
		}
		return s, nil
	}

	key := openSummaryKey(tenantID, query, args, fixed, fixedArgs)
	ch := r.openFlight.DoChan(key, func() (any, error) {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), openSummaryTimeout)
		defer cancel()
		if r.openKeeper == nil {
			return load(rctx)
		}
		return r.openKeeper.GetOrSetFallback(rctx, key, load)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*module.OpenSummary), nil
	}
}

// openSummaryKey names an answer by everything it was read with: the statements
// and their values. Whatever narrows what a reader sees is in them, so two
// readers share an answer only when the database would be asked the very same.
func openSummaryKey(tenantID shared.ID, query string, args []any, fixed string, fixedArgs []any) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d\x00%s\x00%v\x00%s\x00%v", vulnerability.OpenRule, query, args, fixed, fixedArgs)
	return tenantID.String() + ":" + hex.EncodeToString(h.Sum(nil))
}
