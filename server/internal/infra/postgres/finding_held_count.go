package postgres

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// findingHeldCountSQL counts the held findings a compiled WHERE selects. It is
// never capped: the partial index of held findings keeps it small.
func findingHeldCountSQL(where string) string {
	return "SELECT COUNT(*) FROM findings WHERE " + where + " AND " +
		vulnerability.HeldNowSQL("findings.verification_state", "findings.status")
}

// CountHeldWhere says how many of the findings a list query selects are held
// for a check (docs/architecture/held-findings.md).
func (r *FindingRepository) CountHeldWhere(ctx context.Context, w *filterspec.Where) (int64, error) {
	if err := checkFindingWhere(w); err != nil {
		return 0, err
	}
	tx, err := r.beginFindingRead(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int64
	if err := tx.QueryRowContext(ctx, findingHeldCountSQL(w.SQL), w.Args...).Scan(&n); err != nil {
		return 0, findingTimeout(ctx, err)
	}
	return n, tx.Commit()
}
