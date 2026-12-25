package postgres

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// growingStatsTimeout bounds one refresh. A table over 32 MB gets a small
// sample first, so a refresh takes a fraction of it. One that takes longer is
// given up; a later batch or autovacuum does it.
const growingStatsTimeout = 3 * time.Second

// growingStatsEvery is how many new findings are stored between two looks at
// the statistics: a small report costs no statement of its own, and many small
// ones in a row still get there.
const growingStatsEvery = 250

// dueForGrowingStats counts created new findings and answers whether it is
// time to look at the statistics. One caller gets the yes.
func (r *FindingRepository) dueForGrowingStats(created int) bool {
	if created == 0 || r.storedSinceStats.Add(int64(created)) < growingStatsEvery {
		return false
	}
	return r.storedSinceStats.Swap(0) >= growingStatsEvery
}

// growingStatsNoRight logs once per process that the refresh cannot work.
var growingStatsNoRight sync.Once

// refreshGrowingStats refreshes the statistics of the import tables when they
// have grown fast while small or are recorded as empty (migrations
// refresh_growing_table_stats and growing_stats_recorded_as_empty,
// docs/architecture/database-notes.md "Statistics during an import"). It runs
// after a batch is stored, in a transaction of its own, and never fails the
// import: the statistics only make it fast.
func (r *FindingRepository) refreshGrowingStats(ctx context.Context) {
	outcome, err := r.growingStats(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		slog.WarnContext(ctx, "import: statistics of growing tables not refreshed", "error", err)
	case outcome == "in_transaction":
		slog.ErrorContext(ctx, "import: refresh_growing_table_stats() was called inside a transaction that has written; nothing refreshed")
	case outcome == "no_right":
		growingStatsNoRight.Do(func() {
			slog.WarnContext(ctx, "import: the owner of refresh_growing_table_stats() may not analyze findings; a first large import is slow until autovacuum has run. Run the migrations as the owner of the tables (docs/deployment/database-roles.md)")
		})
	}
}

func (r *FindingRepository) growingStats(ctx context.Context) (string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := setLocalStatementTimeout(ctx, tx, growingStatsTimeout); err != nil {
		return "", err
	}
	var outcome string
	if err := tx.QueryRowContext(ctx, `SELECT refresh_growing_table_stats()`).Scan(&outcome); err != nil {
		return "", fmt.Errorf("refresh growing table statistics: %w", err)
	}
	return outcome, tx.Commit()
}
