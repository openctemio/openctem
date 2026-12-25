package postgres

import (
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// stampedInFutureSQL is shared.StampedInFuture for a column that says when the
// work of an organization last ran: true when it was stored while the server
// clock ran ahead. Such work is due, or it would wait until the clock reaches
// the stored time. col is a fixed column name.
func stampedInFutureSQL(col string) string {
	return fmt.Sprintf("%s > now() + interval '%d seconds'", col, int64(shared.ClockTolerance.Seconds()))
}
