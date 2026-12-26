package server

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/leakedsecretpolicy"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// leakedClearFieldsCountLimit bounds the count at start. It runs beside the
// start, and a very large register must not keep a connection busy for it.
const leakedClearFieldsCountLimit = 10 * time.Second

// logLeakedClearFields says how many leaked accounts hold extra fields that an
// older version stored readable. It only counts: an administrator encrypts
// them. A count that is not done within limit is given up with a warning.
func logLeakedClearFields(ctx context.Context, count func(context.Context) (leakedsecretpolicy.ClearFields, error), limit time.Duration, log *logger.Logger) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	n, err := count(ctx)
	switch {
	case err != nil:
		log.Warn("leaked accounts with fields in clear text could not be counted; see the console: System > Leaked credentials",
			"error", err)
	case n.Accounts > 0:
		log.Warn("leaked accounts hold extra fields in clear text; encrypt them in the console: System > Leaked credentials",
			"accounts", n.Accounts, "organizations", n.Organizations)
	}
}
