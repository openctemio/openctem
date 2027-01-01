package routes

import "github.com/openctemio/openctem/server/internal/infra/http/middleware"

// Slots of one organization. Its figures and its lists wait separately.
const (
	heavyReadSlots = 4
	listReadSlots  = 4
)

// readSlots caps the guarded reads of all organizations together, and
// figureSlots the figures among them, so that lists always find a slot and
// the rest of the product always finds a database connection. setReadSlots
// sizes both.
var (
	readSlots   = &middleware.ServerSlots{} //nolint:gochecknoglobals // one per process, as the connection pool
	figureSlots = &middleware.ServerSlots{} //nolint:gochecknoglobals // one per process, as the connection pool
)

// heavyReads caps, per tenant, the tenant-wide aggregate reads (dashboard
// metrics, finding and asset stats, attack-surface graphs) running at once.
// Each scans a tenant's findings or assets; without a cap, one tenant's burst
// of dashboard loads took every database connection. Extra requests wait.
var heavyReads = middleware.NewTenantWaitLimiter(heavyReadSlots, figureSlots, readSlots) //nolint:gochecknoglobals // one limiter shared by every heavy route

// listReads caps the findings list the same way, on its own: a page of the
// list takes milliseconds and must not wait behind figures that take seconds.
var listReads = middleware.NewTenantWaitLimiter(listReadSlots, readSlots) //nolint:gochecknoglobals // one limiter per process

// setReadSlots sizes the slots of this server from its connection pool: 60 %
// of the connections for guarded reads, at most half of those for figures. A
// pool without a limit (0) needs none.
func setReadSlots(maxOpenConns int) {
	if maxOpenConns <= 0 {
		readSlots.SetSize(0)
		figureSlots.SetSize(0)
		return
	}
	all := max(1, maxOpenConns*60/100)
	readSlots.SetSize(all)
	figureSlots.SetSize(max(1, all/2))
}
