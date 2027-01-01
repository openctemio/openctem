package finding

import (
	"context"
	"sync"
)

type statusNoticesKey struct{}

// gatheredNotices holds the moves of one list, made one by one, until each
// person can be told once about all of them.
type gatheredNotices struct {
	mu      sync.Mutex
	service *VulnerabilityService
	actorID string
	changes []statusChange
}

func (g *gatheredNotices) add(s *VulnerabilityService, actorID string, changes []statusChange) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.service, g.actorID = s, actorID
	g.changes = append(g.changes, changes...)
}

// GatherStatusNotices holds back the notices of the status moves made with the
// returned context. send then tells each person once, as for a bulk move; the
// audit, the timeline and every other effect of a move are not held back. All
// moves must be one person's, in one organization.
func GatherStatusNotices(ctx context.Context) (context.Context, func()) {
	g := &gatheredNotices{}
	ctx = context.WithValue(ctx, statusNoticesKey{}, g)
	return ctx, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if len(g.changes) > 0 {
			g.service.notifyStatusBatch(ctx, g.actorID, g.changes)
		}
		g.changes = nil
	}
}
