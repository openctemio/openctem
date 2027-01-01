package finding

import (
	"context"
	"sync"

	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	participationdom "github.com/openctemio/openctem/server/pkg/domain/participation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type statusNoticesKey struct{}

// gatheredNotices holds the moves, assignments and severity requests of one
// list, made one by one, until each person can be told once about all of them.
type gatheredNotices struct {
	mu       sync.Mutex
	service  *VulnerabilityService
	actorID  string
	changes  []statusChange
	assigned []*vulnerability.Finding // each with its new assignee
	asks     []severityAsk
}

func gatheredFrom(ctx context.Context) *gatheredNotices {
	g, _ := ctx.Value(statusNoticesKey{}).(*gatheredNotices)
	return g
}

func (g *gatheredNotices) add(s *VulnerabilityService, actorID string, changes []statusChange) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.service, g.actorID = s, actorID
	g.changes = append(g.changes, changes...)
}

func (g *gatheredNotices) addAssigned(s *VulnerabilityService, actorID string, assigned []*vulnerability.Finding) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.service, g.actorID = s, actorID
	g.assigned = append(g.assigned, assigned...)
}

func (g *gatheredNotices) addSeverityAsk(s *VulnerabilityService, a severityAsk) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.service = s
	g.asks = append(g.asks, a)
}

// GatherStatusNotices holds back the notices of the status moves, the
// assignments and the severity requests made with the returned context. send then tells each person
// once about everything; the audit, the timeline and every other effect are
// not held back. All of it must be one person's, in one organization. A list
// inside a list is told with the outer one.
func GatherStatusNotices(ctx context.Context) (context.Context, func()) {
	if gatheredFrom(ctx) != nil {
		return ctx, func() {}
	}
	g := &gatheredNotices{}
	ctx = context.WithValue(ctx, statusNoticesKey{}, g)
	return ctx, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.service != nil {
			// What was done is told, also when the caller has gone.
			// Not with ctx itself: a notice would be held back again.
			told := context.WithValue(context.WithoutCancel(ctx), statusNoticesKey{}, (*gatheredNotices)(nil))
			g.service.tellSeverityAsks(told, g.asks)
			g.service.tellGathered(told, g)
		}
		g.changes, g.assigned, g.asks = nil, nil, nil
	}
}

// tellGathered sends the notices of one list. Somebody who was given findings
// hears that, with the number of their other findings that moved; everybody
// else hears about the moves.
func (s *VulnerabilityService) tellGathered(ctx context.Context, g *gatheredNotices) {
	if len(g.assigned) == 0 && len(g.changes) == 0 {
		return
	}
	if len(g.assigned) == 1 && len(g.changes) == 0 {
		s.notifyFinding(ctx, g.assigned[0], assignedEvent(g.assigned[0], g.actorID, workmail.KindAssigned))
		return
	}
	given := map[shared.ID][]*vulnerability.Finding{}
	var order []shared.ID
	actor := person(g.actorID)
	for _, f := range g.assigned {
		to := f.AssignedTo()
		if to == nil {
			continue
		}
		s.autoWatchFinding(ctx, f.TenantID(), f.ID(), to, participationdom.ReasonAssigned)
		if actor != nil && *actor == *to {
			continue
		}
		if given[*to] == nil {
			order = append(order, *to)
		}
		given[*to] = append(given[*to], f)
		s.mailAbout(ctx, f.TenantID(), workmail.KindAssigned, notification.TypeFindingAssigned, f.Severity(), *to, actor, f.ID())
	}
	digests, movedOrder := s.statusDigests(ctx, g.actorID, g.changes)
	for _, to := range order {
		first := s.firstReadable(ctx, to, given[to])
		if first == nil {
			continue
		}
		moved := 0
		if d := digests[to]; d != nil {
			theirs := make(map[shared.ID]bool, len(given[to]))
			for _, f := range given[to] {
				theirs[f.ID()] = true
			}
			for _, f := range d.findings {
				if !theirs[f.ID()] {
					moved++
				}
			}
			delete(digests, to)
		}
		if len(given[to]) == 1 && moved == 0 {
			ev := assignedEvent(first, g.actorID, "")
			s.notifyAssignee(ctx, first, ev.actorID, ev.typ, ev.title, ev.body, ev.message)
			continue
		}
		s.tellAssignedMany(ctx, to, actor, assignedAct{
			first: first, highest: highestSeverity(given[to]), count: len(given[to]), moved: moved,
		})
	}
	s.sendStatusDigests(ctx, actor, digests, movedOrder)
}

// firstReadable is the finding a notice about several names: the first one
// the person may read. Nil when none of the first few is, and then the person
// is not told.
func (s *VulnerabilityService) firstReadable(ctx context.Context, to shared.ID, findings []*vulnerability.Finding) *vulnerability.Finding {
	for _, f := range findings[:min(len(findings), 20)] {
		ok, err := s.userMayReadFinding(ctx, f, to)
		if err != nil {
			s.logger.Warn("assigned notice: read access", "error", logger.SanitizeError(err))
			return nil
		}
		if ok {
			return f
		}
	}
	return nil
}

// AfterAssigned tells the new assignees of findings a write gave them, once
// each, and makes them watchers.
func (s *VulnerabilityService) AfterAssigned(ctx context.Context, actorID string, assigned []*vulnerability.Finding) {
	if len(assigned) == 0 {
		return
	}
	ctx, send := GatherStatusNotices(ctx)
	defer send()
	gatheredFrom(ctx).addAssigned(s, actorID, assigned)
}
