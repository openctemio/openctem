package scope

// What stays waiting when an organization leaves Strict. The settle run
// (legacy_pending.go) puts what waited for approval into effect, except an
// exclusion that would close critical, P0 or known exploited findings: nobody
// would have seen that number. It waits until a person confirms it
// (critical_closures.go). A count that fails counts as critical.

import (
	"context"
	"time"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// countLimit bounds counting the critical findings of what waits: each query,
// and all of them for one organization.
type countLimit struct{ each, total time.Duration }

var (
	settleCriticalCount = countLimit{each: 10 * time.Second, total: 3 * time.Minute}
	// The person who leaves Strict waits for this one.
	leaveCriticalCount = countLimit{each: 3 * time.Second, total: 6 * time.Second}
)

// closesCritical answers which of the rows that would take effect close
// critical findings, over the whole organization: no person asks.
func (s *Service) closesCritical(ctx context.Context, tid shared.ID, rows []*scopedom.Exclusion, access []requesterAccess, each time.Duration) []int {
	var ask []int
	for i, e := range rows {
		if !access[i].waits && closesOnceInEffect(e) {
			ask = append(ask, i)
		}
	}
	return s.criticalAmong(ctx, tid, rows, ask, each)
}

// criticalAmong halves a list that cannot be counted, so that one entry that
// takes too long does not hold back the others.
func (s *Service) criticalAmong(ctx context.Context, tid shared.ID, rows []*scopedom.Exclusion, ask []int, each time.Duration) []int {
	if len(ask) == 0 {
		return nil
	}
	if s.exclusionMatches == nil || ctx.Err() != nil {
		return ask
	}
	items := make([]BulkExclusionItem, len(ask))
	for k, i := range ask {
		items[k] = BulkExclusionItem{ExclusionType: string(rows[i].ExclusionType()), Pattern: rows[i].Pattern()}
	}
	one, cancel := context.WithTimeout(ctx, each)
	matches, err := s.exclusionMatches.ExclusionMatches(one, tid, nil, items)
	cancel()
	if err != nil || len(matches) != len(ask) {
		if len(ask) == 1 || ctx.Err() != nil {
			s.logger.Warn("scope pending settle: critical findings not counted, the exclusions stay waiting",
				"tenant_id", tid.String(), "count", len(ask), "error", logger.SanitizeError(err))
			return ask
		}
		half := len(ask) / 2
		return append(s.criticalAmong(ctx, tid, rows, ask[:half], each), s.criticalAmong(ctx, tid, rows, ask[half:], each)...)
	}
	var out []int
	for k, i := range ask {
		if matches[k].CriticalFindings > 0 {
			out = append(out, i)
		}
	}
	return out
}

// LeftStrict answers how many exclusions stay waiting now that the
// organization needs no approvals for scope changes, and tells the people who
// can confirm them, once for all.
func (s *Service) LeftStrict(ctx context.Context, tenantID shared.ID) (int, error) {
	_, held, err := s.leftoverExclusions(ctx, tenantID, requesterScopes{}, leaveCriticalCount)
	if err != nil || len(held) == 0 {
		return 0, err
	}
	// They stay waiting, also when the caller has left meanwhile.
	telling, cancel := context.WithTimeout(context.WithoutCancel(ctx), waitingNoticesTimeout)
	defer cancel()
	s.tellExclusions(WithRequestPeople(telling), held, unconfirmedNotice)
	return len(held), nil
}

func unconfirmedNotice(es []*scopedom.Exclusion) waitingNotice {
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Pattern()
	}
	list := firstNames(names)
	return waitingNotice{notifymsg.Counted(len(es), "scope exclusion", "scope exclusions") + " to confirm",
		"Approvals are off now, but these may close critical, P0 or known exploited findings: " + list + ".",
		notificationdom.Msg("scope.exclusions_to_confirm", "count", len(es), "patterns", list)}
}
