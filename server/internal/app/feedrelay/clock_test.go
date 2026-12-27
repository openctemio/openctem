package feedrelay

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	dom "github.com/openctemio/openctem/server/pkg/domain/feedrelay"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// CorrectFuture has the rule of the Postgres repository.
func (r *memStore) CorrectFuture(_ context.Context, now time.Time) ([]dom.ClockCorrection, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	back := map[string]time.Duration{}
	for _, rd := range r.rounds {
		if shared.StampedInFuture(rd.CreatedAt, now) {
			back[rd.Feed] = max(back[rd.Feed], rd.CreatedAt.Sub(now))
		}
	}
	n := map[string]int{}
	for _, rd := range r.rounds {
		if shared.StampedInFuture(rd.CreatedAt, now) {
			rd.CreatedAt, rd.ExpiresAt = rd.CreatedAt.Add(-back[rd.Feed]), rd.ExpiresAt.Add(-back[rd.Feed])
			n[rd.Feed]++
		}
	}
	var out []dom.ClockCorrection
	for feed, d := range back {
		out = append(out, dom.ClockCorrection{Feed: feed, Rounds: n[feed], Back: d})
	}
	return out, nil
}

// An import recorded while the server clock ran three hours ahead: after the
// clock is set back the next cycle starts after one interval, once, not after
// three hours and not on every pass. The log says what was moved.
func TestReconcileAfterTheClockWasSetBack(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.relayOn(t)
	var logs bytes.Buffer
	f.svc.logger = logger.New(logger.Config{Level: "info", Format: "json", Output: &logs})
	f.now = f.now.Add(3 * time.Hour)
	f.tick(t)
	f.deliver(t, f.relay, f.svc, nil)
	f.feed.plan, f.feed.keep = Plan{Ready: true}, []string{}
	f.tick(t)
	if f.feed.imports != 1 {
		t.Fatalf("imports %d", f.feed.imports)
	}
	before := len(f.store.rounds)

	f.now = f.now.Add(-3 * time.Hour)
	for range 5 {
		f.tick(t)
	}
	if len(f.store.rounds) != before {
		t.Fatalf("%d new rounds inside the interval", len(f.store.rounds)-before)
	}
	f.now = f.now.Add(f.feed.Interval())
	for range 5 {
		f.tick(t)
	}
	if n := len(f.store.rounds) - before; n != 1 {
		t.Fatalf("%d new rounds after one interval, want 1", n)
	}
	if last, _ := f.store.Latest(ctx, dom.FeedVulnFeed); last.Phase != dom.PhaseHead || last.Status != dom.StatusOpen {
		t.Fatalf("next cycle: %+v", last)
	}
	out := logs.String()
	if strings.Count(out, "were moved back") != 1 || !strings.Contains(out, `"feed":"vulnfeed"`) || !strings.Contains(out, `"rounds":2`) || !strings.Contains(out, `"moved_back":"2h59m`) {
		t.Fatalf("log: %s", out)
	}
}

// A round left open by the clock jump expires after its normal time.
func TestOpenRoundExpiresAfterTheClockWasSetBack(t *testing.T) {
	f := newFixture(t)
	f.relayOn(t)
	f.now = f.now.Add(3 * time.Hour)
	f.tick(t)
	f.now = f.now.Add(-3 * time.Hour)
	f.tick(t)
	if len(f.store.rounds) != 1 || f.store.rounds[0].Status != dom.StatusOpen {
		t.Fatalf("rounds %+v", f.store.rounds)
	}
	f.now = f.now.Add(roundTTL + time.Second)
	f.tick(t)
	if f.store.rounds[0].Status != dom.StatusExpired {
		t.Fatalf("still %s after its normal time", f.store.rounds[0].Status)
	}
}
