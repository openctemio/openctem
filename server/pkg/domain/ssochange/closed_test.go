package ssochange

import (
	"slices"
	"testing"
	"time"
)

// What was closed without a decision is shown for as long as it could have waited,
// unless a newer change of the same connection says more.
func TestRecentlyClosed(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	closed := func(email, target string, ago time.Duration, reason ClosedReason) *Change {
		at := now.Add(-ago)
		return &Change{Kind: KindIdPUpdate, TargetID: target, Status: StatusSuperseded, ClosedReason: reason, DecidedAt: &at, RequestedByEmail: email}
	}
	newestFirst := []*Change{
		{Kind: KindIdPUpdate, TargetID: "again", Status: StatusPending, RequestedByEmail: "newer"},
		closed("proposed again", "again", time.Hour, ClosedTurnedOff),
		closed("off", "a", time.Hour, ClosedTurnedOff),
		closed("removed", "b", DefaultTTL-time.Minute, ClosedRemoved),
		closed("replaced", "c", time.Hour, ""),
		closed("long ago", "d", DefaultTTL+time.Minute, ClosedTurnedOff),
	}
	var got []string
	for _, c := range RecentlyClosed(newestFirst, now) {
		got = append(got, c.RequestedByEmail)
	}
	if want := []string{"off", "removed"}; !slices.Equal(got, want) {
		t.Errorf("shown %v, want %v", got, want)
	}
}
