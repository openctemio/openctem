package handler

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/exploration"
)

// A retried lead keeps its block reason while it is open; the API says a lead
// is blocked only while it is.
func TestToLeadResponseShowsTheBlockReasonOnlyWhileBlocked(t *testing.T) {
	l := &exploration.Lead{State: exploration.StateBlocked, BlockedReason: "sensor_offline"}
	if got := toLeadResponse(l).BlockedReason; got != "sensor_offline" {
		t.Errorf("blocked lead: reason %q", got)
	}
	l.State = exploration.StateOpen
	if got := toLeadResponse(l).BlockedReason; got != "" {
		t.Errorf("open lead: reason %q, want none", got)
	}
}
