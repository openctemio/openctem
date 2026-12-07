package scanwindow

import (
	"testing"
	"time"
)

func TestOverrideBody(t *testing.T) {
	got := overrideBody("every scan window policy", time.Date(2027, 1, 6, 14, 0, 0, 0, time.UTC), "incident")
	if got != "every scan window policy is suspended until 6 Jan 2027 14:00 UTC. Reason: incident. Bug-bounty program windows still apply." {
		t.Errorf("%q", got)
	}
}
