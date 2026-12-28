package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/signupevent"
)

// The overview counts break-glass sign-ins by the action the console writes.
func TestAdminOverviewBreakGlassActionMatchesConsole(t *testing.T) {
	if adminOverviewBreakGlassAction != adminconsole.ActionBreakGlassSignIn {
		t.Fatalf("overview counts %q, the console writes %q", adminOverviewBreakGlassAction, adminconsole.ActionBreakGlassSignIn)
	}
}

// The overview counts sign-up bursts by the action the burst alert writes.
func TestAdminOverviewSignupBurstActionMatchesAlert(t *testing.T) {
	if adminOverviewSignupBurstAction != signupevent.ActionBurst {
		t.Fatalf("overview counts %q, the alert writes %q", adminOverviewSignupBurstAction, signupevent.ActionBurst)
	}
}
