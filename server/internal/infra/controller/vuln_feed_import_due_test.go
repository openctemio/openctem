package controller

import (
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
)

// While nothing was ever imported the import is retried every two minutes,
// unless the checks refused what was fetched.
func TestImportDue(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	two := now.Add(-2 * time.Minute)
	never := vulnfeed.Delivery{Enabled: true}
	cases := map[string]struct {
		last time.Time
		d    vulnfeed.Delivery
		want bool
	}{
		"first run":       {time.Time{}, vulnfeed.Delivery{}, true},
		"never imported":  {two, never, true},
		"unreachable":     {two, vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeUnreachable}, true},
		"refused":         {two, vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeSignatureInvalid}, false},
		"disabled":        {two, vulnfeed.Delivery{}, false},
		"imported before": {two, vulnfeed.Delivery{Enabled: true, LastSuccess: two}, false},
		"interval passed": {now.Add(-feedstatus.IntervalVulnfeed), vulnfeed.Delivery{Enabled: true, LastSuccess: two}, true},
	}
	// Failing since an hour ago or more: direct mode backs off, the relay
	// folder is still read every two minutes, a changed delivery setting is
	// due at once.
	since := func(ago time.Duration) vulnfeed.Delivery {
		return vulnfeed.Delivery{Enabled: true, Code: feedstatus.CodeUnreachable,
			FailingSince: two.Add(-ago), LastAttempt: two}
	}
	relayed, changed := since(2*time.Hour), since(2*time.Hour)
	relayed.Relay = true
	changed.ChangedAt = now.Add(-time.Minute)
	cases["failing under an hour"] = struct {
		last time.Time
		d    vulnfeed.Delivery
		want bool
	}{two, since(59 * time.Minute), true}
	cases["failing over an hour"] = struct {
		last time.Time
		d    vulnfeed.Delivery
		want bool
	}{two, since(61 * time.Minute), false}
	cases["relay keeps two minutes"] = struct {
		last time.Time
		d    vulnfeed.Delivery
		want bool
	}{two, relayed, true}
	cases["setting changed"] = struct {
		last time.Time
		d    vulnfeed.Delivery
		want bool
	}{two, changed, true}
	cases["setting changed, imported before"] = struct {
		last time.Time
		d    vulnfeed.Delivery
		want bool
	}{two, vulnfeed.Delivery{Enabled: true, LastSuccess: two, ChangedAt: now.Add(-time.Minute)}, true}
	for name, c := range cases {
		if got := importDue(now, c.last, c.d); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
