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
	for name, c := range cases {
		if got := importDue(now, c.last, c.d); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
