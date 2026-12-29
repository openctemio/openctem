package dashboardfact

import (
	"testing"
	"time"
)

func TestSnapshotDueSince(t *testing.T) {
	east := time.FixedZone("UTC+7", 7*3600)
	day := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		at, want time.Time
	}{
		{"start of the day", day, day},
		{"during the day", day.Add(15 * time.Hour), day},
		{"just before the last hour", day.Add(23*time.Hour - time.Second), day},
		{"last hour", day.Add(23 * time.Hour), day.Add(23 * time.Hour)},
		{"last second", day.Add(24*time.Hour - time.Second), day.Add(23 * time.Hour)},
		{"next day", day.Add(24 * time.Hour), day.Add(24 * time.Hour)},
		{"another zone, already the next day there", time.Date(2027, 1, 1, 5, 0, 0, 0, east), day},
	} {
		if got := SnapshotDueSince(tc.at); !got.Equal(tc.want) {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
