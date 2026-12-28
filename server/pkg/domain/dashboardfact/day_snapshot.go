package dashboardfact

import "time"

// The daily snapshot of the open findings (dash_open_day,
// docs/architecture/dashboards.md, "Daily snapshot").

// closingWindow is the end of the UTC day in which its last snapshot is taken.
const closingWindow = time.Hour

// SnapshotDueSince says how recent an organization's snapshot has to be at at:
// taken today (UTC) or, in the last hour of the day, in that hour. So each day
// has a row from the first run of the day, in case the platform is down later,
// and ends with the figures of its close.
func SnapshotDueSince(at time.Time) time.Time {
	day := at.UTC().Truncate(24 * time.Hour)
	if closing := day.Add(24*time.Hour - closingWindow); !at.Before(closing) {
		return closing
	}
	return day
}
