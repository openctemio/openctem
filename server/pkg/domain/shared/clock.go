package shared

import "time"

// ClockTolerance is how far ahead of the reader's clock a stored "computed
// at" time may be and still count as now: replicas' clocks differ by a few
// seconds, never by minutes.
const ClockTolerance = 5 * time.Minute

// StampedInFuture reports whether at, a time this server stored as "when it
// was computed", lies beyond now plus ClockTolerance. Such a stamp was
// written while the host clock ran ahead (a virtual machine clock stepped
// forward and back): the stored result is recomputed instead of being shown
// as computed "in 3h", and a refresh schedule built on it is not trusted.
func StampedInFuture(at, now time.Time) bool {
	return !at.IsZero() && at.After(now.Add(ClockTolerance))
}
