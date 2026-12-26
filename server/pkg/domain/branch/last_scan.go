package branch

import "time"

// LastScan is the last scan of a branch as it is known when the branch is
// read: its last CI run with a report, its last full code scan or the last
// report that saw a finding on it (docs/specs/repository-page-true-values.md).
// It is never stored on the branch.
type LastScan struct {
	At     time.Time
	Status ScanStatus
}

// SetLastScan attaches the last scan read for the branch. The stored scan
// fields stay as they are, so an update writes back only what was stored.
func (b *Branch) SetLastScan(s *LastScan) { b.lastScan = s }

// CurrentScanStatus is the branch's scan state: the attached last scan's,
// else the stored one.
func (b *Branch) CurrentScanStatus() ScanStatus {
	if b.lastScan != nil {
		return b.lastScan.Status
	}
	return b.scanStatus
}

// CurrentScannedAt is when the branch was last scanned: the attached last
// scan's time, else the stored one.
func (b *Branch) CurrentScannedAt() *time.Time {
	if b.lastScan != nil {
		at := b.lastScan.At
		return &at
	}
	return b.lastScannedAt
}
