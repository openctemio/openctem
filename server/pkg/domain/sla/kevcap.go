package sla

import (
	"context"
	"time"
)

// KEVCapSource reads the known exploited (CISA KEV) deadline cap, in days, of
// the policy that governs an asset's findings.
type KEVCapSource interface {
	KEVCapDays(ctx context.Context, tenantID, assetID string) (int, error)
}

// CapKEVDeadline shortens the deadline of a known exploited finding to at most
// cap days after from, and reports whether the cap decided it. calc gives the
// cap when it is a KEVCapSource, else the platform default applies; a cap of
// 0, a read failure or a finding without a deadline leave deadline as it is.
func CapKEVDeadline(ctx context.Context, calc any, tenantID, assetID string, from, deadline time.Time) (time.Time, bool) {
	if deadline.IsZero() {
		return deadline, false
	}
	days := DefaultKEVCapDays
	if src, ok := calc.(KEVCapSource); ok {
		d, err := src.KEVCapDays(ctx, tenantID, assetID)
		if err != nil {
			return deadline, false
		}
		days = d
	}
	if days <= 0 {
		return deadline, false
	}
	if c := from.Add(time.Duration(days) * 24 * time.Hour); c.Before(deadline) {
		return c, true
	}
	return deadline, false
}
