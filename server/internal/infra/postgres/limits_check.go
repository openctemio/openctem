package postgres

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// limitChecks is embedded by the repositories whose inserts count against an
// organization's limit (docs/architecture/limits.md). The check sits at the
// insert so every path that adds a member, an invitation, an asset, a
// sensor, an API key, a CI trust or a finding passes it. Nil: no limits.
//
// The check reads usage before the insert, outside its transaction: two
// concurrent additions can each pass at limit-1. The limit is a capacity
// cap, not a security boundary, so that overshoot by the concurrency is
// accepted.
type limitChecks struct {
	limits limits.Checker
}

// SetLimits makes the repository's inserts pass the organization's limits.
func (p *limitChecks) SetLimits(c limits.Checker) { p.limits = c }

func (p *limitChecks) checkLimit(ctx context.Context, tenantID shared.ID, key limits.Key, delta int) error {
	if p.limits == nil || delta <= 0 {
		return nil
	}
	return p.limits.Check(ctx, tenantID, key, delta)
}

// limitOr returns the organization's value of key, or def when none is set
// (or no checker that reads values is wired). A read error is returned:
// callers refuse.
func (p *limitChecks) limitOr(ctx context.Context, tenantID shared.ID, key limits.Key, def int) (int, error) {
	r, ok := p.limits.(interface {
		Limit(ctx context.Context, tenantID shared.ID, key limits.Key) (int, error)
	})
	if !ok {
		return def, nil
	}
	v, err := r.Limit(ctx, tenantID, key)
	if err != nil {
		return 0, &limits.ErrLimitReached{Key: key, Unavailable: true}
	}
	if v == limits.Unlimited {
		return def, nil
	}
	return v, nil
}

// headroom returns how many more of key may be added: limits.Unlimited when
// no limit applies (or no checker is wired).
func (p *limitChecks) headroom(ctx context.Context, tenantID shared.ID, key limits.Key) (int, error) {
	if p.limits == nil {
		return limits.Unlimited, nil
	}
	return p.limits.Headroom(ctx, tenantID, key)
}

func (p *limitChecks) recordRefusals(key limits.Key, n int) {
	if p.limits != nil {
		p.limits.RecordRefusals(key, n)
	}
}
