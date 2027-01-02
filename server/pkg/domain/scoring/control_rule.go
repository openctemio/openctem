package scoring

import "context"

// SourceControlRule is the scoring change recorded when an organization's
// compensating controls stop lowering finding priority
// (docs/specs/compensating-controls-and-priority.md).
const SourceControlRule = "control_rule"

type controlRuleKey struct{}

// WithControlRule marks a recompute caused by SourceControlRule: only the
// change's one summary is sent, and a finding without a deadline gets one
// counted from now, so nothing becomes overdue at once.
func WithControlRule(ctx context.Context) context.Context {
	return context.WithValue(ctx, controlRuleKey{}, true)
}

// ControlRuleFrom reports whether WithControlRule marked ctx.
func ControlRuleFrom(ctx context.Context) bool {
	v, _ := ctx.Value(controlRuleKey{}).(bool)
	return v
}
