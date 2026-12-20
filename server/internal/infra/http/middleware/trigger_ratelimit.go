package middleware

// Rate limits for the routes that start scans: a scan's trigger, a quick
// scan and its preview, an emergency run, an asset's scan and the attack
// surface discovery runs. The scope check (a dry run of the same gate) has
// a budget of its own.
//
// Each kind has two budgets, both counted in the store every API replica
// shares (the auth rate-limit store, Redis in production), so N replicas do
// not give N times the budget:
//
//   - per member (the signed-in user or API key's user): one member cannot
//     use up the whole organization's budget;
//   - per organization: the backstop across all its members.
//
// The member budget runs first, so a member over its own budget does not
// spend the organization's. When the store errors, each bucket falls back to
// the replica's in-memory limiter (still limited, per replica).

import (
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// TriggerRateLimitConfig sets the trigger budgets, per minute. Zero takes
// the default.
type TriggerRateLimitConfig struct {
	// ScanTriggersPerMin bounds scan starts per organization (a scan's
	// trigger, an emergency run, an asset's scan, a discovery run).
	// Default: 20.
	ScanTriggersPerMin int
	// ScanTriggersPerUserPerMin bounds them per member. Default: 10.
	ScanTriggersPerUserPerMin int
	// QuickScanTriggersPerMin bounds quick scans per organization.
	// Default: 10.
	QuickScanTriggersPerMin int
	// QuickScanTriggersPerUserPerMin bounds them per member. Default: 5.
	QuickScanTriggersPerUserPerMin int
	// QuickScanPreviewsPerMin bounds quick scan previews per organization
	// (a preview reads the inventory but starts nothing). Default: 60.
	QuickScanPreviewsPerMin int
	// QuickScanPreviewsPerUserPerMin bounds them per member. Default: 30.
	QuickScanPreviewsPerUserPerMin int
	// ScopeChecksPerMin bounds scope checks (POST /scope/check, a dry run
	// of the scan gate over up to 200 targets) per organization.
	// Default: 120.
	ScopeChecksPerMin int
	// ScopeChecksPerUserPerMin bounds them per member. Default: 30.
	ScopeChecksPerUserPerMin int
	// CleanupInterval of the in-memory fallback buckets. Default: 1 minute.
	CleanupInterval time.Duration
}

// DefaultTriggerRateLimitConfig returns the default trigger budgets.
func DefaultTriggerRateLimitConfig() TriggerRateLimitConfig {
	return TriggerRateLimitConfig{
		ScanTriggersPerMin:             20,
		ScanTriggersPerUserPerMin:      10,
		QuickScanTriggersPerMin:        10,
		QuickScanTriggersPerUserPerMin: 5,
		QuickScanPreviewsPerMin:        60,
		QuickScanPreviewsPerUserPerMin: 30,
		ScopeChecksPerMin:              120,
		ScopeChecksPerUserPerMin:       30,
		CleanupInterval:                time.Minute,
	}
}

func (c TriggerRateLimitConfig) withDefaults() TriggerRateLimitConfig {
	d := DefaultTriggerRateLimitConfig()
	pick := func(v, def int) int {
		if v <= 0 {
			return def
		}
		return v
	}
	c.ScanTriggersPerMin = pick(c.ScanTriggersPerMin, d.ScanTriggersPerMin)
	c.ScanTriggersPerUserPerMin = pick(c.ScanTriggersPerUserPerMin, d.ScanTriggersPerUserPerMin)
	c.QuickScanTriggersPerMin = pick(c.QuickScanTriggersPerMin, d.QuickScanTriggersPerMin)
	c.QuickScanTriggersPerUserPerMin = pick(c.QuickScanTriggersPerUserPerMin, d.QuickScanTriggersPerUserPerMin)
	c.QuickScanPreviewsPerMin = pick(c.QuickScanPreviewsPerMin, d.QuickScanPreviewsPerMin)
	c.QuickScanPreviewsPerUserPerMin = pick(c.QuickScanPreviewsPerUserPerMin, d.QuickScanPreviewsPerUserPerMin)
	c.ScopeChecksPerMin = pick(c.ScopeChecksPerMin, d.ScopeChecksPerMin)
	c.ScopeChecksPerUserPerMin = pick(c.ScopeChecksPerUserPerMin, d.ScopeChecksPerUserPerMin)
	if c.CleanupInterval <= 0 {
		c.CleanupInterval = d.CleanupInterval
	}
	return c
}

// triggerBudget is one kind's pair of buckets.
type triggerBudget struct {
	perUser   *authBucket
	perTenant *authBucket
}

func newTriggerBudget(name string, perTenant, perUser int, cleanup time.Duration, backend AuthRateLimitBackend, log *logger.Logger) triggerBudget {
	return triggerBudget{
		perUser:   newAuthBucket("trigger:"+name+":user", perUser, cleanup, backend, log),
		perTenant: newAuthBucket("trigger:"+name+":tenant", perTenant, cleanup, backend, log),
	}
}

func (b triggerBudget) middleware() func(http.Handler) http.Handler {
	perUser := b.perUser.middleware(triggerUserKey)
	perTenant := b.perTenant.middleware(TenantKeyFunc)
	return func(next http.Handler) http.Handler {
		return perUser(perTenant(next))
	}
}

func (b triggerBudget) stop() {
	b.perUser.local.Stop()
	b.perTenant.local.Stop()
}

// triggerUserKey keys a member's budget by organization and user, so one
// person's starts in one organization do not count against another.
func triggerUserKey(r *http.Request) string {
	user := UserKeyFunc(r)
	if tid := GetTenantID(r.Context()); tid != "" {
		return "tenant:" + tid + ":" + user
	}
	return user
}

// TriggerRateLimiter limits the scan-starting routes per member and per
// organization.
type TriggerRateLimiter struct {
	scan       triggerBudget
	quick      triggerBudget
	preview    triggerBudget
	scopeCheck triggerBudget
}

// NewTriggerRateLimiter builds the limiter with in-memory budgets only (per
// replica); use NewSharedTriggerRateLimiter in the server.
func NewTriggerRateLimiter(cfg TriggerRateLimitConfig, log *logger.Logger) *TriggerRateLimiter {
	return NewSharedTriggerRateLimiter(cfg, nil, log)
}

// NewSharedTriggerRateLimiter builds the limiter with its budgets in backend
// (shared by every replica). A nil backend keeps them in memory.
func NewSharedTriggerRateLimiter(cfg TriggerRateLimitConfig, backend AuthRateLimitBackend, log *logger.Logger) *TriggerRateLimiter {
	cfg = cfg.withDefaults()
	return &TriggerRateLimiter{
		scan:    newTriggerBudget("scan", cfg.ScanTriggersPerMin, cfg.ScanTriggersPerUserPerMin, cfg.CleanupInterval, backend, log),
		quick:   newTriggerBudget("quick", cfg.QuickScanTriggersPerMin, cfg.QuickScanTriggersPerUserPerMin, cfg.CleanupInterval, backend, log),
		preview: newTriggerBudget("preview", cfg.QuickScanPreviewsPerMin, cfg.QuickScanPreviewsPerUserPerMin, cfg.CleanupInterval, backend, log),
		scopeCheck: newTriggerBudget("scopecheck", cfg.ScopeChecksPerMin, cfg.ScopeChecksPerUserPerMin,
			cfg.CleanupInterval, backend, log),
	}
}

// Stop ends the in-memory buckets' cleanup.
func (t *TriggerRateLimiter) Stop() {
	t.scan.stop()
	t.quick.stop()
	t.preview.stop()
	t.scopeCheck.stop()
}

// ScanMiddleware limits scan starts: a scan's trigger, an emergency run, an
// asset's scan, a discovery run (one shared budget).
func (t *TriggerRateLimiter) ScanMiddleware() func(http.Handler) http.Handler {
	return t.scan.middleware()
}

// QuickScanMiddleware limits quick scans.
func (t *TriggerRateLimiter) QuickScanMiddleware() func(http.Handler) http.Handler {
	return t.quick.middleware()
}

// QuickScanPreviewMiddleware limits quick scan previews, in a budget of
// their own (a burst of previews does not use up the quick scan budget).
func (t *TriggerRateLimiter) QuickScanPreviewMiddleware() func(http.Handler) http.Handler {
	return t.preview.middleware()
}

// ScopeCheckMiddleware limits scope checks (POST /scope/check), in a budget
// of their own: each check runs the scan gate over up to 200 targets.
func (t *TriggerRateLimiter) ScopeCheckMiddleware() func(http.Handler) http.Handler {
	return t.scopeCheck.middleware()
}
