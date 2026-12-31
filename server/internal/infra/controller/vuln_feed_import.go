package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/feedstatus"
	"github.com/openctemio/openctem/server/internal/app/vulnfeed"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// VulnFeedImportController imports the newest signed vulnerability bundle
// (RFC-066 §5.5) and warns when the corpus goes stale.
type VulnFeedImportController struct {
	importer *vulnfeed.Importer
	events   CorpusEventEmitter
	logger   *logger.Logger
	lastRun  time.Time
}

// CorpusEventEmitter reports the material changes of the corpus after an
// import (*vulnevent.Emitter, docs/rfcs/RFC-117-emerging-threat-alerts.md).
type CorpusEventEmitter interface {
	EmitCorpus(ctx context.Context) (int, error)
	Prune(ctx context.Context) (int64, error)
}

// SSVCEventEmitter is the optional part of the emitter that reports CISA SSVC
// exploitation rises after an import.
type SSVCEventEmitter interface {
	EmitSSVC(ctx context.Context) (int, error)
}

// SetEventEmitter wires the vulnerability event log (nil: no events).
func (c *VulnFeedImportController) SetEventEmitter(e CorpusEventEmitter) { c.events = e }

// NewVulnFeedImportController creates the controller.
func NewVulnFeedImportController(im *vulnfeed.Importer, log *logger.Logger) *VulnFeedImportController {
	return &VulnFeedImportController{importer: im, logger: log}
}

// Name returns the controller name.
func (c *VulnFeedImportController) Name() string { return "vuln-feed-import" }

// feedFirstRetry is how often an import is tried while none ever worked.
const feedFirstRetry = vulnfeed.FirstRetry

// Interval: the controller wakes every feedFirstRetry and imports when
// importDue says so: every 20 minutes, and at once while nothing was ever
// imported. A bundle is published every hour; a run with nothing newer
// fetches only the key set and the pointer, and a platform that applied the
// previous bundle fetches only the delta.
func (c *VulnFeedImportController) Interval() time.Duration { return feedFirstRetry }

// importDue: the interval passed since the last run, or nothing was ever
// imported and the last try was not refused by the checks (a new
// installation, or one waiting for its relay).
func importDue(now, lastRun time.Time, d vulnfeed.Delivery) bool {
	if lastRun.IsZero() || now.Sub(lastRun) >= vulnfeed.RunInterval-feedFirstRetry/2 {
		return true
	}
	return d.Enabled && d.LastSuccess.IsZero() && !feedstatus.Refused(d.Code)
}

// FeedImportTimeout leaves room for a first snapshot (direct or relayed).
const FeedImportTimeout = 45 * time.Minute

// ReconcileTimeout leaves room for a first snapshot.
func (c *VulnFeedImportController) ReconcileTimeout() time.Duration { return FeedImportTimeout }

// Exclusive: one replica imports.
func (c *VulnFeedImportController) Exclusive() bool { return true }

// FeedFailingWarnAfter is how long a feed may go without a successful import
// before every run warns, whatever the reason: bundles are hourly, so six
// hours is several missed ones.
const FeedFailingWarnAfter = 6 * time.Hour

// feedNeedsWarning decides whether the corpus deserves the "stale" warning.
// It looks at the last SUCCESSFUL import, not at whether this run was clean:
// a run that errors must still warn (it once did not, and a feed sat three
// days on an expired pointer). stale is the importer's verdict on the age of
// the newest bundle; lastSuccess is the zero time when none ever worked.
func feedNeedsWarning(stale bool, lastSuccess, now time.Time) bool {
	if stale {
		return true
	}
	return !lastSuccess.IsZero() && now.Sub(lastSuccess) > FeedFailingWarnAfter
}

// Reconcile imports and checks staleness. A failed import is returned, so
// the controller's error counter sees it.
func (c *VulnFeedImportController) Reconcile(ctx context.Context) (int, error) {
	now := time.Now()
	d, derr := c.importer.Delivery(ctx)
	if derr != nil {
		d = vulnfeed.Delivery{}
	}
	if !importDue(now, c.lastRun, d) {
		return 0, nil
	}
	c.lastRun = now
	res, err := c.importer.Run(ctx)
	if err != nil {
		c.logger.Warn("vulnerability bundle not imported", "error", err)
	}
	stale, serr := c.importer.CheckStale(ctx)
	last, lerr := c.importer.LastSuccess(ctx)
	if serr == nil && lerr == nil && feedNeedsWarning(stale, last, time.Now()) {
		c.logger.Warn("vulnerability corpus is stale: no successful import recently",
			"last_success_at", last, "import_failed", err != nil)
	}
	// After the import, in the same run: the emitter reads the records the
	// import wrote (also those of a run that failed half way) by their
	// sync time, and nothing else writes the corpus meanwhile.
	if c.events != nil {
		if _, eerr := c.events.EmitCorpus(ctx); eerr != nil {
			c.logger.Warn("vulnerability events not emitted", "source", "corpus", "error", eerr)
		}
		// The CISA SSVC stream is applied by the import itself; its events are
		// compared after the corpus ones so a CVE the import just added is tracked.
		if se, ok := c.events.(SSVCEventEmitter); ok {
			if _, eerr := se.EmitSSVC(ctx); eerr != nil {
				c.logger.Warn("vulnerability events not emitted", "source", "ssvc", "error", eerr)
			}
		}
		if _, perr := c.events.Prune(ctx); perr != nil {
			c.logger.Warn("vulnerability events not pruned", "error", perr)
		}
	}
	return res.CVEs, err
}
