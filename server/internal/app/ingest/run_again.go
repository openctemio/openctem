package ingest

// A report the server could not save runs again by itself: 1, 6 and 24 hours
// after it first failed, and once with every new server version. After that it
// waits for a person (docs/specs/failed-report-runs-again.md).

import (
	"context"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// RunAgainAdmit says whether the organization's queue takes one more report
// now (the limits of a new delivery); an error leaves the report for later.
type RunAgainAdmit func(ctx context.Context, tenantID shared.ID) error

// Bounds of the server's own attempts: how often it looks, how many reports
// one read takes, and how many reads one look makes.
const (
	runAgainEvery  = time.Minute
	runAgainBatch  = 20
	runAgainPasses = 5
	// runAgainWindow is the new window of a report that was never committed.
	runAgainWindow = 24 * time.Hour
)

// SetRunAgain lets Housekeep run failed reports again, as server version
// version, for the organizations admit lets in. Unset, only a new delivery by
// the sensor runs one again.
func (p *V2JobProcessor) SetRunAgain(admit RunAgainAdmit, version string) {
	p.runAgainAdmit, p.version = admit, version
}

func (p *V2JobProcessor) failure(reason ingestreport.FailReason) ingestreport.Failure {
	return ingestreport.Failure{Reason: reason, Version: p.version}
}

// runFailedAgain queues the failed reports that are due. The worker then runs
// them through every check of a new delivery (Process). An organization whose
// queue is full, or whose report could not be queued, waits for the next look
// and does not hold up the others.
func (p *V2JobProcessor) runFailedAgain(ctx context.Context) {
	now := p.now()
	if p.runAgainAdmit == nil || (!p.lastRunAgain.IsZero() && now.Sub(p.lastRunAgain) < runAgainEvery) {
		return
	}
	p.lastRunAgain = now
	var wait []shared.ID
	waits := map[shared.ID]bool{}
	for range runAgainPasses {
		due, err := p.reports.DueToRunAgain(ctx, now, p.version, wait, runAgainBatch)
		if err != nil {
			p.logger.Warn("v2: could not list the failed reports to run again", "error", logger.SanitizeError(err))
			return
		}
		for _, f := range due {
			if waits[f.TenantID] {
				continue
			}
			err := p.runAgainAdmit(ctx, f.TenantID)
			queued := false
			if err == nil {
				queued, err = p.reports.RunAgain(ctx, f.ID, ingestreport.Attempt{
					Now: now, ExpiresAt: now.Add(runAgainWindow), Version: p.version, Automatic: true,
				})
			}
			if err != nil || !queued {
				waits[f.TenantID] = true
				wait = append(wait, f.TenantID)
			}
			if err != nil {
				p.logger.Warn("v2: a failed report waits to run again", "report_ref", f.ID.String(),
					"tenant_id", f.TenantID.String(), "error", logger.SanitizeError(err))
			} else if queued {
				p.logger.Info("v2: a failed report runs again", "report_ref", f.ID.String(), "tenant_id", f.TenantID.String())
			}
		}
		if len(due) < runAgainBatch {
			return
		}
	}
}

// asOldReport bounds what a report that failed and runs again says about when
// it saw things: never later than when the server received it.
func asOldReport(report *ctis.Report, receivedAt time.Time) {
	if ts := report.Metadata.GeneratedAt; ts.IsZero() || ts.After(receivedAt) {
		report.Metadata.GeneratedAt = receivedAt
	}
}
