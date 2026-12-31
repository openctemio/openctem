package ingest

// A report whose job died is failed right after the job
// (docs/specs/lost-report-on-its-run.md). When the server stops between the
// two, nobody is told about the job again: the report stayed open for ever, and
// a step waiting for it too. The same holds for a report whose finish was cut
// off. This look fails them; they then run again like any failed report
// while they are kept, counted from their last change (run_again.go).

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

const (
	// strandedEvery is how often the server looks.
	strandedEvery = 10 * time.Minute
	// strandedIdle is how long nothing changed on a report before it counts
	// as stranded.
	strandedIdle = 10 * time.Minute
	// strandedBatch bounds one look.
	strandedBatch = 200
)

// failStranded fails the unfinished reports nothing works on any more. Safe to
// repeat and to run on several servers: a report is failed once.
func (p *V2JobProcessor) failStranded(ctx context.Context) {
	now := p.now()
	if !p.lastStranded.IsZero() && now.Sub(p.lastStranded) < strandedEvery {
		return
	}
	p.lastStranded = now
	stranded, err := p.reports.ListStranded(ctx, strandedIdle, strandedBatch)
	if err != nil {
		p.logger.Warn("v2: could not look for reports nothing works on", "error", logger.SanitizeError(err))
		return
	}
	for _, f := range stranded {
		ok, err := p.reports.FailStranded(ctx, f, strandedIdle, p.failure(ingestreport.FailNotSaved))
		if err != nil {
			p.logger.Warn("v2: a report nothing works on could not be marked failed", "report_ref", f.ID.String(),
				"error", logger.SanitizeError(err))
			continue
		}
		if !ok {
			continue
		}
		metrics.IngestV2ReportsTotal.WithLabelValues(string(protov2.StateFailed), "none").Inc()
		p.logger.Warn("v2: a report nothing works on any more is marked failed", "report_ref", f.ID.String(),
			"tenant_id", f.TenantID.String())
		rep, err := p.reports.GetByID(ctx, f.ID)
		if err != nil {
			p.logger.Error("v2: could not read a report just marked failed", "report_ref", f.ID.String(),
				"error", logger.SanitizeError(err))
			continue
		}
		p.service.commandIngestedNow(ctx, rep.TenantID, rep.CommandID)
	}
}
