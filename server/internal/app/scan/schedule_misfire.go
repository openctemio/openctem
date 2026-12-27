package scan

// Schedule misfires made visible (research/468 D17, RFC-046 §6.1): a skipped
// occurrence is kept on the scan (last_missed_at, last_missed_reason), sent as
// a scan.schedule_missed notification event, and offered as [Run now] in the
// console. The note clears when a later scheduled run starts.

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Names shared by the log lines and the event payload below.
const (
	logKeyScanID     = "scan_id"
	misfireAggregate = "scan"
)

// ScheduleMissEvents hands the scan.schedule_missed event to the notification
// outbox (*outbox.Service).
type ScheduleMissEvents interface {
	Enqueue(ctx context.Context, params outbox.EnqueueParams) error
}

// SetScheduleMissEvents wires the notification event of a missed occurrence.
func (s *Service) SetScheduleMissEvents(e ScheduleMissEvents) { s.misfireEvents = e }

// misfireReason is the code stored for a skipped occurrence of sc.
func misfireReason(sc *scan.Scan) string {
	if sc.ScheduleType == scan.ScheduleOnce {
		return scan.MissReasonOnceGraceExceeded
	}
	return scan.MissReasonPlatformUnavailable
}

// missOccurrence skips an occurrence that was missed by more than one
// interval: the schedule moves on and the scan keeps the missed time and its
// reason, in one write that one replica wins. Then the event is sent; when
// it cannot be, the note on the scan still says it.
func (s *ScanScheduler) missOccurrence(ctx context.Context, sc *scan.Scan, c scan.ScheduleClaim, next *time.Time) {
	ctx, cancel := settleContext(ctx)
	defer cancel()
	occurrence, reason := c.Occurrence, misfireReason(sc)
	if !s.settled(sc)(s.store.MissOccurrence(ctx, c, next, reason)) {
		return
	}
	metrics.ScanScheduleOutcomes.WithLabelValues("skipped_misfire").Inc()
	s.logger.Info("scheduled run skipped: the occurrence was missed by more than one interval",
		logKeyScanID, sc.ID.String(), "scheduled_for", occurrence, "next_run_at", next)
	s.scanService.recordScheduledOutcome(ctx, sc,
		"Scheduled run skipped: its time was missed by more than one interval (the platform was unavailable)", nil)
	ev := s.scanService.misfireEvents
	if ev == nil {
		return
	}
	meta := map[string]any{
		logKeyScanID: sc.ID.String(),
		"scan_name":  sc.Name,
		"missed_at":  occurrence.UTC().Format(time.RFC3339),
		"reason":     reason,
	}
	if next != nil {
		meta["next_run_at"] = next.UTC().Format(time.RFC3339)
	}
	aggregate, perr := uuid.Parse(sc.ID.String())
	if perr != nil {
		return
	}
	if err := ev.Enqueue(ctx, outbox.EnqueueParams{
		TenantID:      sc.TenantID,
		EventType:     string(integration.EventTypeScanScheduleMissed),
		AggregateType: misfireAggregate,
		AggregateID:   &aggregate,
		Title:         "Scheduled scan missed: " + sc.Name,
		Body:          "The scheduled run of " + sc.Name + " at " + occurrence.UTC().Format(time.RFC3339) + " was skipped because it was missed by more than one interval. Run it now, or wait for the next scheduled run.",
		Severity:      "medium",
		URL:           "/scans/" + sc.ID.String(),
		Metadata:      meta,
	}); err != nil {
		s.logger.Warn("schedule misfire event not enqueued", logKeyScanID, sc.ID.String(), "error", logger.SanitizeError(err))
	}
}

// clearMisfire drops the note once a scheduled run of sc has started.
func (s *ScanScheduler) clearMisfire(ctx context.Context, sc *scan.Scan) {
	if sc.LastMissedAt == nil {
		return
	}
	if err := s.store.ClearScheduleMisfire(ctx, sc.TenantID, sc.ID); err != nil {
		s.logger.Warn("failed to clear the schedule misfire", logKeyScanID, sc.ID.String(), "error", logger.SanitizeError(err))
	}
}
