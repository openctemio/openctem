package feedrelay

import (
	"context"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// firstReportWindow: how long after it was added a platform sensor that has
// reported nothing is asked to come back soon instead of being refused (it
// may ask for a round before its first report is stored).
const firstReportWindow = 10 * time.Minute

// awaitingReport: an active platform sensor, just added, with no capability
// report yet. An organization's sensor never qualifies.
func (s *Service) awaitingReport(sn *sensor.Sensor) bool {
	return sn != nil && sn.IsShared() && sn.TenantID == nil && sn.Status == sensor.SensorStatusActive &&
		len(sn.Reported.Capabilities) == 0 && s.cfg.Now().Sub(sn.CreatedAt) < firstReportWindow
}

// notDesignatedRetry is how long an eligible sensor that gets no rounds
// waits: briefly while it is designated or its relay token is pending, so
// that a switch or a designation is picked up at once.
func (s *Service) notDesignatedRetry(ctx context.Context, sn *sensor.Sensor) time.Duration {
	if s.cfg.Locked != "" {
		return RetryNotDesignated
	}
	m, _, err := s.setting.Get(ctx)
	if err != nil {
		return RetryNotDesignated
	}
	if slices.Contains(designated(m), sn.ID) {
		return RetryInCycle
	}
	for _, t := range pendingTokens(m) {
		tok, err := shared.IDFromString(t.ID)
		if err != nil {
			continue
		}
		if id, err := s.repo.BootstrapSensor(ctx, tok); err == nil && id != nil && *id == sn.ID {
			return RetryInCycle
		}
	}
	return RetryNotDesignated
}
