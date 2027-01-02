package sensor

// Pausing a sensor (see pkg/domain/sensor/pause.go). Unlike disabling or
// revoking, a pause takes nothing back: the jobs the sensor holds stay its
// own and their results are accepted.

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// PauseInput is what a person chooses when pausing a sensor.
type PauseInput struct {
	// Until is when the sensor starts again by itself; nil = until resumed.
	Until  *time.Time
	Reason string
	// By is the user who paused it; nil when there is none.
	By *shared.ID
}

func (s *SensorService) pauseStore() (sensordom.PauseStore, error) {
	store, ok := s.repo.(sensordom.PauseStore)
	if !ok {
		return nil, fmt.Errorf("%w: sensors cannot be paused on this store", shared.ErrInternal)
	}
	return store, nil
}

func pauseRefused(msg string) error {
	return shared.NewDomainError("VALIDATION_ERROR", msg, shared.ErrValidation)
}

func validatePause(in PauseInput, now time.Time) (PauseInput, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if utf8.RuneCountInString(in.Reason) > sensordom.MaxPauseReasonRunes {
		return in, pauseRefused("the reason is at most 200 characters")
	}
	if !utf8.ValidString(in.Reason) || strings.IndexFunc(in.Reason, unicode.IsControl) >= 0 {
		return in, pauseRefused("the reason is one line of plain text")
	}
	if in.Until != nil {
		if !in.Until.After(now) {
			return in, pauseRefused("the end of the pause must be in the future")
		}
		until := in.Until.UTC()
		in.Until = &until
	}
	return in, nil
}

// PauseSensor stops new work for one of the organization's sensors. Pausing a
// paused sensor replaces the end and the reason.
func (s *SensorService) PauseSensor(ctx context.Context, tenantID, sensorID string, in PauseInput, auditCtx *auditapp.AuditContext) (*sensordom.Sensor, error) {
	a, err := s.GetSensor(ctx, tenantID, sensorID)
	if err != nil {
		return nil, err
	}
	switch a.Status {
	case sensordom.SensorStatusRevoked:
		return nil, shared.NewDomainError("CONFLICT", "a removed sensor cannot be paused", shared.ErrConflict)
	case sensordom.SensorStatusDisabled:
		return nil, shared.NewDomainError("CONFLICT", "the sensor is disabled: activate it before pausing it", shared.ErrConflict)
	}
	in, err = validatePause(in, s.now())
	if err != nil {
		return nil, err
	}
	store, err := s.pauseStore()
	if err != nil {
		return nil, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	if err := store.PauseSensor(ctx, tid, a.ID, sensordom.PauseRequest{Until: in.Until, Reason: in.Reason, By: in.By}); err != nil {
		return nil, err
	}
	if s.auditService != nil && auditCtx != nil {
		s.warnAudit(s.auditService.LogSensorPaused(ctx, *auditCtx, a.ID.String(), a.Name, in.Until, in.Reason),
			"LogSensorPaused", a.ID.String())
	}
	s.logger.Info("sensor paused", "sensor_id", a.ID.String(), "reason", logger.SanitizeValue(in.Reason))
	return s.reloadAfterPause(ctx, tid, a.ID)
}

// ResumeSensor ends a pause. A sensor that is not paused is returned as it is.
func (s *SensorService) ResumeSensor(ctx context.Context, tenantID, sensorID string, auditCtx *auditapp.AuditContext) (*sensordom.Sensor, error) {
	a, err := s.GetSensor(ctx, tenantID, sensorID)
	if err != nil {
		return nil, err
	}
	store, err := s.pauseStore()
	if err != nil {
		return nil, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	resumed, err := store.ResumeSensor(ctx, tid, a.ID)
	if err != nil {
		return nil, err
	}
	if !resumed {
		return a, nil
	}
	if s.auditService != nil && auditCtx != nil {
		s.warnAudit(s.auditService.LogSensorResumed(ctx, *auditCtx, a.ID.String(), a.Name, false),
			"LogSensorResumed", a.ID.String())
	}
	s.logger.Info("sensor resumed", "sensor_id", a.ID.String())
	return s.reloadAfterPause(ctx, tid, a.ID)
}

func (s *SensorService) reloadAfterPause(ctx context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error) {
	a, err := s.repo.GetByTenantAndID(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	s.notifyStatus(a)
	return a, nil
}

// systemPauseActor names the platform in the audit trail of a pause that ran
// out.
const systemPauseActor = "system"

// ExpirePauses records the pauses whose end time has passed: it clears them
// and writes the audit entry. The sensors take work again from that time
// whether or not this has run.
func (s *SensorService) ExpirePauses(ctx context.Context, limit int) (int, error) {
	store, err := s.pauseStore()
	if err != nil {
		return 0, err
	}
	expired, err := store.ExpirePausesForPlatform(ctx, limit)
	if err != nil {
		return 0, err
	}
	for _, e := range expired {
		s.logger.Info("sensor pause ended", "sensor_id", e.SensorID.String())
		// A shared sensor belongs to no organization's trail.
		if s.auditService == nil || e.TenantID == nil {
			continue
		}
		actx := auditapp.AuditContext{TenantID: e.TenantID.String(), ActorEmail: systemPauseActor}
		s.warnAudit(s.auditService.LogSensorResumed(ctx, actx, e.SensorID.String(), e.Name, true),
			"LogSensorResumed", e.SensorID.String())
	}
	return len(expired), nil
}
