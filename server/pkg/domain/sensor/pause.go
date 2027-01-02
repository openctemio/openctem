package sensor

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A paused sensor takes no new work. It still signs in and sends heartbeats,
// and the jobs it already holds run to their end with their results
// accepted. Disabling and revoking are the immediate stops; pausing is not.
//
// Status stays active while paused: the pause is its own state (paused_at,
// paused_until, pause_reason, paused_by), so ending it needs no memory of
// what the status was.

// MaxPauseReasonRunes bounds the reason a person gives for a pause.
const MaxPauseReasonRunes = 200

// IsPaused reports whether the sensor is paused at now: a pause with an end
// time is over from that moment, whether or not it has been cleared yet.
func (a *Sensor) IsPaused(now time.Time) bool {
	return a.PausedAt != nil && (a.PausedUntil == nil || a.PausedUntil.After(now))
}

// PauseRequest is one pause of a sensor.
type PauseRequest struct {
	Until  *time.Time // nil = until someone resumes it
	Reason string
	By     *shared.ID // nil when no organization member did it
}

// ExpiredPause is a pause that ran out and was cleared.
type ExpiredPause struct {
	SensorID shared.ID
	TenantID *shared.ID // nil for a shared sensor
	Name     string
	Until    time.Time
}

// PauseStore writes pauses. The sensor repository implements it.
type PauseStore interface {
	// PauseSensor pauses one of the tenant's own active sensors, or changes
	// the end and reason of its pause. shared.ErrNotFound when there is no
	// such sensor to pause.
	PauseSensor(ctx context.Context, tenantID, id shared.ID, req PauseRequest) error
	// ResumeSensor ends the pause of one of the tenant's own sensors. false
	// when it had none.
	ResumeSensor(ctx context.Context, tenantID, id shared.ID) (bool, error)
	// ExpirePausesForPlatform clears up to limit pauses whose end time has
	// passed, of any organization and of the shared fleet.
	ExpirePausesForPlatform(ctx context.Context, limit int) ([]ExpiredPause, error)
}
