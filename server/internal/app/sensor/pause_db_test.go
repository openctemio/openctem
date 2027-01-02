package sensor_test

// Pausing a sensor: it takes no new work, the job it is running finishes and
// stays its own, and it is audited. Revoking is still an immediate stop.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (h *releaseHarness) actor() auditapp.AuditContext {
	return auditapp.AuditContext{TenantID: h.tenant.String(), ActorEmail: "op@example.com"}
}

func (h *releaseHarness) auditCount(action string, sensorID shared.ID) int {
	h.t.Helper()
	var n int
	if err := h.db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM audit_logs WHERE tenant_id = $1 AND action = $2 AND resource_id = $3`,
		h.tenant.String(), action, sensorID.String()).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func TestPauseSensor_RunningJobFinishes(t *testing.T) {
	h := newReleaseHarness(t)
	ctx := context.Background()
	id := h.sensor(h.tenant)
	cmd := h.command(command.CommandTypeHealthCheck, nil, nil)
	h.hold(id, cmd, true)
	actx := h.actor()

	until := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	a, err := h.svc.PauseSensor(ctx, h.tenant.String(), id.String(),
		sensorapp.PauseInput{Until: &until, Reason: "  rack maintenance "}, &actx)
	if err != nil {
		t.Fatalf("PauseSensor: %v", err)
	}
	if !a.IsPaused(time.Now()) || a.PauseReason != "rack maintenance" || a.PausedUntil == nil || !a.PausedUntil.Equal(until) {
		t.Errorf("paused sensor = %+v", a)
	}
	if a.Status != "active" {
		t.Errorf("status = %s, want active (a paused sensor still signs in)", a.Status)
	}
	// The job it holds is still its own, and it can finish it.
	if got := h.get(cmd); got.Status != command.CommandStatusRunning {
		t.Fatalf("the running job is %s after the pause", got.Status)
	}
	if _, err := h.cmdSvc.Transition(ctx, "complete", h.in(id, cmd)); err != nil {
		t.Fatalf("finishing the job of a paused sensor: %v", err)
	}
	if n := h.auditCount("sensor.paused", id); n != 1 {
		t.Errorf("sensor.paused audit entries = %d, want 1", n)
	}

	a, err = h.svc.ResumeSensor(ctx, h.tenant.String(), id.String(), &actx)
	if err != nil || a.IsPaused(time.Now()) {
		t.Fatalf("ResumeSensor: %v, paused=%v", err, a.IsPaused(time.Now()))
	}
	// Resuming twice is not an error and is recorded once.
	if _, err := h.svc.ResumeSensor(ctx, h.tenant.String(), id.String(), &actx); err != nil {
		t.Fatalf("second resume: %v", err)
	}
	if n := h.auditCount("sensor.resumed", id); n != 1 {
		t.Errorf("sensor.resumed audit entries = %d, want 1", n)
	}
}

func TestPauseSensor_Refusals(t *testing.T) {
	h := newReleaseHarness(t)
	ctx := context.Background()
	id := h.sensor(h.tenant)
	revoked := h.sensor(h.tenant)
	disabled := h.sensor(h.tenant)
	h.exec(`UPDATE sensors SET status = 'revoked' WHERE id = $1`, revoked.String())
	h.exec(`UPDATE sensors SET status = 'disabled' WHERE id = $1`, disabled.String())
	other := h.activityHarness.tenant()
	past := time.Now().Add(-time.Minute)

	cases := []struct {
		name   string
		tenant shared.ID
		sensor shared.ID
		in     sensorapp.PauseInput
		want   error
	}{
		{"another organization", other, id, sensorapp.PauseInput{}, shared.ErrNotFound},
		{"an end in the past", h.tenant, id, sensorapp.PauseInput{Until: &past}, shared.ErrValidation},
		{"a reason over 200 characters", h.tenant, id, sensorapp.PauseInput{Reason: strings.Repeat("é", 201)}, shared.ErrValidation},
		{"a reason with control characters", h.tenant, id, sensorapp.PauseInput{Reason: "a\nb"}, shared.ErrValidation},
		{"a revoked sensor", h.tenant, revoked, sensorapp.PauseInput{}, shared.ErrConflict},
		{"a disabled sensor", h.tenant, disabled, sensorapp.PauseInput{}, shared.ErrConflict},
	}
	for _, c := range cases {
		if _, err := h.svc.PauseSensor(ctx, c.tenant.String(), c.sensor.String(), c.in, nil); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := h.svc.ResumeSensor(ctx, other.String(), id.String(), nil); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("resume by another organization: %v, want not found", err)
	}
	// 200 characters of two bytes each is allowed.
	if _, err := h.svc.PauseSensor(ctx, h.tenant.String(), id.String(),
		sensorapp.PauseInput{Reason: strings.Repeat("é", 200)}, nil); err != nil {
		t.Errorf("a reason of 200 characters: %v", err)
	}
}

// A pause that ran out is recorded once, whatever the sensor did meanwhile.
func TestExpirePauses(t *testing.T) {
	h := newReleaseHarness(t)
	s := h.sensor(h.tenant)
	h.exec(`UPDATE sensors SET paused_at = NOW() - INTERVAL '2 hours', paused_until = NOW() - INTERVAL '1 hour' WHERE id = $1`, s.String())
	// Other tests of this database may leave expired pauses behind.
	for range 2 {
		if _, err := h.svc.ExpirePauses(context.Background(), 1000); err != nil {
			t.Fatal(err)
		}
	}
	if n := h.auditCount("sensor.resumed", s); n != 1 {
		t.Errorf("sensor.resumed entries = %d, want 1", n)
	}
	var paused bool
	if err := h.db.QueryRowContext(context.Background(), `SELECT paused_at IS NOT NULL FROM sensors WHERE id = $1`, s.String()).Scan(&paused); err != nil || paused {
		t.Errorf("still paused: %v %v", paused, err)
	}
}
