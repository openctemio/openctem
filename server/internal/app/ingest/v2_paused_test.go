package ingest

// A paused sensor is heard only for the work it already had: the results of a
// job it holds, or of a run whose lease was its own. Anything it did on its
// own waits until the pause ends (a retryable refusal, so nothing is lost).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

type pausedCommands map[shared.ID]*command.Command

func (p pausedCommands) GetByTenantAndID(_ context.Context, tenantID, id shared.ID) (*command.Command, error) {
	if c, ok := p[id]; ok && c.TenantID == tenantID {
		return c, nil
	}
	return nil, shared.ErrNotFound
}

func TestBind_PausedSensor(t *testing.T) {
	now := time.Now().UTC()
	tid, sid := shared.NewID(), shared.NewID()
	held := &command.Command{ID: shared.NewID(), TenantID: tid, SensorID: &sid, LeaseEpoch: 1, Status: command.CommandStatusRunning}
	done := now.Add(-48 * time.Hour)
	old := &command.Command{ID: shared.NewID(), TenantID: tid, SensorID: &sid, LeaseEpoch: 2, Status: command.CommandStatusCompleted, CompletedAt: &done}
	v := NewV2Receiver(nil, nil, nil, pausedCommands{held.ID: held, old.ID: old}, protov2.Limits{}, 0, nil)

	before, past := now.Add(-time.Hour), now.Add(-time.Minute)
	paused := &sensor.Sensor{ID: sid, TenantID: &tid, Status: sensor.SensorStatusActive, PausedAt: &before}
	expired := &sensor.Sensor{ID: sid, TenantID: &tid, Status: sensor.SensorStatusActive, PausedAt: &before, PausedUntil: &past}
	epoch := 2

	refused := func(name string, target V2Target) {
		t.Helper()
		_, _, _, err := v.bind(context.Background(), target)
		var re *V2ReportError
		if !errors.As(err, &re) || re.Problem != protov2.ProblemUnavailable {
			t.Errorf("%s: %v, want the retryable unavailable problem", name, err)
		}
	}
	accepted := func(name string, target V2Target) {
		t.Helper()
		if _, _, _, err := v.bind(context.Background(), target); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	accepted("the job it holds", V2Target{Sensor: paused, CommandID: held.ID.String()})
	accepted("a late report of its own last run", V2Target{Sensor: paused, LateCommand: old.ID.String(), LateLeaseEpoch: &epoch})
	refused("unsolicited", V2Target{Sensor: paused})
	refused("a run it never had", V2Target{Sensor: paused, LateCommand: shared.NewID().String(), LateLeaseEpoch: &epoch})
	accepted("unsolicited after the pause ended", V2Target{Sensor: expired})
}
