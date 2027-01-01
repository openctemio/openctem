package command

import (
	"context"
	"slices"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type onePlacementSensor struct {
	sensordom.Repository
	sn *sensordom.Sensor
}

func (r onePlacementSensor) GetByTenantAndID(context.Context, shared.ID, shared.ID) (*sensordom.Sensor, error) {
	return r.sn, nil
}

// A paused sensor is not eligible for a waiting task, and the reason says
// so; one whose pause has ended is judged as before.
func TestSensorPlacement_Paused(t *testing.T) {
	now := time.Now()
	since, ended := now.Add(-time.Hour), now.Add(-time.Minute)
	for name, tc := range map[string]struct {
		until *time.Time
		want  bool
	}{"paused": {nil, true}, "ended": {&ended, false}} {
		sn := &sensordom.Sensor{ID: shared.NewID(), Status: sensordom.SensorStatusActive, Health: sensordom.SensorHealthOnline,
			PausedAt: &since, PausedUntil: tc.until}
		s := &Service{sensors: onePlacementSensor{sn: sn}}
		sp, err := s.sensorPlacement(context.Background(), shared.NewID(), &commanddom.Command{},
			commanddom.SensorClaim{SensorID: sn.ID, FeaturesOK: true}, now)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(sp.Reasons, commanddom.PlacementPaused); got != tc.want {
			t.Errorf("%s: reasons %v", name, sp.Reasons)
		}
		if tc.want && sp.Eligible {
			t.Errorf("%s: eligible", name)
		}
	}
}
