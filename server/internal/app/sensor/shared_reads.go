package sensor

// Console reads of what a shared sensor registered
// (docs/specs/shared-sensor-manifest.md). The callers are administrators of
// the installation: an organization's sensor is not found here.

import (
	"context"

	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (s *SensorService) sharedSensorByID(ctx context.Context, sensorID string) (*sensordom.Sensor, error) {
	id, err := shared.IDFromString(sensorID)
	if err != nil {
		return nil, shared.ErrNotFound
	}
	a, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if !a.IsShared() {
		return nil, shared.ErrNotFound
	}
	return a, nil
}

// SharedCurrentManifest returns a shared sensor's current manifest.
func (s *SensorService) SharedCurrentManifest(ctx context.Context, sensorID string) (*sensordom.ManifestVersion, error) {
	store, ok := s.manifestStore()
	if !ok {
		return nil, shared.ErrNotFound
	}
	a, err := s.sharedSensorByID(ctx, sensorID)
	if err != nil {
		return nil, err
	}
	return store.CurrentManifest(ctx, nil, a.ID)
}

// SharedConfigReport returns a shared sensor's setup checklist.
func (s *SensorService) SharedConfigReport(ctx context.Context, sensorID string) (*ConfigReportView, error) {
	a, err := s.sharedSensorByID(ctx, sensorID)
	if err != nil {
		return nil, err
	}
	return s.configReportView(ctx, a)
}
