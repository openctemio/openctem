package server

import (
	"context"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	toolapp "github.com/openctemio/openctem/server/internal/app/tool"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// readinessToolStatus tells a tool that no sensor has from one that a sensor
// has but may not run: the first needs a sensor, the second a permission.
func readinessToolStatus(t sensordom.ToolAvailability) sensordom.ToolStatus {
	if t.Status == sensordom.ToolNoSensor && t.SensorsExcluded > 0 {
		return scanapp.ToolNotAllowed
	}
	if t.Status == sensordom.ToolOfflineOnly && t.SensorsPaused > 0 && t.SensorsPaused == t.SensorsTotal {
		return scanapp.ToolSensorPaused
	}
	return t.Status
}

// readinessSources builds the sources of workflow readiness from the same
// services the dispatch gate and the platform scanning view read.
func readinessSources(tools *toolapp.Service, sensors *postgres.SensorRepository, sharedPolicy func(context.Context, shared.ID) (bool, string)) (scanapp.ToolStatuses, scanapp.PlatformOffer) {
	statuses := func(ctx context.Context, tenantID shared.ID) (map[string]sensordom.ToolStatus, error) {
		res, err := tools.ToolAvailability(ctx, tenantID.String(), "")
		if err != nil || res == nil {
			return nil, err
		}
		out := make(map[string]sensordom.ToolStatus, len(res.Tools))
		for _, t := range res.Tools {
			if t.InCatalog {
				out[t.Name] = readinessToolStatus(t.ToolAvailability)
			}
		}
		return out, nil
	}
	platform := sensorapp.NewPlatformScanningService(sensors, sharedPolicy)
	offer := func(ctx context.Context, tenantID shared.ID) (bool, bool, []string, error) {
		pf, err := platform.Get(ctx, tenantID)
		if err != nil || pf == nil {
			return false, false, nil, err
		}
		return pf.Offered, pf.Status != "" && pf.Status != sensorapp.PlatformScanningUnavailable, pf.Tools, nil
	}
	return statuses, offer
}
