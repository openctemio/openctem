package bundledconnector

import (
	"context"
	"errors"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ConnectorJobs cancels the open connector commands of one sensor.
type ConnectorJobs interface {
	CancelOpenConnectorJobs(ctx context.Context, tenantID, sensorID shared.ID) (int64, error)
}

// SensorRevoker revokes one organization's sensor.
type SensorRevoker interface {
	RevokeSensor(ctx context.Context, tenantID, sensorID, reason string, actx *auditapp.AuditContext) (*sensordom.Sensor, error)
}

type retirer struct {
	jobs    ConnectorJobs
	sensors SensorRevoker
}

// NewRetirer stops the platform's connector for the organization it was
// taken from.
func NewRetirer(jobs ConnectorJobs, sensors SensorRevoker) Retirer {
	return retirer{jobs: jobs, sensors: sensors}
}

// RetireConnector cancels the connector's open jobs and then revokes it. The
// order matters: revoking releases held jobs back to the queue.
func (r retirer) RetireConnector(ctx context.Context, tenantID, sensorID, _ shared.ID) error {
	if _, err := r.jobs.CancelOpenConnectorJobs(ctx, tenantID, sensorID); err != nil {
		return err
	}
	// The organization's log says the platform did it, never which
	// administrator.
	_, err := r.sensors.RevokeSensor(ctx, tenantID.String(), sensorID.String(),
		"This platform's connector is no longer offered to this organization",
		&auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: auditapp.PlatformActor})
	if errors.Is(err, shared.ErrNotFound) {
		return nil
	}
	return err
}
