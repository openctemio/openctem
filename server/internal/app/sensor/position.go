package sensor

// Where a sensor stands (docs/architecture/sensors.md). Only a person who
// manages sensors says it, each time in the audit log; no heartbeat, manifest
// or report field is read for it.

import (
	"context"
	"errors"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// positionStore is the repository's write of the column.
type positionStore interface {
	SetPosition(ctx context.Context, tenantID, sensorID shared.ID, p sensordom.Position) error
}

// SetSensorPosition says where a sensor of the tenant stands. Work it takes
// from now on carries it; what it reported before keeps its label.
func (s *SensorService) SetSensorPosition(ctx context.Context, tenantID, sensorID string, p sensordom.Position, auditCtx *auditapp.AuditContext) (*sensordom.Sensor, error) {
	if !p.IsSet() {
		return nil, shared.NewDomainError("VALIDATION", "position must be inside or outside", shared.ErrValidation)
	}
	a, err := s.GetSensor(ctx, tenantID, sensorID)
	if err != nil {
		return nil, err
	}
	if a.Status == sensordom.SensorStatusRevoked {
		return nil, shared.NewDomainError("FORBIDDEN", "cannot change a revoked sensor", shared.ErrForbidden)
	}
	if a.Position == p {
		return a, nil
	}
	store, ok := s.repo.(positionStore)
	if !ok || a.TenantID == nil {
		return nil, errors.New("sensor position: no store")
	}
	if err := store.SetPosition(ctx, *a.TenantID, a.ID, p); err != nil {
		return nil, err
	}
	changes := audit.NewChanges()
	changes.Set("position", string(a.Position), string(p))
	a.Position = p
	if s.auditService != nil && auditCtx != nil {
		s.warnAudit(s.auditService.LogSensorUpdated(ctx, *auditCtx, a.ID.String(), a.Name, changes), "LogSensorUpdated", a.ID.String())
	}
	return a, nil
}
