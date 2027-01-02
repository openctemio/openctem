package postgres

// Where a sensor stands (docs/architecture/sensors.md). Its own statement:
// the sensor's generic update and its heartbeat never touch the column.

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SetPosition sets where a sensor of the tenant stands. A revoked sensor and
// any sensor that is not the tenant's own is shared.ErrNotFound.
func (r *SensorRepository) SetPosition(ctx context.Context, tenantID, sensorID shared.ID, p sensor.Position) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE sensors SET position = $3, updated_at = $4
		WHERE id = $2 AND tenant_id = $1 AND scope = 'organization' AND status <> 'revoked'`,
		tenantID.String(), sensorID.String(), nullString(string(p)), time.Now().UTC())
	if err != nil {
		return fmt.Errorf("set sensor position: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return shared.ErrNotFound
	}
	return nil
}
