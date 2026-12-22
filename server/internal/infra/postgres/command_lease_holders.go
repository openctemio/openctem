package postgres

// Who held each lease epoch of a command (docs/architecture/
// sensor-result-binding.md, "Late results"). Rows are written by the
// trg_command_lease_holder trigger at every claim; this file only reads.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// LeaseHolder returns the sensor that held lease epoch epoch of commandID in
// tenantID (shared.ErrNotFound when none is on record: a shared job, an
// epoch claimed before the table existed, or an epoch never handed out).
// Tenant-scoped: another tenant's command is not found.
func (r *CommandRepository) LeaseHolder(ctx context.Context, tenantID, commandID shared.ID, epoch int) (shared.ID, error) {
	var sensorID string
	err := r.db.QueryRowContext(ctx, `
		SELECT sensor_id FROM command_lease_holders
		WHERE command_id = $1 AND lease_epoch = $2 AND tenant_id = $3`,
		commandID.String(), epoch, tenantID.String()).Scan(&sensorID)
	if errors.Is(err, sql.ErrNoRows) {
		return shared.ID{}, shared.ErrNotFound
	}
	if err != nil {
		return shared.ID{}, fmt.Errorf("read command lease holder: %w", err)
	}
	return shared.IDFromString(sensorID)
}
