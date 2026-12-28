package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/scopereach"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ScopeSensorChoiceRepository keeps the sensor chosen for a scope entry that
// waits for approval (docs/specs/private-range-sensor.md).
type ScopeSensorChoiceRepository struct{ db *DB }

// NewScopeSensorChoiceRepository creates the repository.
func NewScopeSensorChoiceRepository(db *DB) *ScopeSensorChoiceRepository {
	return &ScopeSensorChoiceRepository{db: db}
}

// Keep stores the choice of each waiting entry, replacing an earlier one.
func (r *ScopeSensorChoiceRepository) Keep(ctx context.Context, tenantID shared.ID, targetIDs []shared.ID, sensorID, by shared.ID) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO scope_sensor_choices (tenant_id, target_id, sensor_id, chosen_by)
		SELECT $1, t.id, $3, $4
		FROM scope_targets t
		WHERE t.tenant_id = $1 AND t.id = ANY($2::uuid[]) AND t.status = 'pending'
		ON CONFLICT (tenant_id, target_id) DO UPDATE
		SET sensor_id = EXCLUDED.sensor_id, chosen_by = EXCLUDED.chosen_by, created_at = now()`,
		tenantID.String(), pq.Array(choiceIDs(targetIDs)), sensorID.String(), by.String())
	if err != nil {
		return fmt.Errorf("keep the sensor of a waiting scope entry: %w", err)
	}
	return nil
}

// Take removes the choice of an entry and returns it (nil: none).
func (r *ScopeSensorChoiceRepository) Take(ctx context.Context, tenantID, targetID shared.ID) (*scopereach.Choice, error) {
	var sensor, by string
	err := r.db.QueryRowContext(ctx, `DELETE FROM scope_sensor_choices WHERE tenant_id = $1 AND target_id = $2
		RETURNING sensor_id::text, chosen_by::text`, tenantID.String(), targetID.String()).Scan(&sensor, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("take the sensor of a scope entry: %w", err)
	}
	c, err := scopeSensorChoice(sensor, by, "")
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// Of returns the choices of the given entries, by entry id.
func (r *ScopeSensorChoiceRepository) Of(ctx context.Context, tenantID shared.ID, targetIDs []shared.ID) (map[string]scopereach.Choice, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.target_id::text, c.sensor_id::text, c.chosen_by::text, s.name
		FROM scope_sensor_choices c
		JOIN sensors s ON s.id = c.sensor_id AND s.tenant_id = c.tenant_id
		WHERE c.tenant_id = $1 AND c.target_id = ANY($2::uuid[])`, tenantID.String(), pq.Array(choiceIDs(targetIDs)))
	if err != nil {
		return nil, fmt.Errorf("read the sensors of waiting scope entries: %w", err)
	}
	defer rows.Close()
	out := map[string]scopereach.Choice{}
	for rows.Next() {
		var target, sensor, by, name string
		if err := rows.Scan(&target, &sensor, &by, &name); err != nil {
			return nil, fmt.Errorf("read the sensors of waiting scope entries: %w", err)
		}
		if out[target], err = scopeSensorChoice(sensor, by, name); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

func choiceIDs(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

func scopeSensorChoice(sensor, by, name string) (scopereach.Choice, error) {
	c := scopereach.Choice{SensorName: name}
	var err error
	if c.SensorID, err = shared.IDFromString(sensor); err != nil {
		return c, err
	}
	c.ChosenBy, err = shared.IDFromString(by)
	return c, err
}
