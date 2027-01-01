package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A paused sensor (sensors.paused_at) is handed no new work. It still signs
// in, sends heartbeats and results, and the jobs it already holds run to
// their end under their leases. A pause may carry an end time
// (sensors.paused_until): from that moment on the sensor takes work again,
// because the condition itself reads the clock, so nothing waits for the
// periodic job that later clears the columns. The clock is the database's,
// the one place every API replica shares.
//
// Every query that picks a sensor, or hands a job to one, carries this
// condition (sensor_pause_paths_test.go lists them).

// sensorNotPausedSQL is true when the sensors row aliased alias takes new
// work.
func sensorNotPausedSQL(alias string) string {
	return `(` + alias + `.paused_at IS NULL OR COALESCE(` + alias + `.paused_until <= NOW(), FALSE))`
}

// sensorNotPausedPredicate is true when the sensor bound to sensorParam
// takes new work.
func sensorNotPausedPredicate(sensorParam string) string {
	return `NOT EXISTS (SELECT 1 FROM sensors ps WHERE ps.id = ` + sensorParam + `::uuid AND NOT ` + sensorNotPausedSQL("ps") + `)`
}

// onlyPausedSQL is true when pending tenant task "commands" could be run by
// a paused sensor of its organization and by no other that is online: the
// one case where "check that a sensor is online" would mislead. Only the
// tenant's own sensors are read.
func onlyPausedSQL() string {
	eligible := `FROM sensors qs
			WHERE qs.tenant_id = commands.tenant_id
			  AND qs.scope = 'organization' AND qs.status = 'active'
			  AND ` + zoneClaimPredicate("qs.id") + `
			  AND ` + toolClaimPredicate("qs.id") + `
			  AND ` + refusedByPredicate("qs.id") + `
			  AND ` + featureClaimPredicate("qs.id")
	return `(NOT COALESCE(commands.is_platform_job, FALSE)
			AND EXISTS (SELECT 1 ` + eligible + ` AND NOT ` + sensorNotPausedSQL("qs") + `)
			AND NOT EXISTS (SELECT 1 ` + eligible + ` AND ` + sensorNotPausedSQL("qs") + `
			  AND qs.health IN ` + sensorDispatchableHealthSQL + ` AND qs.last_seen_at IS NOT NULL))`
}

// onlyPausedHint ends the message of a run nobody picked up because the
// sensor that could run it is paused (no quote: it is placed in an SQL
// literal).
const onlyPausedHint = "the sensor that can run it is paused: resume it, then run the scan again"

var _ sensor.PauseStore = (*SensorRepository)(nil)

// applyRemoval sets who removed the sensor and when.
func applyRemoval(a *sensor.Sensor, at sql.NullTime, by, byName sql.NullString) {
	if at.Valid {
		a.RevokedAt = &at.Time
	}
	if by.Valid {
		if id, err := shared.IDFromString(by.String); err == nil {
			a.RevokedBy = &id
		}
	}
	a.RevokedByName = byName.String
}

// applyPause sets a's pause from the row.
func applyPause(a *sensor.Sensor, at, until sql.NullTime, reason, by, byName sql.NullString) {
	if !at.Valid {
		return
	}
	a.PausedAt = &at.Time
	if until.Valid {
		a.PausedUntil = &until.Time
	}
	a.PauseReason = reason.String
	if by.Valid {
		if id, err := shared.IDFromString(by.String); err == nil {
			a.PausedBy = &id
		}
	}
	a.PausedByName = byName.String
}

// PauseSensor pauses one of the tenant's own active sensors, or changes the
// end and reason of its pause. Pausing a paused sensor keeps the time it was
// paused since; of two people pausing at once the later one's end and reason
// stand.
func (r *SensorRepository) PauseSensor(ctx context.Context, tenantID, id shared.ID, req sensor.PauseRequest) error {
	var by any
	if req.By != nil {
		by = req.By.String()
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE sensors
		SET paused_at = CASE WHEN `+sensorNotPausedSQL("sensors")+` THEN NOW() ELSE paused_at END,
		    paused_until = $3, pause_reason = NULLIF($4, ''), paused_by = (SELECT id FROM users WHERE id = $5), updated_at = NOW()
		WHERE id = $1 AND tenant_id = $2 AND scope = 'organization' AND status = 'active'`,
		id.String(), tenantID.String(), req.Until, req.Reason, by)
	if err != nil {
		return fmt.Errorf("pause sensor: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("pause sensor: %w", err)
	}
	if n == 0 {
		return shared.ErrNotFound
	}
	return nil
}

// clearPauseSQL sets the pause columns of sensors to "not paused".
const clearPauseSQL = `paused_at = NULL, paused_until = NULL, pause_reason = NULL, paused_by = NULL, updated_at = NOW()`

// ResumeSensor ends the pause of one of the tenant's own sensors.
func (r *SensorRepository) ResumeSensor(ctx context.Context, tenantID, id shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE sensors SET `+clearPauseSQL+`
		WHERE id = $1 AND tenant_id = $2 AND scope = 'organization' AND paused_at IS NOT NULL`,
		id.String(), tenantID.String())
	if err != nil {
		return false, fmt.Errorf("resume sensor: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("resume sensor: %w", err)
	}
	return n == 1, nil
}

// ExpirePausesForPlatform clears up to limit pauses whose end time has
// passed. The sensors already take work again (sensorNotPausedSQL); this
// records that the pause is over. Replicas running it at once take disjoint
// rows.
func (r *SensorRepository) ExpirePausesForPlatform(ctx context.Context, limit int) ([]sensor.ExpiredPause, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH due AS (
			SELECT id, paused_until FROM sensors
			WHERE paused_at IS NOT NULL AND paused_until <= NOW()
			ORDER BY paused_until
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE sensors SET paused_at = NULL, paused_until = NULL, pause_reason = NULL, paused_by = NULL, updated_at = NOW()
		FROM due
		WHERE sensors.id = due.id
		RETURNING sensors.id, sensors.tenant_id, sensors.name, due.paused_until`, limit)
	if err != nil {
		return nil, fmt.Errorf("expire sensor pauses: %w", err)
	}
	defer rows.Close()
	var out []sensor.ExpiredPause
	for rows.Next() {
		var id string
		var tenant sql.NullString
		var e sensor.ExpiredPause
		if err := rows.Scan(&id, &tenant, &e.Name, &e.Until); err != nil {
			return nil, fmt.Errorf("expire sensor pauses: %w", err)
		}
		if e.SensorID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("expire sensor pauses: %w", err)
		}
		if tenant.Valid {
			t, err := shared.IDFromString(tenant.String)
			if err != nil {
				return nil, fmt.Errorf("expire sensor pauses: %w", err)
			}
			e.TenantID = &t
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
