package postgres

// Sensor config reports (research/26, migration 001061): the latest
// sanitized report per sensor and the sensor's pointer to it. Every query
// is scoped to the sensor's tenant. A shared sensor's row has no tenant:
// only the write matches it (IS NOT DISTINCT FROM); the tenant reads compare
// with =, which never matches NULL.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var (
	_ sensor.ConfigReportStore = (*SensorRepository)(nil)
	_ sensor.ConfigCheckLister = (*SensorRepository)(nil)
)

// SaveConfigReport implements sensor.ConfigReportStore.
func (r *SensorRepository) SaveConfigReport(ctx context.Context, tenantID *shared.ID, sensorID shared.ID, rep *sensor.ConfigReport,
	digest, health string, at time.Time) (bool, bool, error) {
	doc, err := json.Marshal(rep)
	if err != nil {
		return false, false, fmt.Errorf("failed to marshal sensor config report: %w", err)
	}
	var observed any
	if t, err := time.Parse(time.RFC3339, rep.ObservedAt); err == nil {
		observed = t
	}
	counts := sensor.CountChecks(rep.Checks)

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, false, fmt.Errorf("failed to begin config report transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// The pointer, for an active sensor of the tenant (or shared) only. The sensor
	// holds this report now, so its heartbeat digest is this one too until
	// the next heartbeat says otherwise.
	res, err := tx.ExecContext(ctx, `
		UPDATE sensors
		SET config_report_digest = $3,
		    config_health = $4,
		    config_heartbeat_digest = $3,
		    updated_at = NOW()
		WHERE id = $1 AND tenant_id IS NOT DISTINCT FROM $2::uuid AND status = 'active'
	`, sensorID.String(), nullTenant(tenantID), digest, health)
	if err != nil {
		return false, false, fmt.Errorf("failed to point sensor at its config report: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, false, nil
	}

	var stored string
	err = tx.QueryRowContext(ctx, `
		SELECT digest FROM sensor_config_reports
		WHERE sensor_id = $1 AND tenant_id IS NOT DISTINCT FROM $2::uuid
		FOR UPDATE
	`, sensorID.String(), nullTenant(tenantID)).Scan(&stored)
	switch {
	case err == nil && stored == digest:
		// Same report: only the time it was last received moves.
		if _, err := tx.ExecContext(ctx, `
			UPDATE sensor_config_reports SET received_at = $3
			WHERE sensor_id = $1 AND tenant_id IS NOT DISTINCT FROM $2::uuid
		`, sensorID.String(), nullTenant(tenantID), at); err != nil {
			return false, false, fmt.Errorf("failed to touch sensor config report: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return false, false, fmt.Errorf("failed to commit sensor config report: %w", err)
		}
		return true, false, nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return false, false, fmt.Errorf("failed to read sensor config report: %w", err)
	}

	// The tenant guard on the conflict update keeps a row of another
	// tenant untouched (a sensor never changes tenant; defense in depth).
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO sensor_config_reports (sensor_id, tenant_id, digest, health, fail_count, warn_count,
		                                   report, observed_at, received_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9)
		ON CONFLICT (sensor_id) DO UPDATE
		SET digest = EXCLUDED.digest,
		    health = EXCLUDED.health,
		    fail_count = EXCLUDED.fail_count,
		    warn_count = EXCLUDED.warn_count,
		    report = EXCLUDED.report,
		    observed_at = EXCLUDED.observed_at,
		    received_at = EXCLUDED.received_at
		WHERE sensor_config_reports.tenant_id IS NOT DISTINCT FROM EXCLUDED.tenant_id
	`, sensorID.String(), nullTenant(tenantID), digest, health, counts.Fail+counts.Error, counts.Warn,
		string(doc), observed, at); err != nil {
		return false, false, fmt.Errorf("failed to store sensor config report: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, false, fmt.Errorf("failed to commit sensor config report: %w", err)
	}
	return true, true, nil
}

// GetConfigReport implements sensor.ConfigReportStore.
func (r *SensorRepository) GetConfigReport(ctx context.Context, tenantID, sensorID shared.ID) (*sensor.StoredConfigReport, error) {
	return scanConfigReport(r.db.QueryRowContext(ctx, `
		SELECT digest, health, report, received_at
		FROM sensor_config_reports
		WHERE sensor_id = $1 AND tenant_id = $2
	`, sensorID.String(), tenantID.String()))
}

// GetSharedConfigReport implements sensor.ConfigReportStore.
func (r *SensorRepository) GetSharedConfigReport(ctx context.Context, sensorID shared.ID) (*sensor.StoredConfigReport, error) {
	return scanConfigReport(r.db.QueryRowContext(ctx, `
		SELECT cr.digest, cr.health, cr.report, cr.received_at
		FROM sensor_config_reports cr
		JOIN sensors s ON s.id = cr.sensor_id AND s.scope = 'instance' AND s.tenant_id IS NULL
		WHERE cr.sensor_id = $1 AND cr.tenant_id IS NULL
	`, sensorID.String()))
}

func scanConfigReport(row *sql.Row) (*sensor.StoredConfigReport, error) {
	var (
		out sensor.StoredConfigReport
		doc []byte
	)
	err := row.Scan(&out.Digest, &out.Health, &doc, &out.ReceivedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read sensor config report: %w", err)
	}
	if err := json.Unmarshal(doc, &out.Report); err != nil {
		return nil, fmt.Errorf("failed to decode sensor config report: %w", err)
	}
	return &out, nil
}

// ListConfigChecks implements sensor.ConfigCheckLister: the tenant's active
// sensors only (the join repeats the tenant guard on both tables).
func (r *SensorRepository) ListConfigChecks(ctx context.Context, tenantID shared.ID, checkID string, limit int) ([]sensor.SensorConfigCheck, error) {
	if limit <= 0 {
		limit = 1
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT s.id, s.name, c.chk
		FROM sensor_config_reports cr
		JOIN sensors s ON s.id = cr.sensor_id AND s.tenant_id = cr.tenant_id
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(cr.report->'checks') = 'array' THEN cr.report->'checks' ELSE '[]'::jsonb END
		) AS c(chk)
		WHERE cr.tenant_id = $1 AND s.status = 'active' AND c.chk->>'id' = $2
		ORDER BY s.name, s.id
		LIMIT $3
	`, tenantID.String(), checkID, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list sensor config checks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []sensor.SensorConfigCheck
	for rows.Next() {
		var (
			id, name string
			doc      []byte
			item     sensor.SensorConfigCheck
		)
		if err := rows.Scan(&id, &name, &doc); err != nil {
			return nil, fmt.Errorf("failed to scan sensor config check: %w", err)
		}
		if item.SensorID, err = shared.IDFromString(id); err != nil {
			continue
		}
		if err := json.Unmarshal(doc, &item.Check); err != nil {
			continue
		}
		item.SensorName = name
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list sensor config checks: %w", err)
	}
	return out, nil
}
