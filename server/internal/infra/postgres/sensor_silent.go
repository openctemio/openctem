package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/systemstatus"
	"github.com/openctemio/openctem/server/pkg/domain/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The silent-sensor marks (docs/specs/silent-sensor-notices.md). Every query
// here is for the platform's own watcher and crosses organizations.

var _ systemstatus.SilentSensorStore = (*SensorRepository)(nil)

// silentSensorSQL selects the sensors that are gone: active, long-running,
// marked offline and unheard from for longer than $1 seconds. A disabled or
// revoked sensor, a one-shot (CI) runner, a sensor that never connected and a
// suspended organization's sensors are not in it.
func silentSensorSQL() string {
	return `s.status = 'active' AND s.execution_mode <> 'standalone' AND s.health = 'offline'
		AND s.last_seen_at < NOW() - make_interval(secs => $1) AND ` + organizationActiveSQL("s.tenant_id")
}

// heardAgainSQL selects the sensors heard from after the time in column.
func heardAgainSQL(column string) string {
	return "s.status = 'active' AND s.last_seen_at > s." + column + " AND " + organizationActiveSQL("s.tenant_id")
}

// ForgetInactiveSilentForPlatform drops the marks of disabled and revoked
// sensors.
func (r *SensorRepository) ForgetInactiveSilentForPlatform(ctx context.Context) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE sensors SET silent_notice_at = NULL, silent_alarm_at = NULL
		WHERE status <> 'active' AND (silent_notice_at IS NOT NULL OR silent_alarm_at IS NOT NULL)`); err != nil {
		return fmt.Errorf("forget silent sensors: %w", err)
	}
	return nil
}

// ClaimSilentForPlatform marks and returns the organizations' silent sensors
// not told of yet.
func (r *SensorRepository) ClaimSilentForPlatform(ctx context.Context, after time.Duration) ([]systemstatus.SilentSensor, error) {
	return r.silentSensors(ctx, `
		UPDATE sensors s SET silent_notice_at = NOW()
		WHERE s.silent_notice_at IS NULL AND s.tenant_id IS NOT NULL AND `+silentSensorSQL()+`
		RETURNING s.id, s.tenant_id, s.name`, after.Seconds())
}

// ClaimHeardAgainForPlatform unmarks and returns the sensors heard from since
// their organization was told.
func (r *SensorRepository) ClaimHeardAgainForPlatform(ctx context.Context) ([]systemstatus.SilentSensor, error) {
	return r.silentSensors(ctx, `
		UPDATE sensors s SET silent_notice_at = NULL
		WHERE s.silent_notice_at IS NOT NULL AND s.tenant_id IS NOT NULL AND `+heardAgainSQL("silent_notice_at")+`
		RETURNING s.id, s.tenant_id, s.name`)
}

// ListSilentToAlarmForPlatform returns the silent sensors the platform
// administrators were not told of.
func (r *SensorRepository) ListSilentToAlarmForPlatform(ctx context.Context, after time.Duration) ([]systemstatus.SilentSensor, error) {
	return r.silentSensors(ctx, `
		SELECT s.id, s.tenant_id, s.name FROM sensors s
		WHERE s.silent_alarm_at IS NULL AND `+silentSensorSQL(), after.Seconds())
}

// ListHeardAgainAfterAlarmForPlatform returns the sensors heard from since the
// platform administrators were told.
func (r *SensorRepository) ListHeardAgainAfterAlarmForPlatform(ctx context.Context) ([]systemstatus.SilentSensor, error) {
	return r.silentSensors(ctx, `
		SELECT s.id, s.tenant_id, s.name FROM sensors s
		WHERE s.silent_alarm_at IS NOT NULL AND `+heardAgainSQL("silent_alarm_at"))
}

// SetAlarmedForPlatform records or clears that the platform administrators
// were told about these sensors.
func (r *SensorRepository) SetAlarmedForPlatform(ctx context.Context, ids []shared.ID, alarmed bool) error {
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	if _, err := r.db.ExecContext(ctx, `
		UPDATE sensors SET silent_alarm_at = CASE WHEN $2 THEN NOW() END
		WHERE id = ANY($1::uuid[])`, pq.Array(strs), alarmed); err != nil {
		return fmt.Errorf("mark silent sensors: %w", err)
	}
	return nil
}

// PausedChecks lists the capabilities of one organization the coverage
// planner holds because no sensor takes their work.
func (r *SensorRepository) PausedChecks(ctx context.Context, tenantID shared.ID) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT capability FROM asset_coverage_alerts
		WHERE tenant_id = $1 AND active AND kind = $2 AND reason = ANY($3::text[])
		ORDER BY capability`,
		tenantID.String(), coverage.AlertReadiness,
		pq.Array([]string{coverage.ReadySensorOffline, coverage.ReadyNoEligibleSensor}))
	if err != nil {
		return nil, fmt.Errorf("read paused checks: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("scan paused check: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SensorNoticePending reports whether a sensor of the organization is gone or
// going and its administrators were not told yet: the silent-sensor notice is
// still to come, and it names the paused checks.
func (r *SensorRepository) SensorNoticePending(ctx context.Context, tenantID shared.ID) (bool, error) {
	var pending bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM sensors
		WHERE tenant_id = $1 AND status = 'active' AND execution_mode <> 'standalone'
		  AND health = 'offline' AND last_seen_at IS NOT NULL AND silent_notice_at IS NULL)`,
		tenantID.String()).Scan(&pending)
	if err != nil {
		return false, fmt.Errorf("pending silent sensor notice: %w", err)
	}
	return pending, nil
}

func (r *SensorRepository) silentSensors(ctx context.Context, query string, args ...any) ([]systemstatus.SilentSensor, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read silent sensors: %w", err)
	}
	defer rows.Close()
	var out []systemstatus.SilentSensor
	for rows.Next() {
		var (
			s      systemstatus.SilentSensor
			id     string
			tenant sql.NullString
		)
		if err := rows.Scan(&id, &tenant, &s.Name); err != nil {
			return nil, fmt.Errorf("scan silent sensor: %w", err)
		}
		if s.ID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("silent sensor id: %w", err)
		}
		if tenant.Valid {
			if s.TenantID, err = shared.IDFromString(tenant.String); err != nil {
				return nil, fmt.Errorf("silent sensor organization: %w", err)
			}
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
