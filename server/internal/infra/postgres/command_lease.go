package postgres

// Command leases: docs/rfcs/RFC-035-sensor-control-plane-under-load.md §5.7
// (owner decision D6) and docs/architecture/sensors.md "Command leases".

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SetLeaseDuration sets how long a claim holds without renewal; d is
// clamped to [command.MinLeaseDuration, command.MaxLeaseDuration]. Call
// before use.
func (r *CommandRepository) SetLeaseDuration(d time.Duration) {
	r.lease = command.ClampLeaseDuration(d)
}

// leaseSeconds is the lease length in seconds, for make_interval.
func (r *CommandRepository) leaseSeconds() float64 {
	if r.lease <= 0 {
		return command.DefaultLeaseDuration.Seconds()
	}
	return r.lease.Seconds()
}

// renewBeforeSeconds is LeaseRenewBefore for this repository's lease, in
// seconds, for make_interval.
func (r *CommandRepository) renewBeforeSeconds(interval time.Duration) float64 {
	return command.LeaseRenewBefore(time.Duration(r.leaseSeconds()*float64(time.Second)), interval).Seconds()
}

// RenewLeases extends the leases of the commands sensorID holds: those in
// ids (claimed or running), or, when all is set (a sensor that does not
// report what it holds), every running one. A claimed command that was never
// started is renewed only when the sensor lists it: unlisted, its lease is
// its start deadline, so a sensor cannot keep claimed work it never runs.
// Only commands still held by the sensor are touched; anything re-queued or
// claimed by another sensor is left alone. A lease with more than command.LeaseRenewBefore(lease, interval)
// left is not written (interval is the heartbeat interval the sensor
// follows). Returns the number of leases renewed.
func (r *CommandRepository) RenewLeases(ctx context.Context, tenantID, sensorID shared.ID, ids []string, all bool, interval time.Duration) (int64, error) {
	if !all && len(ids) == 0 {
		return 0, nil
	}
	query := `
		UPDATE commands
		SET lease_expires_at = NOW() + make_interval(secs => $3)
		WHERE tenant_id = $1 AND sensor_id = $2
		  AND (($4::boolean AND status = 'running')
		       OR (status IN ('acknowledged', 'running') AND id::text = ANY($5::text[])))
		  AND (lease_expires_at IS NULL OR lease_expires_at < NOW() + make_interval(secs => $6))`
	res, err := r.db.ExecContext(ctx, query, tenantID.String(), sensorID.String(), r.leaseSeconds(), all, pq.Array(ids),
		r.renewBeforeSeconds(interval))
	if err != nil {
		return 0, fmt.Errorf("failed to renew command leases: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to read rows affected: %w", err)
	}
	return n, nil
}

// CommandsToCancel returns the ids among ids (a heartbeat's running list,
// untrusted) that sensorID must stop: every well-formed id except the
// commands this sensor still holds (acknowledged or running, or pending and
// pinned to it: handed over, not claimed yet) and the ones it completed.
// A re-queued command is pending with no sensor, so it is returned. A command of another tenant is reported like an unknown one, so
// the answer says nothing about it. Malformed ids are dropped.
func (r *CommandRepository) CommandsToCancel(ctx context.Context, tenantID, sensorID shared.ID, ids []string) ([]string, error) {
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, err := shared.IDFromString(id); err == nil {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return nil, nil
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT r.id
		FROM unnest($3::text[]) AS r(id)
		WHERE NOT EXISTS (
			SELECT 1 FROM commands c
			WHERE c.id = r.id::uuid AND c.tenant_id = $1 AND c.sensor_id = $2
			  AND c.status IN ('pending', 'acknowledged', 'running', 'completed'))`,
		tenantID.String(), sensorID.String(), pq.Array(valid))
	if err != nil {
		return nil, fmt.Errorf("failed to find commands to cancel: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan command id: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// CancelIfOpen writes cmd's cancellation (status canceled, completed_at)
// only if the command is still pending, acknowledged or running, so a
// result a sensor got accepted between the read and this write is never
// overwritten. Returns whether it applied.
func (r *CommandRepository) CancelIfOpen(ctx context.Context, cmd *command.Command) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands
		SET status = 'canceled', completed_at = $3, lease_expires_at = NULL
		WHERE id = $1 AND tenant_id = $2
		  AND status IN ('pending', 'acknowledged', 'running')`,
		cmd.ID.String(), cmd.TenantID.String(), nullTime(cmd.CompletedAt))
	if err != nil {
		return false, fmt.Errorf("failed to cancel command: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read rows affected: %w", err)
	}
	if n > 0 {
		// The holder (if any) is told to stop; the sensor is not known
		// here, so the tenant's streams re-check.
		r.changedTenant(cmd.TenantID)
	}
	return n > 0, nil
}

// RequeueExpiredLeases puts every command whose lease ran out back to
// pending, shared jobs included (their holder is sensor_id too): one more dispatch attempt (so
// fail_exhausted_commands ends a command that keeps killing its sensors).
// A routed command whose holder is offline now (the health ladder convicted
// it and ended its leases: a network or DNS outage, a host down) waits
// instead: no dispatch attempt is used, the attempt is recorded with
// counted false and the wait message, up to command.MaxOfflineWaits times.
// The back-off of every re-queue (requeue_count, command.MaxRequeues) and the
// run's deadline still bound it.
// A command addressed to one sensor on purpose (pinned_sensor_id, recorded
// at its claim) goes back addressed to that sensor and waits for it until
// it expires; every other command is unpinned with its zone kept.
// The holder can no longer change it: its start, complete or fail are
// guarded by the sensor, the state and the lease epoch (FencedUpdate).
func (r *CommandRepository) RequeueExpiredLeases(ctx context.Context) ([]command.RequeuedCommand, error) {
	rows, err := r.db.QueryContext(ctx, `
		UPDATE commands c
		SET status = 'pending',
		    -- A pinned sensor removed meanwhile (sensor_id lost it through the
		    -- foreign key; pinned_sensor_id has none) is not written back:
		    -- the foreign key would refuse this whole statement, for every
		    -- tenant, on every pass. The command expires instead (below).
		    sensor_id = (SELECT s.id FROM sensors s WHERE s.id = c.pinned_sensor_id),
		    expires_at = CASE WHEN `+pinnedGoneSQL+` THEN NOW() ELSE c.expires_at END,
		    acknowledged_at = NULL, started_at = NULL,
		    lease_expires_at = NULL,
		    dispatch_attempts = c.dispatch_attempts + CASE WHEN `+offlineWaitSQL+` THEN 0 ELSE 1 END,
		    `+requeueSQL("c.")+`,
		    error_message = CASE WHEN `+pinnedGoneSQL+` THEN $3
		                         WHEN `+offlineWaitSQL+` THEN format($2::text, expired.holder_name) ELSE $1 END,
		    failed_on = CASE
		        WHEN `+leaseLostRoutedSQL+`
		         AND NOT (c.failed_on @> ARRAY[expired.old_sensor_id])
		         AND cardinality(c.failed_on) < 16
		         AND EXISTS (
		             SELECT 1 FROM commands
		             JOIN sensors s ON s.tenant_id = commands.tenant_id
		             WHERE commands.id = c.id AND commands.tenant_id = c.tenant_id
		               AND s.id <> expired.old_sensor_id
		               AND NOT (s.id = ANY(c.failed_on)) AND NOT (s.id = ANY(c.refused_by))
		               AND `+requeueCandidateSQL+`)
		        THEN array_append(c.failed_on, expired.old_sensor_id)
		        ELSE c.failed_on END,
		    attempts = CASE
		        WHEN `+leaseLostRoutedSQL+` AND jsonb_array_length(c.attempts) < `+fmt.Sprint(command.MaxInfraAttempts)+`
		        THEN c.attempts || jsonb_build_array(jsonb_build_object(
		            'sensor_id', expired.old_sensor_id, 'class', 'infra.sensor_offline', 'at', NOW(),
		            'counted', NOT (`+offlineWaitSQL+`)))
		        ELSE c.attempts END
		FROM (
			SELECT commands.id, commands.sensor_id AS old_sensor_id, commands.lease_epoch AS old_epoch,
			       EXISTS (SELECT 1 FROM sensors s
			               WHERE s.id = commands.sensor_id AND s.tenant_id = commands.tenant_id
			                 AND s.health = 'offline') AS holder_offline,
			       COALESCE((SELECT s.name FROM sensors s
			                 WHERE s.id = commands.sensor_id AND s.tenant_id = commands.tenant_id), '') AS holder_name
			FROM commands
			WHERE status IN ('acknowledged', 'running')
			  AND lease_expires_at IS NOT NULL
			  AND lease_expires_at < NOW()
			FOR UPDATE SKIP LOCKED
		) expired
		WHERE c.id = expired.id
		RETURNING c.id, c.tenant_id, expired.old_sensor_id, expired.old_epoch`,
		command.LeaseExpiredMessage, command.SensorOfflineWaitMessage, command.PinnedSensorGoneMessage)
	if err != nil {
		return nil, fmt.Errorf("failed to re-queue commands with an expired lease: %w", err)
	}
	return r.collectRequeued(rows)
}

// ExtendExpiredLeases gives every held command whose lease ran out within
// maxAge one more lease, from now (command.LeaseExtender). It runs instead of
// RequeueExpiredLeases on the first recovery pass after a platform gap: the
// holders could not renew while the platform was away. The epoch, the
// holder and the dispatch attempts stay as they are, so a holder that is
// really gone loses the command one lease later, as usual.
func (r *CommandRepository) ExtendExpiredLeases(ctx context.Context, maxAge time.Duration) (int64, error) {
	if maxAge <= 0 {
		return 0, nil
	}
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands c
		SET lease_expires_at = NOW() + make_interval(secs => $1)
		FROM (
			SELECT id FROM commands
			WHERE status IN ('acknowledged', 'running')
			  AND lease_expires_at IS NOT NULL
			  AND lease_expires_at < NOW()
			  AND lease_expires_at >= NOW() - make_interval(secs => $2)
			FOR UPDATE SKIP LOCKED
		) expired
		WHERE c.id = expired.id`,
		r.leaseSeconds(), maxAge.Seconds())
	if err != nil {
		return 0, fmt.Errorf("failed to extend expired command leases: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to read rows affected: %w", err)
	}
	return n, nil
}

// pinnedGoneSQL is true for a command addressed to one sensor on purpose
// whose sensor no longer exists.
const pinnedGoneSQL = `(c.pinned_sensor_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sensors s WHERE s.id = c.pinned_sensor_id))`

// offlineWaitSQL is true for a routed command whose holder is offline and
// that has waited fewer than command.MaxOfflineWaits times: its lost lease
// uses up no dispatch attempt (RequeueExpiredLeases). A shared job or one
// addressed to one sensor is not routed and keeps today's rule.
var offlineWaitSQL = `(` + leaseLostRoutedSQL + ` AND expired.holder_offline
	AND (SELECT count(*) FROM jsonb_array_elements(c.attempts) a
	     WHERE a->>'class' = 'infra.sensor_offline' AND a->>'counted' = 'false') < ` + fmt.Sprint(command.MaxOfflineWaits) + `)`

// leaseLostRoutedSQL is true for a command the platform routed (a scan of
// a run, held by a sensor of the tenant): its lost lease counts against
// the sensor that held it. A command addressed to one sensor on purpose,
// and a shared job, keep going back to where they were.
var leaseLostRoutedSQL = `(` + routedScanWork("c") + ` AND c.is_platform_job = FALSE AND expired.old_sensor_id IS NOT NULL)`

// collectRequeued reads the (id, tenant, old sensor, old epoch) rows of a
// re-queue statement and wakes each tenant's streams once.
func (r *CommandRepository) collectRequeued(rows *sql.Rows) ([]command.RequeuedCommand, error) {
	defer rows.Close()
	var out []command.RequeuedCommand
	for rows.Next() {
		var id, tenant string
		var sensor *string
		var epoch int
		if err := rows.Scan(&id, &tenant, &sensor, &epoch); err != nil {
			return nil, fmt.Errorf("failed to scan re-queued command: %w", err)
		}
		rq := command.RequeuedCommand{Epoch: epoch}
		var err error
		if rq.ID, err = shared.IDFromString(id); err != nil {
			continue
		}
		if rq.TenantID, err = shared.IDFromString(tenant); err != nil {
			continue
		}
		if sensor != nil {
			if sid, err := shared.IDFromString(*sensor); err == nil {
				rq.SensorID = &sid
			}
		}
		out = append(out, rq)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate re-queued commands: %w", err)
	}
	woken := map[shared.ID]bool{}
	for _, rq := range out {
		if !woken[rq.TenantID] {
			woken[rq.TenantID] = true
			r.changedTenant(rq.TenantID)
		}
	}
	return out, nil
}

// ReleaseHeldBySensor takes back every tenant command sensorID holds under a
// lease (acknowledged or running), at once, for a sensor that was revoked or
// disabled (RFC-040 §5.2). Routed scan work goes back to pending, unpinned,
// its zone kept, with requeueMessage, and does not count as a dispatch
// attempt (the sensor was withdrawn, the command did nothing wrong). Any
// other command was addressed to that sensor only, so it is failed with
// failMessage. Both clear the lease, and neither is held by the sensor in
// the state it held it in any more, so whatever the old holder sends later
// fails the fence of FencedUpdate (sensor, state and lease epoch); the next
// claim starts a new epoch, as after a lease expiry.
func (r *CommandRepository) ReleaseHeldBySensor(ctx context.Context, tenantID, sensorID shared.ID, requeueMessage, failMessage string) ([]command.ReleasedCommand, error) {
	rows, err := r.db.QueryContext(ctx, `
		UPDATE commands c
		SET status = CASE WHEN held.routed THEN 'pending' ELSE 'failed' END,
		    sensor_id = CASE WHEN held.routed THEN NULL ELSE c.sensor_id END,
		    acknowledged_at = CASE WHEN held.routed THEN NULL ELSE c.acknowledged_at END,
		    started_at = CASE WHEN held.routed THEN NULL ELSE c.started_at END,
		    completed_at = CASE WHEN held.routed THEN NULL ELSE NOW() END,
		    error_message = CASE WHEN held.routed THEN $3 ELSE $4 END,
		    requeue_count = c.requeue_count + CASE WHEN held.routed THEN 1 ELSE 0 END,
		    scheduled_at = CASE WHEN held.routed THEN `+requeueDueSQL("c.")+` ELSE c.scheduled_at END,
		    lease_expires_at = NULL
		FROM (
			SELECT id, status AS old_status, lease_epoch AS old_epoch,
			       (`+routedScanWork("commands")+`) AS routed
			FROM commands
			WHERE tenant_id = $1 AND sensor_id = $2
			  AND status IN ('acknowledged', 'running')
			  AND is_platform_job = FALSE
			FOR UPDATE
		) held
		WHERE c.id = held.id
		RETURNING c.id, c.type, held.old_status, held.old_epoch, held.routed`,
		tenantID.String(), sensorID.String(), requeueMessage, failMessage)
	if err != nil {
		return nil, fmt.Errorf("failed to release the commands of sensor: %w", err)
	}
	defer rows.Close()
	var out []command.ReleasedCommand
	for rows.Next() {
		var id, typ, status string
		var rc command.ReleasedCommand
		if err := rows.Scan(&id, &typ, &status, &rc.Epoch, &rc.Requeued); err != nil {
			return nil, fmt.Errorf("failed to scan released command: %w", err)
		}
		if rc.ID, err = shared.IDFromString(id); err != nil {
			continue
		}
		rc.Type, rc.PrevStatus = command.CommandType(typ), command.CommandStatus(status)
		out = append(out, rc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate released commands: %w", err)
	}
	if len(out) > 0 {
		r.changedTenant(tenantID)
	}
	return out, nil
}

// fencedUpdateSQL applies a sensor-side state change only while the
// command is held by the sensor in the state and lease epoch the caller
// read (fencedUpdateArgs).
const fencedUpdateSQL = `
		UPDATE commands
		SET status = $4::text, error_message = $5, started_at = $6, completed_at = $7,
		    result = $8,
		    lease_expires_at = CASE
		        WHEN $4::text = 'running' THEN NOW() + make_interval(secs => $9)
		        WHEN $4::text IN ('completed', 'failed') THEN NULL
		        ELSE lease_expires_at END
		WHERE id = $1 AND tenant_id = $2 AND sensor_id = $3
		  AND status = $10::text AND lease_epoch = $11`

func (r *CommandRepository) fencedUpdateArgs(cmd *command.Command, expect command.Fence) []any {
	return []any{cmd.ID.String(), cmd.TenantID.String(), expect.SensorID,
		string(cmd.Status), cmd.ErrorMessage, nullTime(cmd.StartedAt), nullTime(cmd.CompletedAt),
		nullJSON(cmd.Result), r.leaseSeconds(),
		string(expect.Status), expect.Epoch}
}

// FencedUpdate is Update for a sensor-side state change: it applies only if
// the command is still held by sensorID in the state and lease epoch the
// caller read (expect). A command that was re-queued, re-claimed or finished
// meanwhile is left untouched and false is returned. A started command's
// lease is renewed.
func (r *CommandRepository) FencedUpdate(ctx context.Context, cmd *command.Command, expect command.Fence) (bool, error) {
	res, err := r.db.ExecContext(ctx, fencedUpdateSQL, r.fencedUpdateArgs(cmd, expect)...)
	if err != nil {
		return false, fmt.Errorf("failed to update command: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read rows affected: %w", err)
	}
	if n > 0 {
		r.changed(cmd)
	}
	return n > 0, nil
}
