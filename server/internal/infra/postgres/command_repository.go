package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// NullableJSON implements driver.Valuer for nullable JSON columns.
// When the underlying data is empty/nil, it returns NULL to the database.
type NullableJSON []byte

// Value implements driver.Valuer interface.
func (n NullableJSON) Value() (driver.Value, error) {
	if len(n) == 0 {
		return nil, nil
	}
	return []byte(n), nil
}

// CommandRepository implements command.Repository using PostgreSQL.
type CommandRepository struct {
	db *DB
	// lease is how long a claim holds without renewal (command_lease.go).
	lease time.Duration
	// notify hears about writes that give or take a sensor's work
	// (command_notify.go); nil: none.
	notify CommandChangeNotifier
	// guard completes every command before it is stored: the web scope of
	// a web job (command_web_scope.go).
	guard command.CreateGuard
	// strongTools says which tools need strong isolation (their jobs carry
	// required_features isolation.strong@1); nil: none does.
	strongTools command.StrongIsolationTools
}

// NewCommandRepository creates a new CommandRepository.
func NewCommandRepository(db *DB) *CommandRepository {
	return &CommandRepository{db: db, lease: command.DefaultLeaseDuration}
}

// Create persists a new command.
func (r *CommandRepository) Create(ctx context.Context, cmd *command.Command) error {
	// The one point every command is created through: a web job gets its
	// web scope here, or is refused, whatever path built it.
	if err := r.guardCreate(ctx, cmd); err != nil {
		return err
	}
	// ...and its host keys: the hosts it holds while it runs, sent to the
	// sensor in its payload so both sides admit it under the same keys.
	if err := command.AssignHostKeys(cmd); err != nil {
		r.releaseGuard(ctx, cmd)
		return err
	}
	query := `
		INSERT INTO commands (
			id, tenant_id, sensor_id, type, priority, payload,
			status, error_message,
			created_at, expires_at, acknowledged_at, started_at, completed_at,
			result, scheduled_at, schedule_id, scan_run_step_id,
			is_platform_job,
			auth_token_hash, auth_token_prefix, auth_token_expires_at,
			queue_priority, queued_at, dispatch_attempts, scan_zone_id,
			host_keys, dispatch_gate, instance_scan_zone_id
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28)
	`

	_, err := r.db.ExecContext(ctx, query,
		cmd.ID.String(),
		cmd.TenantID.String(),
		nullIDString(cmd.SensorID),
		string(cmd.Type),
		string(cmd.Priority),
		cmd.Payload,
		string(cmd.Status),
		cmd.ErrorMessage,
		cmd.CreatedAt,
		nullTime(cmd.ExpiresAt),
		nullTime(cmd.AcknowledgedAt),
		nullTime(cmd.StartedAt),
		nullTime(cmd.CompletedAt),
		nullJSON(cmd.Result),
		nullTime(cmd.ScheduledAt),
		nullIDString(cmd.ScheduleID),
		nullIDString(cmd.StepRunID),
		cmd.IsPlatformJob,
		nullString(cmd.AuthTokenHash),
		nullString(cmd.AuthTokenPrefix),
		nullTime(cmd.AuthTokenExpiresAt),
		cmd.QueuePriority,
		nullTime(cmd.QueuedAt),
		cmd.DispatchAttempts,
		nullIDString(cmd.ScanZoneID),
		hostKeysArg(cmd.HostKeys),
		dispatchGateArg(cmd.DispatchGate),
		nullIDString(cmd.InstanceScanZoneID),
	)

	if err != nil {
		r.releaseGuard(ctx, cmd)
		if isUniqueViolation(err) {
			return shared.NewDomainError("ALREADY_EXISTS", "command already exists", shared.ErrAlreadyExists)
		}
		return fmt.Errorf("failed to create command: %w", err)
	}
	r.changed(cmd)
	return nil
}

// GetByTenantAndID retrieves a command by tenant and ID.
func (r *CommandRepository) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*command.Command, error) {
	query := r.selectQuery() + " WHERE tenant_id = $1 AND id = $2"
	row := r.db.QueryRowContext(ctx, query, tenantID.String(), id.String())
	return r.scanCommand(row)
}

// GetHeldSharedJobForPlatform returns the shared job (is_platform_job) commandID that
// sensorID holds (commands.sensor_id), in whatever tenant it belongs to: a
// shared sensor has no tenant, so the tenant is read from the command row
// and never supplied by the caller. Not found for a tenant job, a job held by
// another sensor, or an unknown id (docs/rfcs/RFC-100-shared-sensors.md §8).
func (r *CommandRepository) GetHeldSharedJobForPlatform(ctx context.Context, sensorID, commandID shared.ID) (*command.Command, error) {
	query := r.selectQuery() + " WHERE id = $1 AND sensor_id = $2 AND is_platform_job = TRUE"
	row := r.db.QueryRowContext(ctx, query, commandID.String(), sensorID.String())
	return r.scanCommand(row)
}

// GetPendingForSensor retrieves pending commands for a sensor.
//
// A command that names a tool (payload "scanner", else "preferred_tool") is
// only returned to a sensor that has that tool (toolClaimPredicate), zoned or
// not: a sensor never receives a scan it would fail with "scanner not found"
// (RFC-030 B5).
//
// A command whose payload carries a non-empty required_capabilities array is
// only returned when every one of those capabilities is present in the polling
// sensor's capabilities. This is the claim-time mirror of the dispatch-time
// capability the validation dispatcher stamps onto a validate command
// (payload.required_capabilities = ["validate"] or ["validate:nuclei"]): it
// stops a non-nuclei sensor race-claiming a nuclei validate job it cannot run.
// A command with no (or an empty) required_capabilities is returned to any
// sensor, preserving the pre-existing behavior for every scan/collect command.
func (r *CommandRepository) GetPendingForSensor(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, capabilities []string, limit int) ([]*command.Command, error) {
	return r.GetPendingForSensorExcluding(ctx, tenantID, sensorID, capabilities, limit, nil)
}

// GetPendingForSensorExcluding is GetPendingForSensor without the commands
// in exclude: the next page of a claim whose first candidates were all
// withheld by checks that run after the query (command.PendingPager), so
// work deeper in the queue the sensor may run is not starved by them.
func (r *CommandRepository) GetPendingForSensorExcluding(ctx context.Context, tenantID shared.ID, sensorID *shared.ID, capabilities []string, limit int, exclude []shared.ID) ([]*command.Command, error) {
	where, args := pendingForSensorWhere(tenantID, sensorID, capabilities)
	if len(exclude) > 0 {
		where += fmt.Sprintf(" AND commands.id <> ALL($%d::uuid[])", len(args)+1)
		args = append(args, pq.Array(commandIDStrings(exclude)))
	}
	query := fairPendingQuery(r.selectQuery(), where, sensorID != nil, limit)

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get pending commands: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return nil, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return commands, nil
}

// pendingForSensorWhere is the poll's predicate for sensorID in tenantID:
// pending and due, pinned to the sensor or unpinned, the zone claim
// predicate, the tool gate, the capability gate and the cloned-identity hold
// (command_cloned_identity.go). A job waiting for a
// scan window is not due (scheduled_at, window_hold.go). Arguments: $1 tenant,
// $2 sensor (when given), then the capabilities.
func pendingForSensorWhere(tenantID shared.ID, sensorID *shared.ID, capabilities []string) (string, []any) {
	return sensorWhere(pendingReadyPredicate, tenantID, sensorID, capabilities)
}

// sensorWhere is ready (a predicate over commands) for sensorID in
// tenantID with the poll's sensor gates (pendingForSensorWhere).
func sensorWhere(ready string, tenantID shared.ID, sensorID *shared.ID, capabilities []string) (string, []any) {
	// A suspended organization's commands are never handed out (its own
	// sensors are refused at authentication already).
	where := `commands.tenant_id = $1 AND ` + ready + ` AND ` + organizationActiveSQL("commands.tenant_id")
	args := []any{tenantID.String()}
	if sensorID != nil {
		where += " AND (commands.sensor_id = $2 OR commands.sensor_id IS NULL) AND " + zoneClaimPredicate("$2") +
			" AND " + toolClaimPredicate("$2") + " AND " + refusedByPredicate("$2") + " AND " + failedOnPredicate("$2") + " AND " + featureClaimPredicate("$2") +
			" AND " + identityNotClonedPredicate("$2")
		args = append(args, sensorID.String())
	} else {
		// No sensor identity: nothing pinned, no zone membership and no tools
		// to prove.
		where += " AND commands.sensor_id IS NULL AND commands.scan_zone_id IS NULL AND " + commandToolSQL + " IS NULL" +
			" AND " + noRequiredFeaturesSQL
	}
	where += " AND " + capabilityClaimPredicate(fmt.Sprintf("$%d", len(args)+1))
	args = append(args, pq.Array(capabilities))
	return where, args
}

// claimAgingSeconds is how long a command waits before it moves up one
// priority class (RFC-046 §11, RFC-030 §5.3: +1 class per 30 minutes).
const claimAgingSeconds = 1800

// fairCandidateWindow bounds the candidates ranked for fairness on one poll:
// the first pending commands in (class, lane, age) order across all
// classes, so the ranking stays cheap on a deep queue.
const fairCandidateWindow = 1000

// claimClassSQL is a command's priority class for dispatch, 1 (critical)
// to 4 (low), raised one class per claimAgingSeconds waited. Aging never
// lifts a command into the critical class, which stays for verification
// work, and a created_at slightly in the future (clock skew between API
// replicas) never lowers one.
var claimClassSQL = fmt.Sprintf(`(CASE commands.priority
		WHEN 'critical' THEN 1
		ELSE GREATEST(2,
			(CASE commands.priority WHEN 'high' THEN 2 WHEN 'normal' THEN 3 ELSE 4 END)
			- LEAST(2, GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (NOW() - commands.created_at)) / %d)::int)))
	END)`, claimAgingSeconds)

// fairPendingQuery orders the commands matching where for dispatch (RFC-046
// §11): by priority class (with aging), short work before long work on the
// claiming sensor while short work used no more than half of its time
// (command_claim_lanes.go), then round-robin across runs (a run's commands
// already held count as served, so a run with nothing running goes before
// one that has jobs running), then age. One large run therefore no longer
// starves a small run queued after it. selectSQL is the repository's column
// list FROM commands; withSensor: where binds the claiming sensor as $2.
func fairPendingQuery(selectSQL, where string, withSensor bool, limit int) string {
	lanes := noLaneCTEs
	if withSensor {
		lanes = laneSensorCTE + `,
		` + laneBusyCTE
	}
	return `
		WITH ` + lanes + `,
		lane_pref AS (SELECT short_s <= long_s AS short_first FROM lane_busy),
		cand AS (
			SELECT commands.id AS c_id,
			       (CASE WHEN commands.priority <> 'critical' AND lane.short AND lane_pref.short_first THEN 2
			             ELSE ` + claimClassSQL + ` END) AS c_cls,
			       (lane.short IS DISTINCT FROM lane_pref.short_first) AS c_lane,
			       commands.created_at AS c_at,
			       COALESCE(commands.payload->>'scan_run_id', commands.id::text) AS c_run
			FROM commands
			CROSS JOIN lane_sensor
			CROSS JOIN lane_pref
			CROSS JOIN LATERAL (SELECT ` + shortJobSQL("commands") + ` AS short) lane
			WHERE ` + where + `
			ORDER BY c_cls, c_lane, c_at
			LIMIT ` + fmt.Sprint(fairCandidateWindow) + `
		), ` + runHeldCTE + `, ranked AS (
			SELECT c_id, c_cls, c_lane, c_at,
			       ROW_NUMBER() OVER (PARTITION BY c_cls, cand.c_run ORDER BY c_at, c_id) + COALESCE(run_held.n, 0) AS c_rn
			FROM cand LEFT JOIN run_held ON run_held.c_run = cand.c_run
		)
		` + selectSQL + `
		JOIN ranked ON ranked.c_id = commands.id
		ORDER BY ranked.c_cls, ranked.c_lane, ranked.c_rn, ranked.c_at, commands.id
		LIMIT ` + fmt.Sprint(limit)
}

// pendingReadyPredicate keeps a command that is waiting and due: pending, not
// expired, not scheduled for later, queued for the organization's own
// sensors (tenantJobPredicate), and part of no scan run that already ended
// (runOpenPredicate).
const pendingReadyPredicate = `commands.status = 'pending'
		AND (commands.expires_at IS NULL OR commands.expires_at > NOW())
		AND ` + tenantJobPredicate + `
		AND ` + scheduledDuePredicate + `
		AND ` + runOpenPredicate + `
		AND ` + hostFreePredicate

// runOpenPredicate keeps a command that belongs to no scan run, or to a run
// of its own tenant that has not ended. Work of a run that ended (completed,
// failed, timed out, canceled, ...) is never handed to a sensor, by poll, by
// id, in a batch or to a shared sensor: otherwise a sensor coming back after
// an outage would run the old run's work next to the scan's next run. The
// run id is read from the payload the platform wrote; a value that is not a
// UUID matches no run (and is not cast, so it never fails the claim).
const runOpenPredicate = `(commands.payload->>'scan_run_id' IS NULL OR NOT EXISTS (
			SELECT 1 FROM scan_runs ended_run
			WHERE ended_run.tenant_id = commands.tenant_id
			  AND ended_run.id = CASE WHEN commands.payload->>'scan_run_id' ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
			                          THEN (commands.payload->>'scan_run_id')::uuid END
			  AND ended_run.status IN ` + terminalRunStatusesSQL + `))`

// tenantJobPredicate keeps a command that an organization's own sensor may
// take: never one queued for shared sensors (is_platform_job). The routing
// decision that sent a job to shared sensors is final; the tenant poll, the
// doorbell, the batch claim and the claim by id must not override it, and a
// sensor row of the tenant flagged as shared is no exception here.
const tenantJobPredicate = `NOT COALESCE(commands.is_platform_job, FALSE)`

// scheduledDuePredicate keeps a command that is not scheduled for later: a
// job deferred to its scan window's next opening (window_hold.go) is not
// offered or claimable, by poll or by id, before then.
const scheduledDuePredicate = `(commands.scheduled_at IS NULL OR commands.scheduled_at <= NOW())`

// hostFreePredicate keeps a command whose hosts are free: it carries no host
// keys, or no other acknowledged or running command of its tenant holds a
// key it conflicts with and has not released (platform-side per-host
// politeness, research/49 §3.12.3; a running command frees each host as its
// targets settle, research/130): the same name or address, or an address and
// a range scan of the same /24 (IPv6 /120) bucket, in either direction
// (command.HostKeyConflicts, RFC-088 §6). A claim re-checks it under
// advisory locks on the keys (lockHostKeys), so two sensors never take
// overlapping hosts at once.
const hostFreePredicate = `(commands.host_keys IS NULL OR NOT EXISTS (
			SELECT 1 FROM commands hk
			WHERE hk.tenant_id = commands.tenant_id
			  AND hk.id <> commands.id
			  AND hk.host_keys IS NOT NULL
			  AND hk.status IN ('acknowledged', 'running')
			  AND hk.host_keys && ` + hostKeyConflictsSQL + `
			  AND ` + holdsUnsettledSQL + `))`

// holdsUnsettledSQL: holder hk still holds a key that conflicts with the
// command: one its settled targets have not released (settled_host_keys,
// research/130). The GIN probe above (&&) narrows the holders first; this
// only looks at those.
const holdsUnsettledSQL = `(hk.settled_host_keys IS NULL OR EXISTS (
				SELECT 1 FROM unnest(` + hostKeyConflictsSQL + `) AS ck
				WHERE ck = ANY(hk.host_keys) AND ck <> ALL(hk.settled_host_keys)))`

// hostKeyConflictsSQL is command.HostKeyConflicts of commands.host_keys: an
// "in:" bucket marker becomes the "net:" key of its bucket, a "net:" key adds
// the "in:" marker of its bucket, every other key stays.
const hostKeyConflictsSQL = `ARRAY(
				SELECT CASE WHEN k LIKE 'in:%' THEN 'net:' || substr(k, 4) ELSE k END
				FROM unnest(commands.host_keys) AS k
				UNION ALL
				SELECT 'in:' || substr(k, 5) FROM unnest(commands.host_keys) AS k WHERE k LIKE 'net:%')`

// capabilityClaimPredicate is the capability gate: keep a command only if it
// declares no required capabilities, or every required capability is one the
// sensor (bound to capsParam, a text[]) advertises.
// jsonb_typeof(...) IS DISTINCT FROM 'array' covers a missing key (SQL NULL)
// and any malformed value, so those always pass through as unscoped.
func capabilityClaimPredicate(capsParam string) string {
	return `(
			jsonb_typeof(commands.payload->'required_capabilities') IS DISTINCT FROM 'array'
			OR NOT EXISTS (
				SELECT 1
				FROM jsonb_array_elements_text(commands.payload->'required_capabilities') AS rc(cap)
				WHERE rc.cap <> ALL(COALESCE(` + capsParam + `::text[], ARRAY[]::text[]))
			)
		)`
}

// noRequiredFeaturesSQL keeps a command that requires no sensor feature
// (payload required_features missing, not an array, or empty).
const noRequiredFeaturesSQL = `(jsonb_typeof(commands.payload->'` + command.PayloadKeyRequiredFeatures + `') IS DISTINCT FROM 'array'
			OR jsonb_array_length(commands.payload->'` + command.PayloadKeyRequiredFeatures + `') = 0)`

// featureClaimPredicate is the feature gate: keep a command only if it
// requires no feature (payload required_features), or the sensor bound to
// sensorParam (same tenant as the command) REPORTED every one of them
// (sensors.reported_capabilities). What an administrator declared never
// counts: a feature such as net.confined@1 is something the sensor's
// runtime enforces, so only the sensor can say it has it.
func featureClaimPredicate(sensorParam string) string {
	return `(
			` + noRequiredFeaturesSQL + `
			OR NOT EXISTS (
				SELECT 1
				FROM jsonb_array_elements_text(commands.payload->'` + command.PayloadKeyRequiredFeatures + `') AS rf(feature)
				WHERE NOT EXISTS (
					SELECT 1 FROM sensors fs
					WHERE fs.id = ` + sensorParam + `
					  AND fs.tenant_id = commands.tenant_id
					  AND rf.feature = ANY(COALESCE(fs.reported_capabilities, ARRAY[]::text[]))
				)
			)
		)`
}

// PendingWorkForSensor is the heartbeat doorbell's read (RFC-023 §9.2a): how
// many commands the sensor could claim right now (capped at limit), and a
// fingerprint of its zone assignments, in one statement.
//
// "Could claim" is exactly what the poll (GetPendingForSensor) would offer:
// pinned to the sensor or unpinned, ready, zone claim predicate, tool gate,
// capability gate. The query only splits the poll's (sensor_id = $2 OR sensor_id IS NULL)
// into two counts so each half is an index range on idx_commands_pending_poll
// / idx_commands_pending_unassigned instead of a filter over every pending row
// of the tenant, and pre-filters unpinned zone commands to the sensor's zones
// once (a condition the zone claim predicate implies) instead of running that
// predicate's subquery per row. The predicate itself is still applied as-is.
func (r *CommandRepository) PendingWorkForSensor(ctx context.Context, tenantID, sensorID shared.ID, capabilities []string, limit int) (sensordom.PendingWork, error) {
	if limit <= 0 {
		limit = 1
	}
	claimable := pendingReadyPredicate + `
		AND ` + zoneClaimPredicate("$2") + `
		AND ` + toolClaimPredicate("$2") + `
		AND ` + refusedByPredicate("$2") + `
		AND ` + failedOnPredicate("$2") + `
		AND ` + featureClaimPredicate("$2") + `
		AND ` + identityNotClonedPredicate("$2") + `
		AND ` + capabilityClaimPredicate("$3")
	query := `
		SELECT
			LEAST($4::int,
				(SELECT count(*) FROM (
					SELECT 1 FROM commands
					WHERE commands.tenant_id = $1 AND commands.sensor_id = $2
					  AND ` + claimable + `
					LIMIT $4) pinned)
				+
				(SELECT count(*) FROM (
					SELECT 1 FROM commands
					WHERE commands.tenant_id = $1 AND commands.sensor_id IS NULL
					  AND (commands.scan_zone_id IS NULL OR commands.scan_zone_id = ANY(ARRAY(
						SELECT m.zone_id FROM scan_zone_sensors m
						WHERE m.tenant_id = $1 AND m.sensor_id = $2)))
					  AND ` + claimable + `
					LIMIT $4) unpinned)
			) AS pending,
			(SELECT count(*) FROM (
				SELECT 1 FROM commands
				WHERE commands.tenant_id = $1 AND commands.sensor_id = $2
				  AND commands.status = 'canceled'
				  AND commands.acknowledged_at IS NOT NULL
				  AND COALESCE(commands.completed_at, commands.acknowledged_at) > NOW() - make_interval(secs => $5)
				LIMIT $4) canceled) AS recently_canceled,
			COALESCE((
				SELECT string_agg(z.id::text || '@' || to_char(z.updated_at AT TIME ZONE 'UTC', 'YYYYMMDDHH24MISSUS'), ',' ORDER BY z.id)
				FROM scan_zone_sensors zs
				JOIN scan_zones z ON z.id = zs.zone_id AND z.tenant_id = zs.tenant_id
				WHERE zs.tenant_id = $1 AND zs.sensor_id = $2
			), '') AS zones`

	var out sensordom.PendingWork
	err := r.db.QueryRowContext(ctx, query, tenantID.String(), sensorID.String(), pq.Array(capabilities), limit, r.leaseSeconds()).
		Scan(&out.Count, &out.RecentlyCanceled, &out.ZoneFingerprint)
	if err != nil {
		return sensordom.PendingWork{}, fmt.Errorf("failed to read pending work: %w", err)
	}
	return out, nil
}

// zoneClaimPredicate is the claim-time zone check (RFC-023 D7 layer 2) for
// the sensor bound to sensorParam. A command with no zone keeps the pre-zone
// behavior. A zone-stamped command, pinned or not, is offered only to a
// sensor that is assigned to that zone (same tenant, enforced again here) and
// that has the command's tool: the reaper unpins stuck commands and an
// unassignment unpins pending ones, and neither may release a zone's job to a
// sensor outside the zone.
func zoneClaimPredicate(sensorParam string) string {
	return `(
		commands.scan_zone_id IS NULL
		OR EXISTS (
			SELECT 1
			FROM scan_zone_sensors zs
			JOIN sensors zsn ON zsn.id = zs.sensor_id AND zsn.tenant_id = zs.tenant_id
			WHERE zs.zone_id = commands.scan_zone_id
			  AND zs.tenant_id = commands.tenant_id
			  AND zs.sensor_id = ` + sensorParam + `
			  AND (` + commandToolSQL + ` IS NULL OR ` + commandToolSQL + ` = ANY(` + sensorDispatchTools("zsn") + `))
		)
	)`
}

// commandToolSQL is the tool a command asks for: payload "scanner", else
// "preferred_tool" (a workflow step), NULL when it names none (collect,
// validate and other tool-less commands). The v2 results receiver reads the
// same keys (ingest commandTool).
const commandToolSQL = `COALESCE(NULLIF(commands.payload->>'scanner', ''), NULLIF(commands.payload->>'preferred_tool', ''))`

// sensorDispatchTools is the SQL for the tools dispatch may send the sensor
// aliased alias work for. It is the one place that decides it, for the poll,
// the claim, the heartbeat doorbell and the zone predicate.
//
// It is the tools the sensor VERIFIED: the ones its own probe reported
// installed (heartbeat tools[] or the RFC-033 manifest), which is
// effective_tools (migration 001149). A sensor that never reported has no
// verified tool and gets none (live: a sensor known only from what was typed
// at creation failed 24 trivy commands with "scanner not found: trivy"). The
// sensor grant narrows the tools at admission. The trigger's availability
// check (HasSensorForTool), the selector and the zone router use this same
// expression.
func sensorDispatchTools(alias string) string {
	return alias + `.effective_tools`
}

// toolClaimPredicate is the tool gate (RFC-030 B5): keep a command only if it
// names no tool, or the sensor bound to sensorParam (same tenant as the
// command) has that tool. Unlike the zone predicate it applies to every
// command, so an unzoned nuclei scan is never offered to a sensor without
// nuclei, and a sensor cannot claim one by id either.
func toolClaimPredicate(sensorParam string) string {
	return `(
		` + commandToolSQL + ` IS NULL
		OR EXISTS (
			SELECT 1 FROM sensors ts
			WHERE ts.id = ` + sensorParam + `
			  AND ts.tenant_id = commands.tenant_id
			  AND ` + commandToolSQL + ` = ANY(` + sensorDispatchTools("ts") + `)
		)
	)`
}

// List lists commands with filters and pagination.
func (r *CommandRepository) List(ctx context.Context, filter command.Filter, page pagination.Pagination) (pagination.Result[*command.Command], error) {
	var result pagination.Result[*command.Command]

	baseQuery := r.selectQuery()
	countQuery := "SELECT COUNT(*) FROM commands"
	whereClause, args := r.buildWhereClause(filter)

	if whereClause != "" {
		baseQuery += " WHERE " + whereClause
		countQuery += " WHERE " + whereClause
	}

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return result, fmt.Errorf("failed to count commands: %w", err)
	}

	// Apply pagination
	offset := (page.Page - 1) * page.PerPage
	baseQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d OFFSET %d", page.PerPage, offset)

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return result, fmt.Errorf("failed to list commands: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return result, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}

	return pagination.NewResult(commands, total, page), nil
}

// ClaimForSensor atomically acknowledges a still-pending command for the given
// sensor. The status='pending' guard makes the claim a no-op (0 rows) if another
// poller already acknowledged it, so two sensors polling the same unassigned
// command can't both proceed (double dispatch).
//
// The zone predicate, the tool gate, the capability gate and the feature
// gate are the same as the poll's (RFC-023 layer 2, RFC-030 B5, RFC-052 §3): a sensor cannot
// acknowledge, by id, a command it would never have been offered. The
// capabilities are the sensor's stored effective capabilities, which the poll
// also uses.
func (r *CommandRepository) ClaimForSensor(ctx context.Context, tenantID, commandID shared.ID, sensorID string) (bool, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("failed to claim command: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockHostKeys(ctx, tx, tenantID, []string{commandID.String()}); err != nil {
		return false, err
	}
	// A claim by id takes a scan only into a free slot of the sensor, as a
	// claim-N does (capToFreeSlots, under the same per-sensor lock): a
	// sensor cannot hold more of its organization's scans than it runs by
	// claiming them one by one or in parallel.
	sid, err := shared.IDFromString(sensorID)
	if err != nil {
		return false, nil
	}
	if want, err := capToFreeSlots(ctx, tx, tenantID, sid, []string{commandID.String()}); err != nil || len(want) == 0 {
		return false, err
	}
	query := `
		UPDATE commands
		SET status = 'acknowledged', sensor_id = $3, acknowledged_at = NOW(),
		    pinned_sensor_id = ` + pinnedOnClaimSQL("commands") + `,
		    lease_epoch = lease_epoch + 1, window_hold = NULL, window_closed_at = NULL,
		    ` + clearProgressSQL + `,
		    lease_expires_at = NOW() + make_interval(secs => $4)
		WHERE id = $1 AND tenant_id = $2 AND status = 'pending'
		  -- an expired command is the expiry pass's, never a sensor's
		  AND (expires_at IS NULL OR expires_at > NOW())
		  AND (sensor_id IS NULL OR sensor_id = $3)
		  AND ` + tenantJobPredicate + `
		  AND ` + zoneClaimPredicate("$3") + `
		  AND ` + toolClaimPredicate("$3") + `
		  AND ` + capabilityClaimPredicate(claimSensorCapabilities) + `
		  AND ` + refusedByPredicate("$3") + `
		  AND ` + failedOnPredicate("$3") + `
		  AND ` + featureClaimPredicate("$3") + `
		  AND ` + identityNotClonedPredicate("$3") + `
		  AND ` + scheduledDuePredicate + `
		  AND ` + runOpenPredicate + `
		  AND ` + hostFreePredicate + `
	`
	result, err := tx.ExecContext(ctx, query, commandID.String(), tenantID.String(), sensorID, r.leaseSeconds())
	if err != nil {
		return false, fmt.Errorf("failed to claim command: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read rows affected: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to claim command: %w", err)
	}
	return rowsAffected > 0, nil
}

// lockHostKeys takes a transaction advisory lock on every host key of the
// given commands of tenantID, in key order, so claims of commands that share
// a host run one after the other: the second sees the first one's claim and
// the host-free predicate holds it back. An address's bucket marker and a
// range key of the same bucket take one lock (command.HostKeyLock), so an
// address chunk and a range chunk of one bucket are serialized too.
// Commands without host keys take no lock.
func lockHostKeys(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []string) error {
	_, err := tx.ExecContext(ctx, `
		SELECT count(pg_advisory_xact_lock(hashtextextended('host|' || $1 || '|' || keys.k, 0)))
		FROM (
			SELECT DISTINCT CASE WHEN k LIKE 'in:%' THEN 'b:' || substr(k, 4)
			                     WHEN k LIKE 'net:%' THEN 'b:' || substr(k, 5)
			                     ELSE k END AS k
			FROM commands c, unnest(c.host_keys) AS k
			WHERE c.tenant_id = $1 AND c.id = ANY($2::uuid[]) AND c.host_keys IS NOT NULL
			ORDER BY 1
		) keys`, tenantID.String(), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("failed to lock command hosts: %w", err)
	}
	return nil
}

// dropSharedHosts keeps, in order, the ids whose host keys do not conflict
// with an earlier kept id's (command.HostKeyConflicts): one batch claim
// never takes two commands for one host, or a range and an address in it.
func dropSharedHosts(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT c.id, c.host_keys FROM commands c
		WHERE c.tenant_id = $1 AND c.id = ANY($2::uuid[]) AND c.host_keys IS NOT NULL`,
		tenantID.String(), pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("failed to read command hosts: %w", err)
	}
	defer rows.Close()
	keysOf := map[string][]string{}
	for rows.Next() {
		var id string
		var keys []string
		if err := rows.Scan(&id, pq.Array(&keys)); err != nil {
			return nil, fmt.Errorf("failed to read command hosts: %w", err)
		}
		keysOf[id] = keys
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read command hosts: %w", err)
	}
	if len(keysOf) == 0 {
		return ids, nil
	}
	held := map[string]bool{}
	out := make([]string, 0, len(ids))
next:
	for _, id := range ids {
		for _, k := range command.HostKeyConflicts(keysOf[id]) {
			if held[k] {
				continue next
			}
		}
		for _, k := range keysOf[id] {
			held[k] = true
		}
		out = append(out, id)
	}
	return out, nil
}

// claimedIDs runs a claim statement in tx and reads the ids it returned.
func claimedIDs(ctx context.Context, tx *sql.Tx, query string, args []any, capacity int) ([]shared.ID, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to claim commands: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, capacity)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan claimed command: %w", err)
		}
		if cid, err := shared.IDFromString(id); err == nil {
			out = append(out, cid)
		}
	}
	return out, rows.Err()
}

// hostKeysArg stores an empty host key list as NULL.
func hostKeysArg(xs []string) any {
	if len(xs) == 0 {
		return nil
	}
	return pq.Array(xs)
}

// claimSensorCapabilities is the claiming sensor's (bound to $3, same tenant
// as the command) effective capabilities, for the capability gate of a claim
// by id. A sensor of another tenant has none.
const claimSensorCapabilities = `(SELECT cs.effective_capabilities FROM sensors cs
			WHERE cs.id = $3 AND cs.tenant_id = commands.tenant_id)`

var _ command.BatchClaimer = (*CommandRepository)(nil)

// ClaimManyForSensor acknowledges for sensorID those of ids that are still
// claimable by it, in one statement. The candidate rows are locked with FOR
// UPDATE SKIP LOCKED, so two sensors claiming at once take disjoint sets and
// never wait on each other; the gates are the poll's (tenant, pinning, zone,
// tool, capability), re-checked at claim time because the ids came from an
// earlier read. A command of another tenant is never claimed, whatever id is
// passed.
func (r *CommandRepository) ClaimManyForSensor(ctx context.Context, tenantID, sensorID shared.ID, capabilities []string, ids []shared.ID) ([]shared.ID, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	want := make([]string, len(ids))
	for i, id := range ids {
		want[i] = id.String()
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to claim commands: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockHostKeys(ctx, tx, tenantID, want); err != nil {
		return nil, err
	}
	if want, err = dropSharedHosts(ctx, tx, tenantID, want); err != nil {
		return nil, err
	}
	if want, err = capToFreeSlots(ctx, tx, tenantID, sensorID, want); err != nil {
		return nil, err
	}
	if len(want) == 0 {
		return nil, nil
	}
	where, args := pendingForSensorWhere(tenantID, &sensorID, capabilities)
	args = append(args, pq.Array(want), r.leaseSeconds())
	idsParam, leaseParam := fmt.Sprintf("$%d", len(args)-1), fmt.Sprintf("$%d", len(args))
	query := `
		UPDATE commands c
		SET status = 'acknowledged', sensor_id = $2, acknowledged_at = NOW(),
		    pinned_sensor_id = ` + pinnedOnClaimSQL("c") + `,
		    lease_epoch = c.lease_epoch + 1, window_hold = NULL, window_closed_at = NULL,
		    ` + clearProgressSQL + `,
		    lease_expires_at = NOW() + make_interval(secs => ` + leaseParam + `)
		WHERE c.id IN (
			SELECT commands.id FROM commands
			WHERE ` + where + `
			  AND commands.id = ANY(` + idsParam + `::uuid[])
			FOR UPDATE SKIP LOCKED
		)
		  AND c.tenant_id = $1 AND c.status = 'pending'
		RETURNING c.id`
	out, err := claimedIDs(ctx, tx, query, args, len(ids))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to claim commands: %w", err)
	}
	return out, nil
}

// CountHeldScans counts the scan commands sensorID holds in tenantID.
func (r *CommandRepository) CountHeldScans(ctx context.Context, tenantID, sensorID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `
		SELECT count(*) FROM commands
		WHERE tenant_id = $1 AND sensor_id = $2 AND type = 'scan'
		  AND status IN ('acknowledged', 'running')`,
		tenantID.String(), sensorID.String()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("failed to count held commands: %w", err)
	}
	return n, nil
}

// Update updates a command.
func (r *CommandRepository) Update(ctx context.Context, cmd *command.Command) error {
	query := `
		UPDATE commands
		SET sensor_id = $2, type = $3, priority = $4, payload = $5,
		    status = $6, error_message = $7,
		    expires_at = $8, acknowledged_at = $9, started_at = $10, completed_at = $11,
		    result = $12, scheduled_at = $13, schedule_id = $14,
		    is_platform_job = $15,
		    auth_token_hash = $16, auth_token_prefix = $17, auth_token_expires_at = $18,
		    queue_priority = $19, queued_at = $20, dispatch_attempts = $21
		WHERE id = $1 AND tenant_id = $22
	`

	result, err := r.db.ExecContext(ctx, query,
		cmd.ID.String(),
		nullIDString(cmd.SensorID),
		string(cmd.Type),
		string(cmd.Priority),
		cmd.Payload,
		string(cmd.Status),
		cmd.ErrorMessage,
		nullTime(cmd.ExpiresAt),
		nullTime(cmd.AcknowledgedAt),
		nullTime(cmd.StartedAt),
		nullTime(cmd.CompletedAt),
		nullJSON(cmd.Result),
		nullTime(cmd.ScheduledAt),
		nullIDString(cmd.ScheduleID),
		cmd.IsPlatformJob,
		nullString(cmd.AuthTokenHash),
		nullString(cmd.AuthTokenPrefix),
		nullTime(cmd.AuthTokenExpiresAt),
		cmd.QueuePriority,
		nullTime(cmd.QueuedAt),
		cmd.DispatchAttempts,
		cmd.TenantID.String(),
	)

	if err != nil {
		return fmt.Errorf("failed to update command: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return shared.ErrNotFound
	}
	r.changed(cmd)
	return nil
}

// Delete deletes a command of tenantID. A command of another tenant is not
// found.
func (r *CommandRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	query := "DELETE FROM commands WHERE tenant_id = $1 AND id = $2"
	result, err := r.db.ExecContext(ctx, query, tenantID.String(), id.String())
	if err != nil {
		return fmt.Errorf("failed to delete command: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		return shared.ErrNotFound
	}

	return nil
}

func (r *CommandRepository) selectQuery() string {
	return `
		SELECT id, tenant_id, sensor_id, type, priority, payload,
		       status, error_message,
		       created_at, expires_at, acknowledged_at, started_at, completed_at,
		       result, scheduled_at, schedule_id, scan_run_step_id,
		       is_platform_job,
		       auth_token_hash, auth_token_prefix, auth_token_expires_at,
		       queue_priority, queued_at, dispatch_attempts, scan_zone_id,
		       lease_epoch, lease_expires_at, dispatch_gate
		FROM commands
	`
}

func (r *CommandRepository) buildWhereClause(filter command.Filter) (string, []any) {
	var conditions []string
	var args []any

	if filter.TenantID != nil {
		args = append(args, filter.TenantID.String())
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", len(args)))
	}

	if filter.SensorID != nil {
		args = append(args, filter.SensorID.String())
		conditions = append(conditions, fmt.Sprintf("sensor_id = $%d", len(args)))
	}

	if filter.Type != nil {
		args = append(args, string(*filter.Type))
		conditions = append(conditions, fmt.Sprintf("type = $%d", len(args)))
	}

	if filter.Status != nil {
		args = append(args, string(*filter.Status))
		conditions = append(conditions, fmt.Sprintf("status = $%d", len(args)))
	}

	if filter.Priority != nil {
		args = append(args, string(*filter.Priority))
		conditions = append(conditions, fmt.Sprintf("priority = $%d", len(args)))
	}

	// Platform job filters (v3.2)
	if filter.IsPlatformJob != nil {
		args = append(args, *filter.IsPlatformJob)
		conditions = append(conditions, fmt.Sprintf("is_platform_job = $%d", len(args)))
	}

	if len(conditions) == 0 {
		return "", nil
	}

	return strings.Join(conditions, " AND "), args
}

// scanCommand scans a command from a single row.
func (r *CommandRepository) scanCommand(row *sql.Row) (*command.Command, error) {
	cmd := &command.Command{}
	var (
		id                 string
		tenantID           string
		sensorID           sql.NullString
		cmdType            string
		priority           string
		payload            []byte
		status             string
		expiresAt          sql.NullTime
		acknowledgedAt     sql.NullTime
		startedAt          sql.NullTime
		completedAt        sql.NullTime
		result             []byte
		scheduledAt        sql.NullTime
		scheduleID         sql.NullString
		stepRunID          sql.NullString
		isPlatformJob      bool
		authTokenHash      sql.NullString
		authTokenPrefix    sql.NullString
		authTokenExpiresAt sql.NullTime
		queuePriority      int
		queuedAt           sql.NullTime
		dispatchAttempts   int
		scanZoneID         sql.NullString
		leaseExpiresAt     sql.NullTime
		dispatchGate       []byte
	)

	var errorMessage sql.NullString

	err := scanNullAsZero(row,
		&id,
		&tenantID,
		&sensorID,
		&cmdType,
		&priority,
		&payload,
		&status,
		&errorMessage,
		&cmd.CreatedAt,
		&expiresAt,
		&acknowledgedAt,
		&startedAt,
		&completedAt,
		&result,
		&scheduledAt,
		&scheduleID,
		&stepRunID,
		&isPlatformJob,
		&authTokenHash,
		&authTokenPrefix,
		&authTokenExpiresAt,
		&queuePriority,
		&queuedAt,
		&dispatchAttempts,
		&scanZoneID,
		&cmd.LeaseEpoch,
		&leaseExpiresAt,
		&dispatchGate,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, shared.ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan command: %w", err)
	}

	cmd.ID, _ = shared.IDFromString(id)
	cmd.TenantID, _ = shared.IDFromString(tenantID)
	cmd.Type = command.CommandType(cmdType)
	cmd.Priority = command.CommandPriority(priority)
	cmd.Status = command.CommandStatus(status)
	cmd.Payload = payload
	cmd.ErrorMessage = errorMessage.String
	cmd.IsPlatformJob = isPlatformJob
	cmd.QueuePriority = queuePriority
	cmd.DispatchAttempts = dispatchAttempts

	if sensorID.Valid {
		wid, _ := shared.IDFromString(sensorID.String)
		cmd.SensorID = &wid
	}

	if expiresAt.Valid {
		cmd.ExpiresAt = &expiresAt.Time
	}

	if acknowledgedAt.Valid {
		cmd.AcknowledgedAt = &acknowledgedAt.Time
	}

	if startedAt.Valid {
		cmd.StartedAt = &startedAt.Time
	}

	if completedAt.Valid {
		cmd.CompletedAt = &completedAt.Time
	}

	if len(result) > 0 {
		cmd.Result = result
	}

	if scheduledAt.Valid {
		cmd.ScheduledAt = &scheduledAt.Time
	}

	if scheduleID.Valid {
		sid, _ := shared.IDFromString(scheduleID.String)
		cmd.ScheduleID = &sid
	}

	if stepRunID.Valid {
		srid, _ := shared.IDFromString(stepRunID.String)
		cmd.StepRunID = &srid
	}

	if authTokenHash.Valid {
		cmd.AuthTokenHash = authTokenHash.String
	}

	if authTokenPrefix.Valid {
		cmd.AuthTokenPrefix = authTokenPrefix.String
	}

	if authTokenExpiresAt.Valid {
		cmd.AuthTokenExpiresAt = &authTokenExpiresAt.Time
	}

	if queuedAt.Valid {
		cmd.QueuedAt = &queuedAt.Time
	}

	if leaseExpiresAt.Valid {
		cmd.LeaseExpiresAt = &leaseExpiresAt.Time
	}
	if scanZoneID.Valid {
		zid, _ := shared.IDFromString(scanZoneID.String)
		cmd.ScanZoneID = &zid
	}
	cmd.DispatchGate = decodeDispatchGate(dispatchGate)

	return cmd, nil
}

// scanCommandFromRows scans a command from a result set row.
func (r *CommandRepository) scanCommandFromRows(rows *sql.Rows) (*command.Command, error) {
	cmd := &command.Command{}
	var (
		id                 string
		tenantID           string
		sensorID           sql.NullString
		cmdType            string
		priority           string
		payload            []byte
		status             string
		expiresAt          sql.NullTime
		acknowledgedAt     sql.NullTime
		startedAt          sql.NullTime
		completedAt        sql.NullTime
		result             []byte
		scheduledAt        sql.NullTime
		scheduleID         sql.NullString
		stepRunID          sql.NullString
		isPlatformJob      bool
		authTokenHash      sql.NullString
		authTokenPrefix    sql.NullString
		authTokenExpiresAt sql.NullTime
		queuePriority      int
		queuedAt           sql.NullTime
		dispatchAttempts   int
		scanZoneID         sql.NullString
		leaseExpiresAt     sql.NullTime
		dispatchGate       []byte
	)

	var errorMessage sql.NullString

	err := scanNullAsZero(rows,
		&id,
		&tenantID,
		&sensorID,
		&cmdType,
		&priority,
		&payload,
		&status,
		&errorMessage,
		&cmd.CreatedAt,
		&expiresAt,
		&acknowledgedAt,
		&startedAt,
		&completedAt,
		&result,
		&scheduledAt,
		&scheduleID,
		&stepRunID,
		&isPlatformJob,
		&authTokenHash,
		&authTokenPrefix,
		&authTokenExpiresAt,
		&queuePriority,
		&queuedAt,
		&dispatchAttempts,
		&scanZoneID,
		&cmd.LeaseEpoch,
		&leaseExpiresAt,
		&dispatchGate,
	)

	if err != nil {
		return nil, fmt.Errorf("failed to scan command: %w", err)
	}

	cmd.ID, _ = shared.IDFromString(id)
	cmd.TenantID, _ = shared.IDFromString(tenantID)
	cmd.Type = command.CommandType(cmdType)
	cmd.Priority = command.CommandPriority(priority)
	cmd.Status = command.CommandStatus(status)
	cmd.Payload = payload
	cmd.ErrorMessage = errorMessage.String
	cmd.IsPlatformJob = isPlatformJob
	cmd.QueuePriority = queuePriority
	cmd.DispatchAttempts = dispatchAttempts

	if sensorID.Valid {
		wid, _ := shared.IDFromString(sensorID.String)
		cmd.SensorID = &wid
	}

	if expiresAt.Valid {
		cmd.ExpiresAt = &expiresAt.Time
	}

	if acknowledgedAt.Valid {
		cmd.AcknowledgedAt = &acknowledgedAt.Time
	}

	if startedAt.Valid {
		cmd.StartedAt = &startedAt.Time
	}

	if completedAt.Valid {
		cmd.CompletedAt = &completedAt.Time
	}

	if len(result) > 0 {
		cmd.Result = result
	}

	if scheduledAt.Valid {
		cmd.ScheduledAt = &scheduledAt.Time
	}

	if scheduleID.Valid {
		sid, _ := shared.IDFromString(scheduleID.String)
		cmd.ScheduleID = &sid
	}

	if stepRunID.Valid {
		srid, _ := shared.IDFromString(stepRunID.String)
		cmd.StepRunID = &srid
	}

	if authTokenHash.Valid {
		cmd.AuthTokenHash = authTokenHash.String
	}

	if authTokenPrefix.Valid {
		cmd.AuthTokenPrefix = authTokenPrefix.String
	}

	if authTokenExpiresAt.Valid {
		cmd.AuthTokenExpiresAt = &authTokenExpiresAt.Time
	}

	if queuedAt.Valid {
		cmd.QueuedAt = &queuedAt.Time
	}

	if leaseExpiresAt.Valid {
		cmd.LeaseExpiresAt = &leaseExpiresAt.Time
	}
	if scanZoneID.Valid {
		zid, _ := shared.IDFromString(scanZoneID.String)
		cmd.ScanZoneID = &zid
	}
	cmd.DispatchGate = decodeDispatchGate(dispatchGate)

	return cmd, nil
}

// Helper functions for null handling
func nullIDString(id *shared.ID) sql.NullString {
	if id == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: id.String(), Valid: true}
}

func nullJSON(data json.RawMessage) NullableJSON {
	return NullableJSON(data)
}

// FindExpired finds commands that have expired but not yet marked as expired.
func (r *CommandRepository) FindExpired(ctx context.Context) ([]*command.Command, error) {
	query := r.selectQuery() + `
		WHERE status IN ('pending', 'acknowledged')
		AND expires_at IS NOT NULL
		AND expires_at < NOW()
		ORDER BY expires_at ASC
		LIMIT 100
	`

	rows, err := r.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to find expired commands: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return nil, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return commands, nil
}

// =============================================================================
// Helper functions for platform job fields
// =============================================================================

func nullInt(i int) sql.NullInt32 {
	if i == 0 {
		return sql.NullInt32{}
	}
	//nolint:gosec // G115: used for HTTP status codes which are always within int32 range
	return sql.NullInt32{Int32: int32(i), Valid: true}
}

// =============================================================================
// Platform Job Queue Methods (v3.2)
// =============================================================================

// CountActivePlatformJobsByTenant counts active platform jobs for a tenant.
func (r *CommandRepository) CountActivePlatformJobsByTenant(ctx context.Context, tenantID shared.ID) (int, error) {
	query := `
		SELECT COUNT(*)
		FROM commands
		WHERE tenant_id = $1
		AND is_platform_job = TRUE
		AND status IN ('acknowledged', 'running')
	`
	var count int
	err := r.db.QueryRowContext(ctx, query, tenantID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count active platform jobs: %w", err)
	}
	return count, nil
}

// CountQueuedPlatformJobsByTenant counts queued (pending, not dispatched) platform jobs for a tenant.
func (r *CommandRepository) CountQueuedPlatformJobsByTenant(ctx context.Context, tenantID shared.ID) (int, error) {
	query := `
		SELECT COUNT(*)
		FROM commands
		WHERE tenant_id = $1
		AND is_platform_job = TRUE
		AND status = 'pending'
	`
	var count int
	err := r.db.QueryRowContext(ctx, query, tenantID.String()).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count queued platform jobs: %w", err)
	}
	return count, nil
}

// CountQueuedPlatformJobs counts all queued platform jobs across all tenants.
func (r *CommandRepository) CountQueuedPlatformJobs(ctx context.Context) (int, error) {
	query := `
		SELECT COUNT(*)
		FROM commands
		WHERE is_platform_job = TRUE
		AND status = 'pending'
	`
	var count int
	err := r.db.QueryRowContext(ctx, query).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count queued platform jobs: %w", err)
	}
	return count, nil
}

// GetQueuedPlatformJobs retrieves queued platform jobs ordered by priority.
func (r *CommandRepository) GetQueuedPlatformJobs(ctx context.Context, limit int) ([]*command.Command, error) {
	query := r.selectQuery() + `
		WHERE is_platform_job = TRUE
		AND status = 'pending'
		ORDER BY queue_priority DESC, queued_at ASC
		LIMIT $1
	`

	rows, err := r.db.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to get queued platform jobs: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return nil, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return commands, nil
}

// UpdateQueuePriorities recalculates queue priorities for all pending platform jobs.
func (r *CommandRepository) UpdateQueuePriorities(ctx context.Context) (int64, error) {
	query := `
		UPDATE commands
		SET queue_priority = calculate_queue_priority(priority, queued_at, tenant_id)
		WHERE is_platform_job = TRUE
		AND status = 'pending'
	`

	result, err := r.db.ExecContext(ctx, query)
	if err != nil {
		return 0, fmt.Errorf("failed to update queue priorities: %w", err)
	}

	rowsAffected, _ := result.RowsAffected()
	return rowsAffected, nil
}

// RecoverStuckJobs returns stuck platform jobs to the queue.
// Uses a database function for atomic recovery.
//
// maxRetries used to be accepted and dropped on the floor: only the threshold
// was bound and the SQL hardcoded `dispatch_attempts < 3`. See migration
// 000200, which also fixes the WHERE clause that made the function unable to
// match any row at all.
func (r *CommandRepository) RecoverStuckJobs(ctx context.Context, stuckThresholdMinutes int, maxRetries int) (int64, error) {
	query := `SELECT recover_stuck_platform_jobs($1::INTEGER, $2::INTEGER)`

	var recovered int64
	err := r.db.QueryRowContext(ctx, query, stuckThresholdMinutes, maxRetries).Scan(&recovered)
	if err != nil {
		return 0, fmt.Errorf("failed to recover stuck platform jobs: %w", err)
	}

	return recovered, nil
}

// FindQueueExpiredPlatformJobs returns platform jobs still waiting in the queue
// past maxQueueMinutes, so the caller can expire them *and* tell the owning
// scan run why.
//
// This deliberately returns rows instead of expiring them. The previous
// ExpireOldPlatformJobs was a raw UPDATE flipping the rows to 'expired'
// in place — the same silent-expiry mistake ExpireOldCommands made for tenant
// commands. Platform jobs are created by scan/scan workflow dispatch with a
// scan_run_id + step_key payload and no expires_at, so FindExpired never
// sees them; the raw UPDATE was the only thing that ever reaped them, and it
// notified nobody. The step stayed 'queued' until ScanTimeoutController
// eventually reported a generic timeout instead of "expired in queue".
// app/command.ExpirationChecker owns the expiry now and calls
// scanrun.OnStepFailed.
func (r *CommandRepository) FindQueueExpiredPlatformJobs(ctx context.Context, maxQueueMinutes int) ([]*command.Command, error) {
	query := r.selectQuery() + `
		WHERE is_platform_job = TRUE
		AND status = 'pending'
		AND queued_at IS NOT NULL
		AND queued_at < NOW() - ($1 || ' minutes')::INTERVAL
		-- A shared job a lease loss, a release or a refusal put back waits
		-- the limit again from then (its last 'requeued' event).
		AND NOT EXISTS (
			SELECT 1 FROM command_events e
			WHERE e.command_id = commands.id AND e.event = 'requeued'
			  AND e.created_at >= NOW() - ($1 || ' minutes')::INTERVAL)
		ORDER BY queued_at ASC
		LIMIT 100
	`

	rows, err := r.db.QueryContext(ctx, query, maxQueueMinutes)
	if err != nil {
		return nil, fmt.Errorf("failed to find queue-expired platform jobs: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return nil, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return commands, nil
}

// ExpireIfUnchanged expires a command the expiration checker read earlier, but
// only if the row has not moved since: the status, sensor assignments, expiry
// and queue time must still be the ones in the snapshot. Without the condition
// the checker wrote its stale snapshot back over a command a sensor had just
// started or completed, and two replicas both expired the same row and both
// failed its workflow step.
func (r *CommandRepository) ExpireIfUnchanged(ctx context.Context, cmd *command.Command, errorMessage string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands
		SET status = 'expired', error_message = $3
		WHERE id = $1 AND tenant_id = $2
		  AND status = $4
		  AND sensor_id IS NOT DISTINCT FROM $5
		  AND expires_at IS NOT DISTINCT FROM $6
		  AND queued_at IS NOT DISTINCT FROM $7`,
		cmd.ID.String(), cmd.TenantID.String(), errorMessage,
		string(cmd.Status),
		nullIDString(cmd.SensorID),
		nullTime(cmd.ExpiresAt),
		nullTime(cmd.QueuedAt),
	)
	if err != nil {
		return false, fmt.Errorf("expire command: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("expire command: %w", err)
	}
	return n == 1, nil
}

// ListPlatformJobsByTenant lists platform jobs for a tenant with pagination.
func (r *CommandRepository) ListPlatformJobsByTenant(ctx context.Context, tenantID shared.ID, page pagination.Pagination) (pagination.Result[*command.Command], error) {
	var result pagination.Result[*command.Command]

	baseQuery := r.selectQuery() + " WHERE tenant_id = $1 AND is_platform_job = TRUE"
	countQuery := "SELECT COUNT(*) FROM commands WHERE tenant_id = $1 AND is_platform_job = TRUE"

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, tenantID.String()).Scan(&total)
	if err != nil {
		return result, fmt.Errorf("failed to count platform jobs: %w", err)
	}

	// Apply pagination
	offset := (page.Page - 1) * page.PerPage
	baseQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d OFFSET %d", page.PerPage, offset)

	rows, err := r.db.QueryContext(ctx, baseQuery, tenantID.String())
	if err != nil {
		return result, fmt.Errorf("failed to list platform jobs: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return result, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}

	return pagination.NewResult(commands, total, page), nil
}

// ListPlatformJobsAdmin lists platform jobs across all tenants (admin only).
func (r *CommandRepository) ListPlatformJobsAdmin(ctx context.Context, sensorID, tenantID *shared.ID, status *command.CommandStatus, page pagination.Pagination) (pagination.Result[*command.Command], error) {
	var result pagination.Result[*command.Command]
	var conditions []string
	var args []any

	conditions = append(conditions, "is_platform_job = TRUE")

	if sensorID != nil {
		args = append(args, sensorID.String())
		conditions = append(conditions, fmt.Sprintf("sensor_id = $%d", len(args)))
	}

	if tenantID != nil {
		args = append(args, tenantID.String())
		conditions = append(conditions, fmt.Sprintf("tenant_id = $%d", len(args)))
	}

	if status != nil {
		args = append(args, string(*status))
		conditions = append(conditions, fmt.Sprintf("status = $%d", len(args)))
	}

	whereClause := strings.Join(conditions, " AND ")
	baseQuery := r.selectQuery() + " WHERE " + whereClause
	countQuery := "SELECT COUNT(*) FROM commands WHERE " + whereClause

	// Get total count
	var total int64
	err := r.db.QueryRowContext(ctx, countQuery, args...).Scan(&total)
	if err != nil {
		return result, fmt.Errorf("failed to count platform jobs: %w", err)
	}

	// Apply pagination
	offset := (page.Page - 1) * page.PerPage
	baseQuery += fmt.Sprintf(" ORDER BY created_at DESC LIMIT %d OFFSET %d", page.PerPage, offset)

	rows, err := r.db.QueryContext(ctx, baseQuery, args...)
	if err != nil {
		return result, fmt.Errorf("failed to list platform jobs: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return result, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}

	return pagination.NewResult(commands, total, page), nil
}

// GetPlatformJobsBySensor lists platform jobs assigned to a sensor.
func (r *CommandRepository) GetPlatformJobsBySensor(ctx context.Context, sensorID shared.ID, status *command.CommandStatus) ([]*command.Command, error) {
	query := r.selectQuery() + " WHERE sensor_id = $1 AND is_platform_job = TRUE"
	args := []any{sensorID.String()}

	if status != nil {
		query += " AND status = $2"
		args = append(args, string(*status))
	}

	query += orderByCreatedAtDesc

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to get platform jobs by sensor: %w", err)
	}
	defer rows.Close()

	var commands []*command.Command
	for rows.Next() {
		cmd, err := r.scanCommandFromRows(rows)
		if err != nil {
			return nil, err
		}
		commands = append(commands, cmd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return commands, nil
}

// =============================================================================
// Tenant Command Recovery Methods
// =============================================================================

// ReleasePendingFromUnavailableSensors unpins pending scan commands that the
// platform routed to a sensor which has since gone stale or offline (the
// health controller walks it down the heartbeat ladder after missed
// heartbeats; a late sensor keeps its pins) or stopped being active
// (disabled, revoked). Before this, such a command waited for the run timeout:
// only a zone unassignment ever unpinned pending work (RFC-030 B7).
//
// Only routed scan work is released: type 'scan' with a scan_run_id in the
// payload, i.e. what trigger-time zone pinning and workflow step routing pin.
// A command an operator addressed to one sensor on purpose (config_update,
// health_check, a scan coverage job pinned to one Tenable runner) keeps its
// sensor. scan_zone_id is untouched, so the zone claim predicate still limits
// the released command to the zone's sensors, and the tool gate to sensors
// with the tool.
func (r *CommandRepository) ReleasePendingFromUnavailableSensors(ctx context.Context) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands c
		SET sensor_id = NULL
		FROM sensors s
		WHERE c.sensor_id = s.id
		  AND c.status = 'pending'
		  AND `+routedScanWork("c")+`
		  AND (s.health IN ('stale', 'offline') OR s.status <> 'active')`)
	if err != nil {
		return 0, fmt.Errorf("failed to release pending commands of unavailable sensors: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to read rows affected: %w", err)
	}
	r.changedMany(n)
	return n, nil
}

// routedScanWork is the SQL predicate for scan work the platform routed to a
// sensor (trigger-time zone pinning, workflow step routing): type 'scan'
// with a scan_run_id in the payload. Such a command may be handed to
// another sensor; any other command addressed to a sensor is for that
// sensor only.
func routedScanWork(alias string) string {
	return alias + ".type = 'scan' AND " + alias + ".payload ? 'scan_run_id'"
}

// pinnedOnClaimSQL is the value pinned_sensor_id takes when a claim writes
// the holder into sensor_id: a command that was already addressed to a
// sensor (sensor_id set before the claim) and is not routed scan work keeps
// that sensor as its pin; anything else keeps its pin as it was (NULL for
// an unpinned command, so a lease expiry hands it to any eligible sensor).
func pinnedOnClaimSQL(alias string) string {
	return "CASE WHEN " + alias + ".sensor_id IS NOT NULL AND NOT (" + routedScanWork(alias) +
		") AND " + alias + ".is_platform_job = FALSE THEN " + alias + ".sensor_id ELSE " + alias + ".pinned_sensor_id END"
}

// RecoverStuckTenantCommands returns stuck tenant commands to the pool.
// A command is stuck if it's assigned to an offline sensor or hasn't been picked up.
// Uses a database function for atomic recovery.
// Returns the number of commands recovered.
func (r *CommandRepository) RecoverStuckTenantCommands(ctx context.Context, stuckThresholdMinutes int, maxRetries int) (int64, error) {
	query := `SELECT recover_stuck_tenant_commands($1::INTEGER, $2::INTEGER)`

	var recovered int64
	err := r.db.QueryRowContext(ctx, query, stuckThresholdMinutes, maxRetries).Scan(&recovered)
	if err != nil {
		return 0, fmt.Errorf("failed to recover stuck tenant commands: %w", err)
	}
	r.changedMany(recovered)
	return recovered, nil
}

// FailExhaustedCommands marks commands that exceeded max dispatch attempts, or
// command.MaxRequeues returns to the queue, as failed.
// Returns the number of commands failed.
func (r *CommandRepository) FailExhaustedCommands(ctx context.Context, maxRetries int) (int64, error) {
	failed, err := r.FailExhaustedCommandsReturning(ctx, maxRetries)
	return int64(len(failed)), err
}

// FailExhaustedCommandsReturning is FailExhaustedCommands (the same rows and
// the same change as the fail_exhausted_commands() function) returning the
// failed commands, so the caller can notify their scan runs.
func (r *CommandRepository) FailExhaustedCommandsReturning(ctx context.Context, maxRetries int) ([]*command.Command, error) {
	// A command that failed on sensors for infrastructure reasons (attempts)
	// says so: the causes, not only that the attempts ran out.
	const query = `
		UPDATE commands
		SET status = 'failed',
		    error_message = CASE
		        WHEN dispatch_attempts >= $1 AND jsonb_array_length(attempts) > 0 THEN COALESCE(
		            (SELECT 'Failed on ' || count(*) || ' sensor attempt(s) for infrastructure reasons, none about the target ('
		                    || string_agg('sensor ' || left(a ->> 'sensor_id', 8) || ': ' || (a ->> 'class'), '; ' ORDER BY ord DESC) || ')'
		             FROM jsonb_array_elements(attempts) WITH ORDINALITY AS t(a, ord)
		             WHERE a ->> 'counted' IS DISTINCT FROM 'false'), 'Max dispatch attempts exceeded')
		        WHEN dispatch_attempts >= $1 THEN 'Max dispatch attempts exceeded'
		        ELSE $3::text END,
		    failure_class = CASE WHEN jsonb_array_length(attempts) > 0 THEN attempts -> -1 ->> 'class' ELSE failure_class END,
		    completed_at = NOW()
		WHERE status IN ('pending', 'acknowledged')
		  AND (dispatch_attempts >= $1 OR requeue_count >= $2)
		RETURNING id, tenant_id, payload, dispatch_attempts, error_message, COALESCE(failure_class, '')
	`
	rows, err := r.db.QueryContext(ctx, query, maxRetries, command.MaxRequeues, command.RequeueExhaustedMessage)
	if err != nil {
		return nil, fmt.Errorf("failed to mark exhausted commands as failed: %w", err)
	}
	defer rows.Close()
	var out []*command.Command
	for rows.Next() {
		var (
			id, tenantID, msg, class string
			payload                  []byte
			attempts                 int
		)
		if err := rows.Scan(&id, &tenantID, &payload, &attempts, &msg, &class); err != nil {
			return nil, fmt.Errorf("failed to scan exhausted command: %w", err)
		}
		cid, _ := shared.IDFromString(id)
		tid, _ := shared.IDFromString(tenantID)
		c := &command.Command{
			ID: cid, TenantID: tid, Payload: payload, DispatchAttempts: attempts,
			Status: command.CommandStatusFailed, ErrorMessage: exhaustedMessage(attempts, maxRetries),
		}
		if class != "" {
			c.ErrorMessage = msg
			c.FailureCode = scanrun.FailureCodeForInfra(class)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetStatsByTenant returns aggregated command statistics for a tenant in a single query.
// This is optimized to avoid N queries when fetching stats.
func (r *CommandRepository) GetStatsByTenant(ctx context.Context, tenantID shared.ID) (command.CommandStats, error) {
	var stats command.CommandStats

	// Single aggregation query - much more efficient than N queries per status
	query := `
		SELECT
			COUNT(*) as total,
			COUNT(*) FILTER (WHERE status = 'pending') as pending,
			COUNT(*) FILTER (WHERE status IN ('running', 'acknowledged')) as running,
			COUNT(*) FILTER (WHERE status = 'completed') as completed,
			COUNT(*) FILTER (WHERE status IN ('failed', 'expired')) as failed,
			COUNT(*) FILTER (WHERE status = 'canceled') as canceled
		FROM commands
		WHERE tenant_id = $1
	`

	err := r.db.QueryRowContext(ctx, query, tenantID.String()).Scan(
		&stats.Total,
		&stats.Pending,
		&stats.Running,
		&stats.Completed,
		&stats.Failed,
		&stats.Canceled,
	)
	if err != nil {
		return stats, fmt.Errorf("failed to get command stats: %w", err)
	}

	return stats, nil
}

// CancelByScanRunID marks all non-terminal commands for a scan run as canceled.
// A command is "non-terminal" if its status is one of: pending, acknowledged, running.
// Terminal statuses (completed, failed, canceled, expired) are left untouched.
//
// Tenant scoping is enforced — only commands belonging to the given tenant are affected.
// Returns the number of commands canceled.
func (r *CommandRepository) CancelByScanRunID(ctx context.Context, tenantID, runID shared.ID) (int64, error) {
	// A command belongs to the run either through commands.scan_run_step_id or
	// through the scan_run_id the dispatcher writes into its payload. The
	// scan dispatcher only writes the payload key (scan_run_step_id stays NULL), so
	// matching on scan_run_steps alone canceled nothing for a scan: the run read
	// "canceled" while the sensor kept scanning.
	query := `
		UPDATE commands c
		SET status = 'canceled',
		    -- NOTE: commands has no updated_at column (no migration adds one), so
		    -- assigning it made every pipeline cancel fail with 42703.
		    completed_at = NOW(),
		    lease_expires_at = NULL
		WHERE c.tenant_id = $1
		  AND c.status IN ('pending', 'acknowledged', 'running')
		  AND (
		        c.payload->>'scan_run_id' = $3
		        OR c.scan_run_step_id IN (SELECT sr.id FROM scan_run_steps sr WHERE sr.scan_run_id = $2)
		  )
	`
	result, err := r.db.ExecContext(ctx, query, tenantID.String(), runID.String(), runID.String())
	if err != nil {
		return 0, fmt.Errorf("failed to cancel commands by pipeline run: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to read rows affected: %w", err)
	}
	if rows > 0 {
		r.changedTenant(tenantID)
	}
	return rows, nil
}

var _ command.StepBatchGate = (*CommandRepository)(nil)

var _ command.StepCommandCanceler = (*CommandRepository)(nil)

// CancelOpenByStepRun cancels the open (pending, acknowledged, running)
// commands of one step run of the tenant; a sensor holding one is told to
// stop through the tenant's streams. Finished commands keep their results.
func (r *CommandRepository) CancelOpenByStepRun(ctx context.Context, tenantID, stepRunID shared.ID) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands
		SET status = 'canceled', completed_at = NOW(), lease_expires_at = NULL
		WHERE tenant_id = $1 AND scan_run_step_id = $2
		  AND status IN ('pending', 'acknowledged', 'running')`,
		tenantID.String(), stepRunID.String())
	if err != nil {
		return 0, fmt.Errorf("failed to cancel the step's commands: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("failed to read rows affected: %w", err)
	}
	if n > 0 {
		r.changedTenant(tenantID)
	}
	return n, nil
}

// The expiration checker asserts this; without it, it refuses to expire.
var _ command.ConditionalExpirer = (*CommandRepository)(nil)

// reachSum is the bounded sum of one count of the completed batches' reach
// summaries (sensor-supplied: each value clamped to [0, $5], the sum too).
func reachSum(field string) string {
	v := `(result->'metadata'->'reach'->>'` + field + `')::numeric`
	return `LEAST(COALESCE(sum(CASE WHEN status = 'completed'
		                       AND jsonb_typeof(result->'metadata'->'reach'->'` + field + `') = 'number'
		                      THEN LEAST(GREATEST(` + v + `, 0), $5) END), 0), $5)::bigint`
}

// StepBatchState reports the zone batches that share one step run.
func (r *CommandRepository) StepBatchState(ctx context.Context, tenantID, stepRunID shared.ID) (command.StepBatch, error) {
	var b command.StepBatch
	err := r.db.QueryRowContext(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE status IN ('pending', 'acknowledged', 'running')),
		       count(*) FILTER (WHERE status IN ('failed', 'expired', 'canceled')),
		       COALESCE(sum(CASE WHEN jsonb_typeof(result->'findings_count') = 'number'
		                         THEN (result->>'findings_count')::numeric END), 0)::bigint,
		       LEAST(COALESCE(sum(CASE WHEN status = 'completed'
		                                AND jsonb_typeof(result->'metadata'->'refused_targets_total') = 'number'
		                               THEN LEAST(GREATEST((result->'metadata'->>'refused_targets_total')::numeric, 0), $3) END), 0), $3)::bigint,
		       LEAST(COALESCE(sum(CASE WHEN status = 'completed'
		                                AND jsonb_typeof(result->'metadata'->'coverage_gaps_total') = 'number'
		                               THEN LEAST(GREATEST((result->'metadata'->>'coverage_gaps_total')::numeric, 0), $4) END), 0), $4)::bigint,
		       COALESCE((array_agg(error_message ORDER BY completed_at NULLS LAST, id)
		                 FILTER (WHERE status IN ('failed', 'expired', 'canceled')
		                           AND COALESCE(error_message, '') <> ''))[1], ''),
		       count(*) FILTER (WHERE status = 'completed'
		                          AND jsonb_typeof(result->'metadata'->'reach'->'targets') = 'number'),
		       `+reachSum("targets")+`,
		       `+reachSum("reached")+`,
		       `+reachSum("unreached")+`
		FROM commands
		WHERE tenant_id = $1 AND scan_run_step_id = $2`,
		tenantID.String(), stepRunID.String(), scanrun.MaxSkippedTargetsTotal, scanrun.MaxCoverageGapsTotal, scanrun.MaxReachTargets).Scan(
		&b.Total, &b.Active, &b.Failed, &b.Findings, &b.Skipped, &b.Gaps, &b.FirstError,
		&b.ReachBatches, &b.ReachTargets, &b.Reached, &b.Unreached)
	if err != nil {
		return b, fmt.Errorf("step batch state: %w", err)
	}
	// Of the skipped targets, the names that no longer resolve: every
	// completed batch whose listed refused targets are all unresolvable
	// counts its whole total (the list is bounded), any other the listed
	// unresolvable ones.
	if b.Skipped > 0 {
		if err := r.db.QueryRowContext(ctx, `
			SELECT LEAST(COALESCE(sum(n), 0), $3)::bigint FROM (
			  SELECT CASE WHEN jsonb_typeof(result->'metadata'->'refused_targets') <> 'array' THEN 0
			         WHEN jsonb_typeof(result->'metadata'->'refused_targets_total') = 'number'
			              AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(result->'metadata'->'refused_targets') e
			                               WHERE e->>'reason' IS DISTINCT FROM 'unresolvable')
			              THEN LEAST(GREATEST((result->'metadata'->>'refused_targets_total')::numeric, 0), $3)
			         ELSE (SELECT count(*) FROM jsonb_array_elements(result->'metadata'->'refused_targets') e
			                WHERE e->>'reason' = 'unresolvable') END AS n
			    FROM commands
			   WHERE tenant_id = $1 AND scan_run_step_id = $2 AND status = 'completed'
			     AND jsonb_typeof(result->'metadata'->'refused_targets') = 'array') t`,
			tenantID.String(), stepRunID.String(), scanrun.MaxSkippedTargetsTotal).Scan(&b.Unresolvable); err != nil {
			return b, fmt.Errorf("step batch unresolvable: %w", err)
		}
	}
	return b, nil
}

// StepSensorShares groups a run's step commands by step and by the tenant
// sensor that holds or ran them, with their states. Tenant-scoped on the
// commands, the run and the sensor; a platform job is counted as platform
// without naming the platform sensor; a command nobody holds counts under no
// sensor. Of the pending ones it counts why they wait: hosts another task of
// the tenant holds (hostFreePredicate, the claim's own gate), and, of the
// rest, a refusal by a sensor's local policy.
func (r *CommandRepository) StepSensorShares(ctx context.Context, tenantID, runID shared.ID) ([]command.StepSensorShare, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT sr.step_key,
		       CASE WHEN commands.is_platform_job THEN NULL ELSE s.id END,
		       CASE WHEN commands.is_platform_job THEN '' ELSE COALESCE(s.name, '') END,
		       commands.is_platform_job,
		       count(*),
		       count(*) FILTER (WHERE commands.status = 'pending'),
		       count(*) FILTER (WHERE commands.status IN ('acknowledged', 'running')),
		       count(*) FILTER (WHERE commands.status = 'completed'),
		       count(*) FILTER (WHERE commands.status IN ('failed', 'expired', 'canceled')),
		       count(*) FILTER (WHERE commands.status = 'pending' AND NOT `+hostFreePredicate+`),
		       count(*) FILTER (WHERE commands.status = 'pending' AND COALESCE(cardinality(commands.refused_by), 0) > 0
		                          AND `+hostFreePredicate+`)
		FROM commands
		JOIN scan_run_steps sr ON sr.id = commands.scan_run_step_id
		JOIN scan_runs pr ON pr.id = sr.scan_run_id AND pr.tenant_id = commands.tenant_id
		LEFT JOIN sensors s ON s.id = commands.sensor_id AND s.tenant_id = commands.tenant_id
		WHERE commands.tenant_id = $1 AND pr.id = $2
		GROUP BY 1, 2, 3, 4
		ORDER BY 1, 3`,
		tenantID.String(), runID.String())
	if err != nil {
		return nil, fmt.Errorf("step sensor shares: %w", err)
	}
	defer rows.Close()
	var out []command.StepSensorShare
	for rows.Next() {
		var sh command.StepSensorShare
		var sensorID sql.NullString
		if err := scanNullAsZero(rows, &sh.StepKey, &sensorID, &sh.SensorName, &sh.Platform,
			&sh.Total, &sh.Queued, &sh.Running, &sh.Completed, &sh.Failed,
			&sh.QueuedHostsBusy, &sh.QueuedRefused); err != nil {
			return nil, fmt.Errorf("step sensor shares: %w", err)
		}
		if sensorID.Valid {
			if id, err := shared.IDFromString(sensorID.String); err == nil {
				sh.SensorID = &id
			}
		}
		out = append(out, sh)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("step sensor shares: %w", err)
	}
	return out, nil
}

// ClaimStepFinalization stamps completed_at on a step run that has none yet.
// Two batches finishing at the same moment both see "no batch active"; only
// the one whose UPDATE matches records the outcome.
func (r *CommandRepository) ClaimStepFinalization(ctx context.Context, stepRunID shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx,
		`UPDATE scan_run_steps SET completed_at = NOW() WHERE id = $1 AND completed_at IS NULL`,
		stepRunID.String())
	if err != nil {
		return false, fmt.Errorf("claim step finalization: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("claim step finalization: %w", err)
	}
	return n == 1, nil
}

// ReleaseForSensor hands a command the sensor holds back to the queue
// (RFC-030 §5.12): pending, unpinned, acknowledged/started times cleared, the
// reason kept in error_message, scan_zone_id untouched. Only an acknowledged
// or running command held by sensorID is released; a voluntary release does
// not count as a dispatch attempt.
func (r *CommandRepository) ReleaseForSensor(ctx context.Context, tenantID, commandID shared.ID, sensorID, reason string) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands
		SET status = 'pending', sensor_id = NULL,
		    acknowledged_at = NULL, started_at = NULL,
		    lease_expires_at = NULL,
		    `+requeueSQL("")+`,
		    error_message = $4
		WHERE id = $1 AND tenant_id = $2 AND sensor_id = $3
		  AND status IN ('acknowledged', 'running')`,
		commandID.String(), tenantID.String(), sensorID, reason)
	if err != nil {
		return false, fmt.Errorf("failed to release command: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read rows affected: %w", err)
	}
	if n > 0 {
		r.changedTenant(tenantID)
	}
	return n > 0, nil
}

// UnclaimForSensor returns a command sensorID acknowledged to pending, for a
// claim the job signer did not sign (command.Unclaimer). keepPin keeps it
// addressed to the sensor (it was pinned there before the claim); otherwise
// it is unpinned as before the claim. The lease epoch is not rewound, so a
// stale holder stays fenced. Sensors are not woken: a signer that is down
// would only turn the wake into another refused claim.
func (r *CommandRepository) UnclaimForSensor(ctx context.Context, tenantID, commandID shared.ID, sensorID string, keepPin bool) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE commands
		SET status = 'pending',
		    sensor_id = CASE WHEN $4 THEN sensor_id ELSE NULL END,
		    acknowledged_at = NULL, lease_expires_at = NULL,
		    `+requeueSQL("")+`
		WHERE id = $1 AND tenant_id = $2 AND sensor_id = $3
		  AND status = 'acknowledged'`,
		commandID.String(), tenantID.String(), sensorID, keepPin)
	if err != nil {
		return false, fmt.Errorf("failed to unclaim command: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read rows affected: %w", err)
	}
	return n > 0, nil
}

// InstanceScanZoneID returns the instance scan zone of a shared job, nil
// when it has none (docs/rfcs/RFC-100-shared-sensors.md §6.1).
func (r *CommandRepository) InstanceScanZoneID(ctx context.Context, tenantID, commandID shared.ID) (*shared.ID, error) {
	var zid sql.NullString
	err := r.db.QueryRowContext(ctx,
		`SELECT instance_scan_zone_id FROM commands WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), commandID.String()).Scan(&zid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, shared.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read instance scan zone of command: %w", err)
	}
	if !zid.Valid {
		return nil, nil
	}
	id, err := shared.IDFromString(zid.String)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// commandIDStrings is ids as strings, for a uuid[] parameter.
func commandIDStrings(ids []shared.ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id.String()
	}
	return out
}

// exhaustedMessage is the error the exhaustion sweep gave a command.
func exhaustedMessage(attempts, maxRetries int) string {
	if attempts >= maxRetries {
		return "Max dispatch attempts exceeded"
	}
	return command.RequeueExhaustedMessage
}
