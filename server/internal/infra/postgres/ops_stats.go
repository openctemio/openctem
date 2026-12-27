package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/migrate"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

// Platform-wide counts for the operator's metrics (docs/operations/monitoring.md).
//
// These are deliberately NOT tenant-scoped: they are aggregate counts of the
// platform's own machinery (queues, sensors, schema) read by the operator's
// monitoring, never served to a tenant. No row content leaves this file: the
// snapshot holds counts, ages and the coarse states the alerts need. Every
// query is an aggregate over an indexed status column.

// OpsSensorCount is the number of active sensors with one combination of
// kind, health, configuration health and SDK version.
type OpsSensorCount struct {
	Platform     bool
	Health       string
	ConfigHealth string
	SDKVersion   string
	Count        int64
}

// OpsSnapshot is one read of the platform-wide counts.
type OpsSnapshot struct {
	Sensors []OpsSensorCount

	// SensorsUnhardened counts active tenant sensors by unhardened reason
	// (sensor.UnhardenedKinds: policy_none, pin_none, jobs_unsigned, tools_unconfined, network_unenforced,
	// bearer_key). A sensor with several reasons counts under each.
	SensorsUnhardened map[string]int64

	// Commands waiting for a sensor (pending and due) and held by one
	// (acknowledged or running), and how long the oldest due pending
	// command has waited, in seconds (0 when none).
	CommandsPending          int64
	CommandsRunning          int64
	CommandOldestPendingSecs float64

	// The command queue by lane-ish key: pending, unexpired commands by
	// stage, platform tool, priority and why they wait. No tenant, sensor or
	// run identity; the tenant dimension is two aggregates: how many tenants
	// have pending commands, and the pending count of the tenant with the
	// most.
	CommandQueue          []OpsQueueDepth
	CommandQueueTenants   int64
	CommandQueueTopTenant int64

	// Scan runs not finished, and those of them more than 10 minutes past
	// their deadline (the timeout controller reaps on its own tick, so a
	// run that stays past it means the reaper is not running).
	ScanRunsOpen         int64
	ScanRunsPastDeadline int64

	// Notification outbox entries by state, and the age of the oldest due
	// pending entry in seconds (0 when none).
	OutboxPending          int64
	OutboxFailed           int64
	OutboxDead             int64
	OutboxOldestPendingSec float64

	// AIQueue is the AI triage runs that wait or run, by lane.
	AIQueue []OpsAILane

	// The highest applied migration and whether a migration failed midway
	// (migrate.AppliedVersion). SchemaKnown is false when none is applied.
	SchemaVersion int64
	SchemaDirty   bool
	SchemaKnown   bool

	// Feeds is one row per enabled platform-wide intelligence feed (epss,
	// kev, vulnfeed): when it last imported successfully and whether its
	// last run failed. No tenant data.
	Feeds []OpsFeed

	// FreshnessAlerts counts the open freshness conditions by code (the
	// feed freshness watch's stored state, platform setting
	// feed_freshness.state). No tenant data.
	FreshnessAlerts map[string]int
}

// OpsAILane counts one lane of the AI triage queue. OldestSeconds is how long
// the longest waiting run has waited (0 when none waits).
type OpsAILane struct {
	Lane             aitriage.Lane
	Waiting, Running int64
	OldestSeconds    float64
}

// OpsFeed is the progress of one platform-wide intelligence feed.
type OpsFeed struct {
	Source string
	// LastSuccess is the zero time when the feed never succeeded.
	LastSuccess time.Time
	// Failing: the last run failed.
	Failing bool
}

// OpsQueueDepth is the count of pending commands of one queue key.
type OpsQueueDepth struct {
	// Stage is the capability a step command runs ("scan.ports@1"), empty
	// for a command that names none.
	Stage string
	// Tool is a platform tool's name, "_custom" for a tenant's own tool,
	// empty for a command that names none.
	Tool string
	// Class is the command's priority.
	Class string
	// Wait is why it waits: "scheduled" (not due: a scan window opens
	// later), "host_busy" (another running command of its tenant holds one
	// of its hosts) or "ready" (due and free: waiting for an eligible sensor
	// with a free slot).
	Wait  string
	Count int64
}

// Wait reasons of a pending command (OpsQueueDepth.Wait).
const (
	QueueWaitReady     = "ready"
	QueueWaitHostBusy  = "host_busy"
	QueueWaitScheduled = "scheduled"
)

// opsQueueToolCustom is the tool label of a tenant's own tool: tenant-defined
// names never reach the platform's metrics.
const opsQueueToolCustom = "_custom"

// opsQuerier is a *sql.DB or a *sql.Tx: the snapshot reads within one
// transaction when given one (its tests read before and after their own
// writes, isolated from other tests).
type opsQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ReadOpsSnapshot reads the platform-wide counts.
func ReadOpsSnapshot(ctx context.Context, db opsQuerier) (OpsSnapshot, error) {
	var s OpsSnapshot

	sensors, err := readOpsSensors(ctx, db)
	if err != nil {
		return s, fmt.Errorf("sensors: %w", err)
	}
	s.Sensors = sensors

	unhardened, err := readOpsUnhardened(ctx, db)
	if err != nil {
		return s, fmt.Errorf("unhardened sensors: %w", err)
	}
	s.SensorsUnhardened = unhardened

	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE status = 'pending' AND COALESCE(scheduled_at, created_at) <= now()),
		       count(*) FILTER (WHERE status IN ('acknowledged', 'running')),
		       COALESCE(EXTRACT(EPOCH FROM now() - min(COALESCE(scheduled_at, created_at))
		                FILTER (WHERE status = 'pending' AND COALESCE(scheduled_at, created_at) <= now())), 0)
		FROM commands
		WHERE status IN ('pending', 'acknowledged', 'running')`,
	).Scan(&s.CommandsPending, &s.CommandsRunning, &s.CommandOldestPendingSecs); err != nil {
		return s, fmt.Errorf("commands: %w", err)
	}

	queue, err := readOpsQueue(ctx, db)
	if err != nil {
		return s, fmt.Errorf("command queue: %w", err)
	}
	s.CommandQueue = queue
	if err := db.QueryRowContext(ctx, `
		SELECT count(*), COALESCE(max(n), 0)
		FROM (SELECT count(*) AS n FROM commands
		      WHERE status = 'pending' AND (expires_at IS NULL OR expires_at > now())
		      GROUP BY tenant_id) per_tenant`,
	).Scan(&s.CommandQueueTenants, &s.CommandQueueTopTenant); err != nil {
		return s, fmt.Errorf("command queue tenants: %w", err)
	}

	if err := db.QueryRowContext(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE deadline_at IS NOT NULL AND deadline_at < now() - interval '10 minutes')
		FROM scan_runs
		WHERE status IN ('pending', 'running')`,
	).Scan(&s.ScanRunsOpen, &s.ScanRunsPastDeadline); err != nil {
		return s, fmt.Errorf("scan runs: %w", err)
	}

	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FILTER (WHERE status = 'pending'),
		       count(*) FILTER (WHERE status = 'failed'),
		       count(*) FILTER (WHERE status = 'dead'),
		       COALESCE(EXTRACT(EPOCH FROM now() - min(scheduled_at)
		                FILTER (WHERE status = 'pending' AND scheduled_at <= now())), 0)
		FROM notification_outbox
		WHERE status IN ('pending', 'failed', 'dead')`,
	).Scan(&s.OutboxPending, &s.OutboxFailed, &s.OutboxDead, &s.OutboxOldestPendingSec); err != nil {
		return s, fmt.Errorf("outbox: %w", err)
	}

	if s.AIQueue, err = readOpsAIQueue(ctx, db); err != nil {
		return s, fmt.Errorf("AI queue: %w", err)
	}

	feeds, err := readOpsFeeds(ctx, db)
	if err != nil {
		return s, fmt.Errorf("feeds: %w", err)
	}
	s.Feeds = feeds

	if s.FreshnessAlerts, err = readFreshnessAlerts(ctx, db); err != nil {
		return s, fmt.Errorf("feed freshness: %w", err)
	}

	s.SchemaVersion, s.SchemaDirty, s.SchemaKnown, err = migrate.AppliedVersion(ctx, db)
	if err != nil {
		return s, fmt.Errorf("schema version: %w", err)
	}

	return s, nil
}

// readOpsAIQueue counts the AI triage runs that wait or run. A row from before
// the queue has no lane until it is taken up, and counts as automatic.
func readOpsAIQueue(ctx context.Context, db opsQuerier) ([]OpsAILane, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT COALESCE(lane, 3), count(*) FILTER (WHERE status = 'pending'), count(*) FILTER (WHERE status = 'processing'),
		       COALESCE(EXTRACT(EPOCH FROM now() - min(requested_at) FILTER (WHERE status = 'pending')), 0)
		FROM ai_triage_results
		WHERE status IN ('pending', 'processing')
		GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpsAILane
	for rows.Next() {
		var l OpsAILane
		if err := rows.Scan(&l.Lane, &l.Waiting, &l.Running, &l.OldestSeconds); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// readOpsQueue counts pending, unexpired commands by stage, tool, priority
// and wait reason. The wait reason uses the claim's own predicates: not
// due (scheduledDuePredicate) is "scheduled", a held host
// (hostFreePredicate, and for a shared job sharedFleetHostFreePredicate) is
// "host_busy".
func readOpsQueue(ctx context.Context, db opsQuerier) ([]OpsQueueDepth, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT COALESCE(commands.payload->>'capability', ''),
		       CASE WHEN `+commandToolSQL+` IS NULL THEN ''
		            WHEN EXISTS (SELECT 1 FROM tools t WHERE t.tenant_id IS NULL AND t.name = `+commandToolSQL+`)
		                 THEN `+commandToolSQL+`
		            ELSE '`+opsQueueToolCustom+`' END,
		       COALESCE(commands.priority, ''),
		       CASE WHEN NOT `+scheduledDuePredicate+` THEN '`+QueueWaitScheduled+`'
		            WHEN NOT `+hostFreePredicate+` THEN '`+QueueWaitHostBusy+`'
		            WHEN commands.is_platform_job AND NOT `+sharedFleetHostFreePredicate+` THEN '`+QueueWaitHostBusy+`'
		            ELSE '`+QueueWaitReady+`' END,
		       count(*)
		FROM commands
		WHERE commands.status = 'pending' AND (commands.expires_at IS NULL OR commands.expires_at > now())
		GROUP BY 1, 2, 3, 4`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []OpsQueueDepth
	for rows.Next() {
		var d OpsQueueDepth
		if err := rows.Scan(&d.Stage, &d.Tool, &d.Class, &d.Wait, &d.Count); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func readOpsSensors(ctx context.Context, db opsQuerier) ([]OpsSensorCount, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT scope = 'instance', COALESCE(health, 'unknown'), COALESCE(config_health, ''),
		       COALESCE(sdk_version, ''), count(*)
		FROM sensors
		WHERE status = 'active'
		GROUP BY 1, 2, 3, 4`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []OpsSensorCount
	for rows.Next() {
		var c OpsSensorCount
		if err := rows.Scan(&c.Platform, &c.Health, &c.ConfigHealth, &c.SDKVersion, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// readOpsUnhardened counts active tenant sensors by unhardened reason. The
// rows are grouped by the few values the posture is derived from (the local
// policy state and requirement, the current manifest's platform TLS pin and
// sandbox network confinement, the auth kind, whether the sensor has
// connected), and sensor.DerivePosture judges each group, so the gauge and
// the console flag the same sensors.
func readOpsUnhardened(ctx context.Context, db opsQuerier) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT s.reported_local_policy->>'state', COALESCE(s.reported_local_policy->>'required', 'false') = 'true',
		       p.posture->'platform_tls'->>'pin', p.posture->'sandbox'->>'network_enforced',
		       p.posture->'sandbox'->>'unconfined', p.posture->'jobs'->>'signed',
		       COALESCE(s.auth_kind, '') = '`+string(sensor.AuthKindKeyBound)+`', s.last_seen_at IS NOT NULL, count(*)
		FROM sensors s
		LEFT JOIN LATERAL (SELECT `+sensorManifestPostureSQL("s")+` AS posture) p ON TRUE
		WHERE s.status = 'active' AND s.scope = 'organization'
		GROUP BY 1, 2, 3, 4, 5, 6, 7, 8`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]int64, len(sensor.UnhardenedKinds()))
	for _, k := range sensor.UnhardenedKinds() {
		out[k] = 0
	}
	for rows.Next() {
		var (
			state, pin, netEnforced  sql.NullString
			unconfined, signedJobs   sql.NullString
			required, keyBound, seen bool
			n                        int64
		)
		if err := rows.Scan(&state, &required, &pin, &netEnforced, &unconfined, &signedJobs, &keyBound, &seen, &n); err != nil {
			return nil, err
		}
		in := sensor.PostureInput{KeyBound: keyBound, Seen: seen}
		if state.Valid {
			in.LocalPolicy = &sensor.LocalPolicyReport{State: state.String, Required: required}
		}
		if pin.Valid || netEnforced.Valid || signedJobs.Valid {
			in.Posture = &sensor.ManifestPosture{}
			if pin.Valid {
				in.Posture.PlatformTLS = &sensor.PlatformTLSPosture{Pin: pin.String}
			}
			if netEnforced.Valid {
				in.Posture.Sandbox = &sensor.SandboxPosture{NetworkEnforced: netEnforced.String == "true", Unconfined: unconfined.String}
			}
			if signedJobs.Valid {
				in.Posture.Jobs = &sensor.JobsPosture{Signed: signedJobs.String}
			}
		}
		for _, reason := range sensor.DerivePosture(in).Unhardened {
			out[reason] += n
		}
	}
	return out, rows.Err()
}

// readFreshnessAlerts counts the open freshness conditions by code.
func readFreshnessAlerts(ctx context.Context, db opsQuerier) (map[string]int, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT c.elem->>'code', count(*)
		FROM platform_settings ps
		CROSS JOIN LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(ps.value->'open') = 'array' THEN ps.value->'open' ELSE '[]'::jsonb END) AS c(elem)
		WHERE ps.key = 'feed_freshness.state'
		GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var code sql.NullString
		var n int
		if err := rows.Scan(&code, &n); err != nil {
			return nil, err
		}
		if code.Valid {
			out[code.String] = n
		}
	}
	return out, rows.Err()
}

// readOpsFeeds reads the progress of the enabled intelligence feeds. The
// success time is the feed's own last_success_at (written by a successful or
// unchanged run only), so a failing import does not move it.
func readOpsFeeds(ctx context.Context, db opsQuerier) ([]OpsFeed, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT source_name, last_sync_status = 'failed', metadata->>'last_success_at'
		FROM threat_intel_sync_status
		WHERE is_enabled AND source_name IN ('epss', 'kev', 'vulnfeed')
		ORDER BY source_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpsFeed
	for rows.Next() {
		var f OpsFeed
		var failing sql.NullBool
		var at sql.NullString
		if err := rows.Scan(&f.Source, &failing, &at); err != nil {
			return nil, err
		}
		f.Failing = failing.Valid && failing.Bool
		if at.Valid {
			f.LastSuccess, _ = time.Parse(time.RFC3339, at.String)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
