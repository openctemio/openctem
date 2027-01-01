// Package opsmetrics exposes the platform-wide gauges the operator's alerts
// read: sensors by health, the command queue, stuck scan runs, the
// notification outbox, the schema version and the build. See
// docs/operations/monitoring.md for the alert rules.
//
// Values are platform-wide counts with infrastructure labels only (kind,
// health, state): no tenant, sensor or run identity, so nothing about a
// tenant reaches the alert channels.
package opsmetrics

import (
	"context"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/version"
)

// Source reads one snapshot of the platform-wide counts.
type Source func(ctx context.Context) (postgres.OpsSnapshot, error)

// Config configures the collector.
type Config struct {
	// ShippedSchemaVersion is the newest migration shipped with this build
	// (0 when unknown): compared with the applied version.
	ShippedSchemaVersion int64
	// SDKLatest and SDKAdvisories are the sensor SDK entries of
	// versions.yaml (sdk.latest, sdk.advisories). SDKLatestFunc, when set,
	// is read on every scrape instead of SDKLatest (the latest SDK release
	// follows the release feed at runtime).
	SDKLatest     string
	SDKLatestFunc func() string
	// SDKMin is sdk.min ("" = no floor).
	SDKMin        string
	SDKAdvisories []string
	// MaxAge is how long a snapshot is reused before the next scrape reads
	// a new one (default 30s), and Timeout bounds one read (default 5s).
	MaxAge, Timeout time.Duration
}

var (
	descUp = prometheus.NewDesc("openctem_ops_collector_up",
		"1 when the last read of the platform-wide counts succeeded", nil, nil)
	descBuild = prometheus.NewDesc("openctem_build_info",
		"The running API build (always 1)", []string{"version", "commit"}, nil)
	descSchema = prometheus.NewDesc("openctem_schema_version",
		"Database schema version: applied (in the database) and shipped (newest migration in this build)", []string{"source"}, nil)
	descSchemaDirty = prometheus.NewDesc("openctem_schema_dirty",
		"1 when the newest applied migration is marked dirty (a migration failed half way)", nil, nil)
	descSensors = prometheus.NewDesc("openctem_sensors",
		"Active sensors by kind (platform, tenant) and health", []string{"kind", "health"}, nil)
	descSensorConfig = prometheus.NewDesc("openctem_sensors_config_health",
		"Active sensors by kind and reported configuration health (ok, attention, impaired, blocked)", []string{"kind", "config_health"}, nil)
	descSensorUnhardened = prometheus.NewDesc("openctem_sensors_unhardened",
		"Active tenant sensors by unhardened reason: too old to read a local policy (policy_none), platform CA not pinned (pin_none), signed jobs off (jobs_unsigned), tools run without the sandbox (tools_unconfined), tools without network confinement (network_unenforced), bearer key instead of a key-bound identity (bearer_key)", []string{"kind"}, nil)
	descSensorSDK = prometheus.NewDesc("openctem_sensors_sdk",
		"Active sensors by kind and SDK status against the SDK policy (current, outdated, unsupported, unknown)", []string{"kind", "status"}, nil)
	descCommands = prometheus.NewDesc("openctem_commands",
		"Sensor commands by state: pending (due, waiting for a sensor) and running (acknowledged or running)", []string{"state"}, nil)
	descCommandOldest = prometheus.NewDesc("openctem_command_oldest_pending_seconds",
		"How long the oldest due pending command has waited for a sensor", nil, nil)
	descQueueDepth = prometheus.NewDesc("openctem_command_queue_depth",
		"Pending sensor commands by stage, tool, priority class and why they wait (ready, host_busy, scheduled)", []string{"stage", "tool", "class", "wait"}, nil)
	descQueueTenants = prometheus.NewDesc("openctem_command_queue_tenants",
		"Tenants with at least one pending sensor command", nil, nil)
	descQueueTopTenant = prometheus.NewDesc("openctem_command_queue_top_tenant_pending",
		"Pending sensor commands of the tenant with the most (a fairness signal; no tenant identity)", nil, nil)
	descScanRunsOpen = prometheus.NewDesc("openctem_scan_runs_open",
		"Scan runs not finished (pending or running)", nil, nil)
	descScanRunsStuck = prometheus.NewDesc("openctem_scan_runs_past_deadline",
		"Open scan runs more than 10 minutes past their deadline (the timeout controller should have ended them)", nil, nil)
	descOutbox = prometheus.NewDesc("openctem_outbox_entries",
		"Notification outbox entries by status (pending, failed, dead)", []string{"status"}, nil)
	descAIQueue = prometheus.NewDesc("openctem_ai_queue_runs",
		"AI triage runs by lane (one, chosen, automatic, check) and state (waiting, running)", []string{"lane", "state"}, nil)
	descAIQueueOldest = prometheus.NewDesc("openctem_ai_queue_oldest_waiting_seconds",
		"How long the longest waiting AI triage run of the lane has waited (0 = none waits)", []string{"lane"}, nil)
	descFeedLastSuccess = prometheus.NewDesc("openctem_feed_last_success_timestamp_seconds",
		"Unix time of the last successful import of an enabled intelligence feed (epss, kev, vulnfeed); absent until the first success", []string{"source"}, nil)
	descFeedFreshness = prometheus.NewDesc("openctem_feed_freshness_alerts",
		"Open freshness conditions of the platform's vulnerability data, by code (data_stale, import_failing, import_refused, newest_record_old, volume_low); 0 when none", []string{"code"}, nil)
	descFeedFailing = prometheus.NewDesc("openctem_feed_failing",
		"1 when the last run of an enabled intelligence feed failed", []string{"source"}, nil)
	descOutboxOldest = prometheus.NewDesc("openctem_outbox_oldest_pending_seconds",
		"How long the oldest due pending notification has waited", nil, nil)
)

// Collector is a prometheus.Collector over the platform-wide counts. A
// scrape reuses the last snapshot while it is younger than MaxAge, so the
// database sees at most one read per MaxAge whatever the scrape rate.
type Collector struct {
	source Source
	cfg    Config
	log    *logger.Logger

	mu     sync.Mutex
	readAt time.Time
	snap   postgres.OpsSnapshot
	ok     bool
}

// New returns the collector.
func New(source Source, cfg Config, log *logger.Logger) *Collector {
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 30 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return &Collector{source: source, cfg: cfg, log: log}
}

// Describe implements prometheus.Collector.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{
		descUp, descBuild, descSchema, descSchemaDirty, descSensors, descSensorConfig, descSensorUnhardened, descSensorSDK,
		descCommands, descCommandOldest, descQueueDepth, descQueueTenants, descQueueTopTenant, descScanRunsOpen, descScanRunsStuck, descOutbox, descOutboxOldest, descAIQueue, descAIQueueOldest, descFeedLastSuccess, descFeedFailing, descFeedFreshness,
	} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	info := version.Get()
	ch <- prometheus.MustNewConstMetric(descBuild, prometheus.GaugeValue, 1, info.Version, info.Commit)
	if c.cfg.ShippedSchemaVersion > 0 {
		ch <- prometheus.MustNewConstMetric(descSchema, prometheus.GaugeValue, float64(c.cfg.ShippedSchemaVersion), "shipped")
	}

	snap, ok := c.snapshot()
	if !ok {
		ch <- prometheus.MustNewConstMetric(descUp, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(descUp, prometheus.GaugeValue, 1)

	if snap.SchemaKnown {
		ch <- prometheus.MustNewConstMetric(descSchema, prometheus.GaugeValue, float64(snap.SchemaVersion), "applied")
		ch <- prometheus.MustNewConstMetric(descSchemaDirty, prometheus.GaugeValue, boolValue(snap.SchemaDirty))
	}

	c.collectSensors(ch, snap.Sensors)
	// Closed-set labels only: a reason outside sensor.UnhardenedKinds is
	// never emitted.
	for _, kind := range sensor.UnhardenedKinds() {
		ch <- prometheus.MustNewConstMetric(descSensorUnhardened, prometheus.GaugeValue, float64(snap.SensorsUnhardened[kind]), kind)
	}

	ch <- prometheus.MustNewConstMetric(descCommands, prometheus.GaugeValue, float64(snap.CommandsPending), "pending")
	ch <- prometheus.MustNewConstMetric(descCommands, prometheus.GaugeValue, float64(snap.CommandsRunning), "running")
	ch <- prometheus.MustNewConstMetric(descCommandOldest, prometheus.GaugeValue, snap.CommandOldestPendingSecs)
	collectQueue(ch, snap.CommandQueue)
	ch <- prometheus.MustNewConstMetric(descQueueTenants, prometheus.GaugeValue, float64(snap.CommandQueueTenants))
	ch <- prometheus.MustNewConstMetric(descQueueTopTenant, prometheus.GaugeValue, float64(snap.CommandQueueTopTenant))
	ch <- prometheus.MustNewConstMetric(descScanRunsOpen, prometheus.GaugeValue, float64(snap.ScanRunsOpen))
	ch <- prometheus.MustNewConstMetric(descScanRunsStuck, prometheus.GaugeValue, float64(snap.ScanRunsPastDeadline))
	ch <- prometheus.MustNewConstMetric(descOutbox, prometheus.GaugeValue, float64(snap.OutboxPending), "pending")
	ch <- prometheus.MustNewConstMetric(descOutbox, prometheus.GaugeValue, float64(snap.OutboxFailed), "failed")
	ch <- prometheus.MustNewConstMetric(descOutbox, prometheus.GaugeValue, float64(snap.OutboxDead), "dead")
	ch <- prometheus.MustNewConstMetric(descOutboxOldest, prometheus.GaugeValue, snap.OutboxOldestPendingSec)
	collectAIQueue(ch, snap.AIQueue)
	collectFeeds(ch, snap.Feeds)
	collectFreshness(ch, snap.FreshnessAlerts)
}

// collectAIQueue reports every lane, also an empty one.
func collectAIQueue(ch chan<- prometheus.Metric, rows []postgres.OpsAILane) {
	for _, lane := range []aitriage.Lane{aitriage.LanePress, aitriage.LaneChosen, aitriage.LaneAutomatic, aitriage.LaneCheck} {
		var l postgres.OpsAILane
		for _, r := range rows {
			if r.Lane == lane {
				l = r
			}
		}
		ch <- prometheus.MustNewConstMetric(descAIQueue, prometheus.GaugeValue, float64(l.Waiting), lane.String(), "waiting")
		ch <- prometheus.MustNewConstMetric(descAIQueue, prometheus.GaugeValue, float64(l.Running), lane.String(), "running")
		ch <- prometheus.MustNewConstMetric(descAIQueueOldest, prometheus.GaugeValue, l.OldestSeconds, lane.String())
	}
}

// freshnessCodes is the closed set of condition codes the gauge reports
// (always, 0 when none, so an alert has a series before the first problem).
var freshnessCodes = []string{"data_stale", "import_failing", "import_refused", "newest_record_old", "volume_low"}

func collectFreshness(ch chan<- prometheus.Metric, open map[string]int) {
	for _, code := range freshnessCodes {
		ch <- prometheus.MustNewConstMetric(descFeedFreshness, prometheus.GaugeValue, float64(open[code]), code)
	}
}

// collectFeeds emits the feeds' progress. Closed-set source labels only
// (anything else is dropped); a feed that never succeeded has no timestamp
// series, only its failing flag.
func collectFeeds(ch chan<- prometheus.Metric, feeds []postgres.OpsFeed) {
	for _, f := range feeds {
		switch f.Source {
		case "epss", "kev", "vulnfeed":
		default:
			continue
		}
		if !f.LastSuccess.IsZero() {
			ch <- prometheus.MustNewConstMetric(descFeedLastSuccess, prometheus.GaugeValue, float64(f.LastSuccess.Unix()), f.Source)
		}
		ch <- prometheus.MustNewConstMetric(descFeedFailing, prometheus.GaugeValue, boolValue(f.Failing), f.Source)
	}
}

// sensor health values the gauge always reports (0 when none), so an alert
// on "offline > 0" has a series to read before the first sensor goes down.
var sensorHealths = []string{"online", "late", "stale", "offline", "error", "unknown"}

func (c *Collector) collectSensors(ch chan<- prometheus.Metric, rows []postgres.OpsSensorCount) {
	type key struct{ kind, value string }
	health := map[key]int64{}
	config := map[key]int64{}
	sdk := map[key]int64{}
	sdkLatest := c.cfg.SDKLatest
	if c.cfg.SDKLatestFunc != nil {
		sdkLatest = c.cfg.SDKLatestFunc()
	}
	for _, kind := range []string{"platform", "tenant"} {
		for _, h := range sensorHealths {
			health[key{kind, h}] = 0
		}
		for _, s := range sensor.AllSDKStatuses() {
			sdk[key{kind, string(s)}] = 0
		}
	}
	for _, r := range rows {
		kind := "tenant"
		if r.Platform {
			kind = "platform"
		}
		h := r.Health
		if _, known := health[key{kind, h}]; !known {
			h = "unknown"
		}
		health[key{kind, h}] += r.Count
		if r.ConfigHealth != "" {
			config[key{kind, configHealthLabel(r.ConfigHealth)}] += r.Count
		}
		sdk[key{kind, string(sensor.ClassifySDK(r.SDKVersion, sdkLatest, c.cfg.SDKMin, c.cfg.SDKAdvisories))}] += r.Count
	}
	for k, n := range health {
		ch <- prometheus.MustNewConstMetric(descSensors, prometheus.GaugeValue, float64(n), k.kind, k.value)
	}
	for k, n := range config {
		ch <- prometheus.MustNewConstMetric(descSensorConfig, prometheus.GaugeValue, float64(n), k.kind, k.value)
	}
	for k, n := range sdk {
		ch <- prometheus.MustNewConstMetric(descSensorSDK, prometheus.GaugeValue, float64(n), k.kind, k.value)
	}
}

// configHealthLabel keeps the label to the values the column allows.
func configHealthLabel(v string) string {
	switch v {
	case "ok", "attention", "impaired", "blocked":
		return v
	default:
		return "other"
	}
}

// snapshot returns the cached snapshot, reading a new one when it is older
// than MaxAge. Concurrent scrapes wait for the one read.
func (c *Collector) snapshot() (postgres.OpsSnapshot, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.readAt.IsZero() && time.Since(c.readAt) < c.cfg.MaxAge {
		return c.snap, c.ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.Timeout)
	defer cancel()
	snap, err := c.source(ctx)
	c.readAt = time.Now()
	if err != nil {
		c.ok = false
		if c.log != nil {
			c.log.Warn("operator metrics: reading the platform counts failed", "error", err)
		}
		return snap, false
	}
	c.snap, c.ok = snap, true
	return snap, true
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// collectQueue emits the queue depth with closed-set labels: a stage outside
// the catalog is "other" (none is "none"), a class outside the priorities
// is "other", a wait outside the three reasons is dropped; the tool label is
// already a platform tool, "_custom" or empty ("none").
func collectQueue(ch chan<- prometheus.Metric, rows []postgres.OpsQueueDepth) {
	stages := stageIDs()
	sum := map[[4]string]int64{}
	for _, r := range rows {
		switch r.Wait {
		case postgres.QueueWaitReady, postgres.QueueWaitHostBusy, postgres.QueueWaitScheduled:
		default:
			continue
		}
		st := r.Stage
		switch {
		case st == "":
			st = "none"
		case !stages[st]:
			st = "other"
		}
		tool := r.Tool
		if tool == "" {
			tool = "none"
		}
		class := r.Class
		switch command.CommandPriority(class) {
		case command.CommandPriorityLow, command.CommandPriorityNormal, command.CommandPriorityHigh, command.CommandPriorityCritical:
		default:
			class = "other"
		}
		sum[[4]string{st, tool, class, r.Wait}] += r.Count
	}
	for k, n := range sum {
		ch <- prometheus.MustNewConstMetric(descQueueDepth, prometheus.GaugeValue, float64(n), k[0], k[1], k[2], k[3])
	}
}

// stageIDs is the catalog's stage ids ("scan.ports@1").
var stageIDs = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	for _, s := range stage.All() {
		out[s.ID()] = true
	}
	return out
})
