package server

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"

	scmappsvc "github.com/openctemio/openctem/server/internal/app/scmapp"

	aicheckapp "github.com/openctemio/openctem/server/internal/app/aicheck"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	assettechapp "github.com/openctemio/openctem/server/internal/app/assettech"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/closuremode"
	"github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/commandlog"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/integration"
	"github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/systemstatus"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	"github.com/openctemio/openctem/server/internal/app/defectdojo"
	easmdnsapp "github.com/openctemio/openctem/server/internal/app/easmdns"
	explorationapp "github.com/openctemio/openctem/server/internal/app/exploration"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/ingestqueue"
	"github.com/openctemio/openctem/server/internal/app/outbox"
	"github.com/openctemio/openctem/server/internal/app/reclassify"
	"github.com/openctemio/openctem/server/internal/app/scancoverage"
	"github.com/openctemio/openctem/server/internal/app/sla"
	webverifyapp "github.com/openctemio/openctem/server/internal/app/webverify"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/controller"
	"github.com/openctemio/openctem/server/internal/infra/jobs"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	integrationdom "github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/pagemon"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
	"github.com/openctemio/openctem/server/pkg/version"
)

// sensorStaleTimeout is the shortest time from a sensor's heartbeat deadline
// to offline on the heartbeat ladder (sensordom.LadderOfflineFloor; each
// sensor is judged against its own deadline, pkg/domain/sensor/liveness.go).
// The doorbell never advises an interval above half of it
// (heartbeatDoorbellConfig), which is also below half of every sensor's own
// offline distance.
const sensorStaleTimeout = sensordom.LadderOfflineFloor

// ddTenantSyncerAdapter adapts *defectdojo.SyncService (which returns a
// SyncResult) to the scheduler's error-only TenantSyncer, so the controller
// package need not import app/defectdojo.
type ddTenantSyncerAdapter struct{ svc *defectdojo.SyncService }

func (a ddTenantSyncerAdapter) SyncTenant(ctx context.Context, tenantID shared.ID) error {
	_, err := a.svc.SyncTenant(ctx, tenantID)
	return err
}

// controllerMetrics returns the process-wide controller metrics collector.
//
// It is memoised because controller.NewPrometheusMetrics uses promauto, which
// registers on the Prometheus default registerer and panics on a duplicate
// registration. NewWorkers is called once by the server, but a test (or any
// future second composition root) that builds Workers twice would otherwise
// take the process down.
var controllerMetrics = sync.OnceValue(func() controller.Metrics {
	return controller.NewPrometheusMetrics("openctem")
})

// Workers holds all background worker instances.
type Workers struct {
	JobWorker                 *jobs.Worker
	AITriageRecoveryJob       *jobs.AITriageRecoveryJob
	AIQueue                   *aitriage.QueueWorker
	AIChecks                  *aicheckapp.Engine
	ScanScheduler             *scan.ScanScheduler
	CommandExpirationChecker  *command.ExpirationChecker
	OutboxScheduler           *outbox.Scheduler
	FindingLifecycleScheduler *finding.FindingLifecycleScheduler
	NotificationCleanupTicker *time.Ticker
	notificationService       *integration.NotificationService
	// SessionCleanupTicker periodically deletes expired/revoked
	// sessions and refresh tokens. Without this the tables grow
	// unboundedly because logout marks rows as 'revoked' (not deleted)
	// and refresh-token rotation marks old rows as 'used' (not deleted).
	// SessionService.CleanupExpiredSessions() exists in the codebase
	// but was never wired into a worker until this hookup.
	SessionCleanupTicker *time.Ticker
	sessionService       *auth.SessionService
	// signInDoors drops old sign-in counts on the same ticker.
	signInDoors interface {
		DeleteStaleSignInDoors(context.Context) (int64, error)
	}
	ControllerManager *controller.Manager

	// cleanupStopCh signals the ticker-driven cleanup goroutines (notification
	// + session) to exit; cleanupWG lets Stop() join them. time.Ticker.Stop()
	// does not close its channel, so a bare `for range ticker.C` loop would
	// leak the goroutine — these let them shut down cleanly.
	cleanupStopCh chan struct{}
	cleanupWG     sync.WaitGroup

	// AssetLifecycleWorker is exposed so the HTTP layer can invoke
	// the dry-run endpoint against the same worker instance the
	// cron controller uses. Keeps us from double-constructing the
	// worker and, more importantly, means settings changes observed
	// by the cron side are visible to the dry-run side on the next
	// tick.
	AssetLifecycleWorker *assetapp.AssetLifecycleWorker
}

// WorkerDeps contains dependencies needed to create workers.
type WorkerDeps struct {
	Config   *config.Config
	Log      *logger.Logger
	DB       *sql.DB
	Repos    *Repositories
	Services *Services
	// PingRedis is the system watch's Redis check; nil: not checked.
	PingRedis func(ctx context.Context) error
}

// adminAuditRetentionConfig maps the operator-facing ADMIN_AUDIT_RETENTION_*
// settings onto the controller config.
//
// This used to be a literal with DryRun hardcoded to true, so admin_audit_logs
// grew forever and no environment variable could change that. DryRun still
// DEFAULTS to true (see config.AdminAuditRetentionConfig) — the point is that
// an operator can now turn it off.
func adminAuditRetentionConfig(cfg *config.Config, log *logger.Logger) *controller.AuditRetentionControllerConfig {
	return &controller.AuditRetentionControllerConfig{
		Interval:      cfg.AdminAuditRetention.Interval,
		RetentionDays: cfg.AdminAuditRetention.RetentionDays,
		BatchSize:     cfg.AdminAuditRetention.BatchSize,
		DryRun:        cfg.AdminAuditRetention.DryRun,
		Logger:        log.With("controller", "admin-audit-retention"),
	}
}

// registerAddressAutoAdd schedules the address auto add (research/425),
// under its controller lease (one replica at a time).
func registerAddressAutoAdd(m *controller.Manager, repos *Repositories, svc *Services, log *logger.Logger) {
	if a := newAddressAutoAdd(repos, svc, log.With("controller", "easm-address-auto-add")); a != nil {
		m.Register(controller.NewEASMAddressAutoAddController(a, svc.Module, 0))
	}
}

// registerPurgeControllers schedules the time-based deletes that had no caller:
// expired invitations, expired platform-admin sessions and reviewed quarantined
// sensor results. Each runs under its controller lease, so one replica at a
// time; a missing dependency leaves that purge unregistered.
func registerPurgeControllers(m *controller.Manager, cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) {
	if svc.Tenant != nil {
		m.Register(controller.NewPurgeController("invitation-purge", cfg.Worker.InvitationPurgeInterval,
			svc.Tenant.CleanupExpiredInvitations, log.With("controller", "invitation-purge")))
	}
	if svc.Onboarding != nil {
		// Decided and expired join requests carry the requester's address:
		// gone 30 days after (RFC-104).
		m.Register(controller.NewPurgeController("join-request-purge", cfg.Worker.InvitationPurgeInterval,
			svc.Onboarding.Purge, log.With("controller", "join-request-purge")))
	}
	if svc.AccountDeletion != nil {
		// Accounts whose deletion grace period ended are erased (RFC-104).
		m.Register(controller.NewPurgeController("account-erase", cfg.Worker.InvitationPurgeInterval,
			svc.AccountDeletion.EraseDue, log.With("controller", "account-erase")))
	}
	if svc.OrgDeletion != nil {
		// Organizations whose deletion grace period ended are deleted
		// (docs/architecture/organization-deletion.md).
		m.Register(controller.NewPurgeController("organization-delete", cfg.Worker.InvitationPurgeInterval,
			svc.OrgDeletion.PurgeDue, log.With("controller", "organization-delete")))
	}
	if svc.AIMaskMaps != nil {
		// AI run masking maps past AI_MASK_MAP_TTL
		// (docs/architecture/ai-context-masking.md).
		m.Register(controller.NewPurgeController("ai-mask-map-purge", time.Hour,
			svc.AIMaskMaps.Purge, log.With("controller", "ai-mask-map-purge")))
	}
	if repos.AdminConsole != nil {
		console := repos.AdminConsole
		m.Register(controller.NewPurgeController("admin-session-purge", cfg.Worker.AdminSessionPurgeInterval,
			func(ctx context.Context) (int64, error) { return console.DeleteExpiredSessions(ctx, time.Now()) },
			log.With("controller", "admin-session-purge")))
	}
	if supportSvc := newSupportAccessService(repos, svc, log); supportSvc != nil {
		// Support sessions end with the console session that opened them
		// (expiry, idle), when their grant ends, or after 30 minutes unused;
		// sign-out ends them at once (adminconsole). Both audit rows and the
		// owners' email follow each ended session.
		m.Register(controller.NewPurgeController("support-session-sweep", time.Minute,
			func(ctx context.Context) (int64, error) {
				n, err := supportSvc.EndStaleSessions(ctx)
				return int64(n), err
			},
			log.With("controller", "support-session-sweep")))
	}
	if repos.MCPOAuth != nil {
		// Ended MCP OAuth requests, tokens, grants and unused clients (RFC-062).
		mcp := repos.MCPOAuth
		m.Register(controller.NewPurgeController("mcp-oauth-purge", time.Hour,
			func(ctx context.Context) (int64, error) { return mcp.PurgeForPlatform(ctx, time.Now()) },
			log.With("controller", "mcp-oauth-purge")))
	}
	if repos.SensorResult != nil {
		quarantine := repos.SensorResult
		retention := cfg.Worker.QuarantineRetention
		if retention <= 0 {
			retention = 30 * 24 * time.Hour
		}
		m.Register(controller.NewPurgeController("sensor-result-quarantine-purge", cfg.Worker.QuarantinePurgeInterval,
			func(ctx context.Context) (int64, error) {
				n, err := quarantine.PurgeReviewed(ctx, time.Now().Add(-retention))
				return int64(n), err
			},
			log.With("controller", "sensor-result-quarantine-purge")))
	}
}

// quarantineRetention is how long a pending quarantined result stays eligible
// for the automatic release.
func quarantineRetention(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Worker.QuarantineRetention > 0 {
		return cfg.Worker.QuarantineRetention
	}
	return 30 * 24 * time.Hour
}

// heldReleaseInterval is how often held out-of-contract results are
// re-checked against their tools' current descriptors.
const heldReleaseInterval = 5 * time.Minute

// registerHeldResultRelease re-evaluates held out-of-contract results on a
// schedule (ingest.ReleaseOutOfContract), a bounded number per run.
func registerHeldResultRelease(m *controller.Manager, svc *Services, cfg *config.Config, log *logger.Logger) {
	if svc.Ingest == nil {
		return
	}
	ing := svc.Ingest
	retention := quarantineRetention(cfg)
	m.Register(controller.NewPurgeController("sensor-result-auto-release", heldReleaseInterval,
		func(ctx context.Context) (int64, error) {
			st, err := ing.ReleaseOutOfContract(ctx, ingest.ReleaseOptions{Retention: retention})
			if st.Released > 0 || st.Failed > 0 {
				log.Info("held sensor results re-checked", "groups", st.Groups, "examined", st.Examined,
					"released", st.Released, "kept", st.Kept, "failed", st.Failed)
			}
			return int64(st.Released), err
		},
		log.With("controller", "sensor-result-auto-release")))
}

// secondPersonSettleInterval is how often a "second person" turn-off whose
// time has come is written down and told to the organization. Reads already
// apply it on time; this is only the notice and the stored value.
const secondPersonSettleInterval = 5 * time.Minute

func registerSecondPersonSettle(m *controller.Manager, svc *Services, log *logger.Logger) {
	if svc.Tenant == nil {
		return
	}
	m.Register(controller.NewPurgeController("second-person-settle", secondPersonSettleInterval,
		func(ctx context.Context) (int64, error) {
			n, err := svc.Tenant.SettleSecondPerson(ctx, time.Now())
			return int64(n), err
		},
		log.With("controller", "second-person-settle")))
}

// signerLedgerSyncInterval is how often the job signer's ledger is narrowed
// to the database (RFC-040 P2).
const signerLedgerSyncInterval = 10 * time.Minute

// registerSignerLedgerSync narrows the job signer's scope ledger to the
// database on a schedule: a narrowing that did not reach the signer, or a
// change written outside the scope service, is caught here. The signer
// never widens from it. Only with a job signer (SIGNER_SOCKET).
func registerSignerLedgerSync(m *controller.Manager, svc *Services, log *logger.Logger) {
	if svc.JobSigner == nil || svc.Scope == nil {
		return
	}
	scopeSvc := svc.Scope
	m.Register(controller.NewPurgeController("signer-ledger-sync", signerLedgerSyncInterval,
		func(ctx context.Context) (int64, error) { return 0, scopeSvc.SyncLedger(ctx) },
		log.With("controller", "signer-ledger-sync")))
}

// NewWorkers initializes all background workers.
func NewWorkers(deps *WorkerDeps) (*Workers, error) {
	cfg := deps.Config
	log := deps.Log
	repos := deps.Repos
	svc := deps.Services

	w := &Workers{}

	// Initialize the job worker. This is unconditional on purpose: the asynq
	// server consumes AI-triage, Jira-sync and GitHub-sync tasks as well as
	// email, and those are enqueued regardless of SMTP. Gating the worker on
	// svc.Email meant a default deployment (SMTP_ENABLED=false) enqueued those
	// tasks and never consumed them. jobs.NewWorker logs which handlers it had
	// to skip.
	var err error
	w.JobWorker, err = NewJobWorker(cfg, svc.Email, svc.AIQueueWorker, log)
	if err != nil {
		return nil, err
	}

	w.AIQueue = svc.AIQueueWorker
	w.AIChecks = svc.AIChecks

	// Initialize AI triage recovery job if AI triage service is available
	if svc.AITriage != nil && cfg.AITriage.RecoveryEnabled {
		w.AITriageRecoveryJob = jobs.NewAITriageRecoveryJob(svc.AITriage, &cfg.AITriage, log)
		log.Info("AI triage recovery job initialized",
			"interval", cfg.AITriage.RecoveryInterval,
			"stuck_duration", cfg.AITriage.RecoveryStuckDuration,
			"batch_size", cfg.AITriage.RecoveryBatchSize,
		)
	}

	// Initialize scan scheduler
	w.ScanScheduler = scan.NewScanScheduler(
		repos.Scan,
		svc.Scan, scan.ScanSchedulerConfig{
			CheckInterval: time.Minute,
		}, log,
	)

	// Initialize command expiration checker
	w.CommandExpirationChecker = command.NewExpirationChecker(
		repos.Command,
		svc.ScanRun,
		command.ExpirationCheckerConfig{
			CheckInterval: time.Minute,
			// Owns platform-job queue expiry too, because expiring a job has to
			// tell the owning scan run why. Previously JobRecoveryController's
			// MaxQueueMinutes, where the expiry notified nobody.
			MaxQueueMinutes: 60,
		},
		log,
	)

	// Initialize notification scheduler
	w.OutboxScheduler = outbox.NewScheduler(
		svc.Outbox,
		outbox.DefaultSchedulerConfig(),
		log,
	)

	// Initialize finding lifecycle scheduler
	// Handles feature branch finding expiry
	w.FindingLifecycleScheduler = finding.NewFindingLifecycleScheduler(
		repos.Finding,
		repos.Tenant,
		finding.DefaultFindingLifecycleSchedulerConfig(),
		log,
	)

	// Store notification service reference for cleanup worker
	w.notificationService = svc.Notification

	// Store session service reference for the session cleanup worker.
	// Started in Workers.Start() — see comment on SessionCleanupTicker.
	w.sessionService = svc.Session
	w.signInDoors = repos.User

	// Note: Template sync uses lazy sync on scan trigger, no background worker needed.
	// Templates are synced on-demand when a scan uses custom templates.

	// Initialize controller manager for background tasks.
	//
	// Metrics is the single seam through which every registered controller is
	// observed — Manager.reconcileOnce records duration/items/errors per
	// controller name, and skips all of it when Metrics is nil. It was nil, so
	// none of the background controllers were observable: a reaper that errors
	// on every tick looked identical to one with nothing to do. The collectors
	// register on the Prometheus default registerer, which is what /metrics
	// serves.
	w.ControllerManager = controller.NewManager(&controller.ManagerConfig{
		Logger:  log.With("component", "controller-manager"),
		Metrics: controllerMetrics(),
		// Exclusive controllers (retention sweeps, threat-intel refresh) run
		// on one replica at a time under a controller lease (RFC-046 P1.8).
		Leases:      postgres.NewControllerLeaseRepository(&postgres.DB{DB: deps.DB}),
		LeaseHolder: postgres.LeaseHolderID(),
	})

	// Register controllers
	sensorHealth := controller.NewSensorHealthController(
		repos.Sensor,
		svc.Audit,
		&controller.SensorHealthControllerConfig{
			Interval:     30 * time.Second,
			StaleTimeout: sensorStaleTimeout,
			Logger:       log.With("controller", "sensor-health"),
		},
	)
	// sensor.offline was a subscribable event type that nothing emitted; the
	// controller is the one place that sees the online -> offline transition.
	if svc.Outbox != nil {
		sensorHealth.SetNotifier(svc.Outbox)
	}
	// The offline transition also goes on the sensor's activity timeline.
	if svc.Sensor != nil {
		sensorHealth.SetEventRecorder(svc.Sensor)
	}
	// No offline conviction while the platform itself is degraded (RFC-035
	// D3): just started, stalled, or slow to handle heartbeats.
	sensorHealth.SetPlatformHealth(svc.SensorPlatformHealth)
	// Judges from the liveness store in redis mode, compares in shadow mode.
	if svc.Sensor != nil {
		sensorHealth.SetLiveness(svc.Sensor.LivenessMode(), svc.Sensor.LivenessStore())
	}
	// An offline conviction ends the sensor's leases at once.
	sensorHealth.SetLeaseExpirer(repos.Command)
	w.ControllerManager.Register(sensorHealth)
	// How many sensors still use a legacy rda_ key (a gauge and a log line
	// when it changes).
	w.ControllerManager.Register(controller.NewSensorLegacyKeysController(repos.Sensor, log.With("controller", "sensor-legacy-keys")))

	// Ingest receipts (RFC-122): action rows after 90 days, run receipts
	// and daily ingest facts after 400 days, expired Idempotency-Key
	// records; upload receipts stay.
	if repos.IngestReceipt != nil {
		ctl := controller.NewIngestReceiptRetentionController(repos.IngestReceipt, 0)
		if repos.IdempotencyKey != nil {
			ctl.WithIdempotencyKeys(repos.IdempotencyKey)
		}
		w.ControllerManager.Register(ctl)
	}

	// Retired import sources: archive and restore batches a request did
	// not finish.
	if svc.SourceRetire != nil {
		w.ControllerManager.Register(controller.NewSourceRetirementController(svc.SourceRetire, 0))
	}

	// Ingest queue (RFC-122): finished jobs and reports after 30 days,
	// stored upload parts once nobody will open them.
	if repos.IngestJob != nil {
		w.ControllerManager.Register(controller.NewIngestQueueRetentionController(repos.IngestJob, 0))
	}

	// CI alerts (RFC-051 §10.6): missed schedules, lost coverage, failing
	// default branches and outdated runners, once each while they hold; and
	// findings only a stale CI pipeline reported become not observed.
	if repos.CIRun != nil {
		var notifier cirunapp.Notifier
		if svc.Outbox != nil {
			notifier = svc.Outbox
		}
		var auditor cirunapp.Auditor
		if svc.Audit != nil {
			auditor = svc.Audit
		}
		job := cirunapp.NewAlertJob(repos.CIRun, notifier, auditor, cirun.StatusPolicy{}, log)
		job.SetVersionSource(ciRunnerVersionPolicy(deps.Config, log))
		w.ControllerManager.Register(controller.NewCIAlertsController(job, 0))
		// Retention: expired run token hashes, run findings after 90 days,
		// runs after 400 days (each scan workflow keeps its latest runs).
		w.ControllerManager.Register(controller.NewCIRetentionController(cirunapp.NewRetentionJob(repos.CIRun, log), 0))
		// Runs whose gate job never ran are concluded as not judged (fail)
		// after the pipeline window.
		w.ControllerManager.Register(controller.NewCISweepController(cirunapp.NewSweepJob(repos.CIRun, auditor, log), 0))
		// The OpenCTEM gate as a GitHub check run or GitLab commit status, and
		// the pull or merge request comment (RFC-077).
		if repos.SCMApp != nil {
			job := newCIDecorationJob(deps.Config, repos, svc, log)
			if svc.Outbox != nil {
				job.SetNotifier(svc.Outbox)
			}
			w.ControllerManager.Register(controller.NewCIDecorationController(job, 0))
		}
	}

	jobRecovery := controller.NewJobRecoveryController(
		repos.Command,
		&controller.JobRecoveryControllerConfig{
			Interval:      60 * time.Second,
			LeaseDuration: commanddom.ClampLeaseDuration(cfg.SensorConfig.CommandLease),
			MaxRetries:    commanddom.MaxDispatchAttempts,
			Logger:        log.With("controller", "job-recovery"),
		},
	)
	// A poison command (dispatch attempts exhausted) fails its workflow step.
	if svc.ScanRun != nil {
		jobRecovery.SetStepFailureNotifier(svc.ScanRun)
	}
	w.ControllerManager.Register(jobRecovery)

	// Automation runs a restart left pending or running go on from their last
	// finished step, or end failed with the reason (on start and every minute).
	var runner controller.RunContinuer
	if svc.WorkflowExecutor != nil {
		runner = svc.WorkflowExecutor
	}
	w.ControllerManager.Register(controller.NewAutomationRunReaper(repos.WorkflowRun, runner, log))
	// Simulate runs are kept 30 days, live runs 180 (RFC-125).
	w.ControllerManager.Register(controller.NewAutomationRunRetention(repos.WorkflowDelivery, log))

	// One-off scans that never ran are archived after 30 days (audited).
	w.ControllerManager.Register(controller.NewOneOffScanArchiveController(svc.Scan, 0, 0))

	// Scan timeout controller: enforces per-scan timeout_seconds on running scan_runs
	scanTimeout := controller.NewScanTimeoutController(
		repos.ScanRun,
		&controller.ScanTimeoutControllerConfig{
			Interval: 60 * time.Second,
			Logger:   log.With("controller", "scan-timeout"),
		},
	)
	// A run the reaper ends fires the run-finished event (automations) like
	// any other (research/62 P0-11).
	if svc.ScanRun != nil {
		scanTimeout.SetReapedRunListener(svc.ScanRun.NotifyRunsReaped)
	}
	w.ControllerManager.Register(scanTimeout)

	// Scan windows (RFC-067 §6.4): a running job whose window closed gets
	// its grace, then goes back to the queue for the next opening.
	if svc.Command != nil && repos.ScanWindowPolicy != nil {
		w.ControllerManager.Register(controller.NewScanWindowClosingController(
			svc.Command, repos.ScanWindowPolicy, time.Minute, log.With("controller", "scan-window-closing")))
	}

	// Exclusions reach running work: a job an exclusion now covers is
	// stopped and goes back to the queue without it.
	if svc.Command != nil {
		w.ControllerManager.Register(controller.NewScanExclusionStopController(
			svc.Command, 30*time.Second, log.With("controller", "scan-exclusion-stop")))
	}

	// Stalled run repair (research/62 SG-10): a run whose chained step waits
	// for a report that failed or expired, or whose plan was saved without
	// its commands, is advanced again.
	if svc.ScanRun != nil {
		w.ControllerManager.Register(controller.NewStalledRunRepairController(
			svc.ScanRun, time.Minute, log.With("controller", "stalled-run-repair")))
	}

	// Scan retry controller: dispatches automatic retries for failed scans
	// with retry budget remaining (uses exponential backoff)
	w.ControllerManager.Register(controller.NewScanRetryController(
		repos.ScanRun,
		svc.Scan, // scan service implements RetryDispatcher
		&controller.ScanRetryControllerConfig{
			Interval:  60 * time.Second,
			BatchSize: 100,
			Logger:    log.With("controller", "scan-retry"),
		},
	))

	// Coverage scheduler: license-aware rolling coverage (RFC-007), rebuilt on
	// the Tenable.sc sensor connector (RFC-047 §9): each batch is a
	// connector_scan sized against Tenable.sc's own license numbers. Behind
	// the connector switch (integrationdom.TenableConnectorEnabled, D-14).
	if integrationdom.TenableConnectorEnabled && svc.TenableSC != nil {
		w.ControllerManager.Register(controller.NewCoverageScheduler(
			repos.Integration,
			repos.ScanCoverage,
			connectorCoverageDispatcher{svc: svc.TenableSC},
			&controller.CoverageSchedulerConfig{
				Interval: 5 * time.Minute,
				// Each batch passes a scan trigger's target checks (RFC-042 F16).
				Gate:      svc.Scan,
				Connector: svc.TenableSC,
				Logger:    log.With("controller", "coverage-scheduler"),
			},
		))
	}

	// Report scheduler: runs due report_schedules, renders the executive summary,
	// and emails it to recipients. Only registered when email is configured
	// (otherwise every run would fail delivery). This is the controller that was
	// missing — schedules could be created in the UI but never executed.
	if svc.Email != nil && svc.Email.IsConfigured() {
		reportScheduler := controller.NewReportScheduler(
			repos.ReportSchedule,
			repos.Finding,
			svc.Email,
			nil,        // TenantNamer optional; report header falls back to tenant id
			svc.Module, // ModuleGuard: skip tenants without the reports module
			controller.ReportSchedulerConfig{Interval: time.Minute},
			log,
		)
		// Recipients are re-checked at send time: members or allowed domains (D12).
		reportScheduler.SetRecipientPolicy(repos.Tenant)
		// Each report renders under its creator's data scope (D6).
		reportScheduler.SetScopeResolver(svc.DataScope)
		w.ControllerManager.Register(reportScheduler)
	}

	// Continuous retest (RFC-039): settle stale retests and serve due
	// auto-retest ticks. Auto-retest is per tenant and off by default
	// (settings.retest.auto_enabled); each tick is claimed by compare-and-set,
	// so every replica can run this controller without double-firing.
	if svc.Retest != nil {
		w.ControllerManager.Register(controller.NewRetestScheduler(
			svc.Retest, repos.FindingRetest, time.Minute, log,
		))
	}

	// Findings that only a tool without a run for 30 days still sees go on
	// Ready to close; a person decides.
	w.ControllerManager.Register(controller.NewIdleToolClosureController(repos.Finding,
		closuremode.Decider{Settings: svc.Tenant, Repo: repos.Finding, Log: log.With("controller", "idle-tool-closure")}))

	w.ControllerManager.Register(controller.NewDataExpirationController(
		repos.Suppression,
		repos.ScopeExcl,
		svc.Audit,
		&controller.DataExpirationControllerConfig{
			Interval:               1 * time.Hour,
			AuditRetentionDays:     cfg.AuditRetention.Days,
			AuditArchive:           svc.AuditArchive,
			AuditRetentionDisabled: !cfg.AuditRetention.Enabled,
			Logger:                 log.With("controller", "data-expiration"),
		},
	).SetScopeTargetExpirer(repos.ScopeTarget).SetAuditLog(svc.Audit))

	// Asset change timeline (RFC-069): partitions, retention, TTL expiry.
	w.ControllerManager.Register(controller.NewAssetChangeTimelineController(
		repos.AssetChangeEvents, svc.Asset, cfg.AssetChangeRetentionDays,
		log.With("controller", "asset-change-timeline")))

	// Dashboard facts (docs/architecture/dashboards.md, "Facts maintainer"):
	// the change queue every 30 s; full runs, age bands and partitions.
	w.ControllerManager.Register(controller.NewDashboardFactsController(
		repos.DashboardFacts, log.With("controller", "dashboard-facts")))
	w.ControllerManager.Register(controller.NewDashboardFactReconcileController(
		repos.DashboardFacts, log.With("controller", "dashboard-facts-reconcile")))
	// The open findings of the day, stored for true past figures.
	w.ControllerManager.Register(controller.NewDashboardDaySnapshotController(
		repos.DashboardFacts, log.With("controller", "dashboard-day-snapshot")))
	// Daily totals of the attack surface changes.
	w.ControllerManager.Register(controller.NewSurfaceChangeDaysController(
		repos.EASMChange, svc.Module, log.With("controller", "surface-change-days")))
	// Dashboard snapshots: scheduled refreshes, every minute.
	w.ControllerManager.Register(controller.NewDashboardSnapshotsController(
		svc.DashboardWidgets, log.With("controller", "dashboard-snapshots")))
	// Attack surface posture: scheduled refreshes of the posture facts.
	if svc.Module != nil {
		svc.Posture.SetModuleGuard(svc.Module) // skip tenants with attack_surface off
	}
	w.ControllerManager.Register(controller.NewEASMPostureController(
		svc.Posture, log.With("controller", "easm-posture")))

	w.ControllerManager.Register(controller.NewRoleSyncController(
		deps.DB,
		&controller.RoleSyncControllerConfig{
			Interval: 1 * time.Hour,
			Logger:   log.With("controller", "role-sync"),
		},
	))

	// VEX statements past their expiry are withdrawn: their findings reopen.
	if svc.VEX != nil {
		w.ControllerManager.Register(controller.NewVEXStatementExpiryController(
			svc.VEX, log.With("controller", "vex-statement-expiry")))
		w.ControllerManager.Register(controller.NewVEXRequestCleanupController(
			svc.VEX, log.With("controller", "vex-request-cleanup")))
	}

	// Rule sources: scheduled, requested and webhook syncs; snapshot collection.
	if svc.ContentSource != nil {
		svc.ContentSource.SetModuleGuard(svc.Module) // skip organizations with rule sources off
		w.ControllerManager.Register(controller.NewContentSourceSyncController(
			svc.ContentSource, log.With("controller", "content-source-sync")))
	}

	// Access requests: unconfirmed ones go after 24 h, decided ones after 90 days.
	if svc.AccessRequest != nil {
		w.ControllerManager.Register(controller.NewAccessRequestRetentionController(
			svc.AccessRequest, log.With("controller", "access-request-retention")))
	}

	// Assistant conversations go once their organization's retention has
	// passed since the last message.
	if svc.AssistantConversations != nil {
		w.ControllerManager.Register(controller.NewAssistantRetentionController(
			svc.AssistantConversations, log.With("controller", "assistant-retention")))
	}

	// Sign-up events are kept 90 days.
	if svc.SignupEvents != nil {
		w.ControllerManager.Register(controller.NewSignupEventRetentionController(
			svc.SignupEvents, log.With("controller", "signup-event-retention")))
	}

	// Refused sign-ins are kept 30 days.
	if svc.RefusedSignIns != nil {
		w.ControllerManager.Register(controller.NewRefusedSignInRetentionController(
			svc.RefusedSignIns, log.With("controller", "refused-sign-in-retention")))
	}

	// Domain re-verify sweep (SSO P1): periodically re-checks verified domains;
	// a domain whose TXT record vanished is downgraded to failed (fail-closed),
	// so a lapsed/hijacked domain loses SSO JIT authority.
	if svc.DomainVerify != nil {
		w.ControllerManager.Register(controller.NewDomainReverifyController(
			svc.DomainVerify,
			&controller.DomainReverifyControllerConfig{
				Interval:  12 * time.Hour,
				Staleness: 24 * time.Hour,
				BatchSize: 100,
				Logger:    log.With("controller", "domain-reverify"),
			},
		))
	}

	// SAML IdP certificate expiry: owners are alerted 30, 7 and 1 days before
	// and on expiry, once per level per certificate.
	if svc.SAML != nil {
		w.ControllerManager.Register(controller.NewSAMLCertExpiryController(
			svc.SAML, 6*time.Hour, log.With("controller", "saml-cert-expiry")))
	}
	// Client secrets of OIDC identity providers: the same notices.
	if svc.SSO != nil {
		expiry := controller.NewSSOSecretExpiryController(
			svc.SSO, 6*time.Hour, log.With("controller", "sso-secret-expiry"))
		if svc.SignInDrafts != nil {
			expiry.SweepDraftsWith(svc.SignInDrafts)
		}
		w.ControllerManager.Register(expiry)
	}

	// External members' access end dates (RFC-058): an expired membership is
	// suspended within a minute.
	if svc.Tenant != nil {
		w.ControllerManager.Register(controller.NewMemberAccessExpiryController(svc.Tenant, time.Minute, 200,
			log.With("controller", "member-access-expiry")))
	}

	// The end of compensating controls lowering priority: notices, then the
	// open findings are queued once.
	if svc.ControlLowering != nil {
		w.ControllerManager.Register(controller.NewControlLoweringController(svc.ControlLowering,
			log.With("controller", "control-lowering")))
	}

	// API keys that expire within a week: their holder is told once.
	if svc.APIKey != nil {
		w.ControllerManager.Register(controller.NewAPIKeyExpiryNoticeController(svc.APIKey, time.Hour, 200,
			log.With("controller", "api-key-expiry-notice")))
	}

	// Authorization letters that end soon: administrators are told 30 and 7
	// days before.
	if svc.ScopeLetters != nil {
		if svc.Module != nil {
			svc.ScopeLetters.SetModuleGuard(svc.Module) // skip organizations with scope off
		}
		w.ControllerManager.Register(controller.NewScopeLetterExpiryNoticeController(svc.ScopeLetters, time.Hour, 200,
			log.With("controller", "scope-letter-expiry-notice")))
	}

	// Proxy pools in use that nobody said where they lead: people who may
	// change them are told once.
	if svc.ProxyPool != nil {
		w.ControllerManager.Register(controller.NewProxyPoolReachNoticeController(svc.ProxyPool, time.Hour, 200,
			log.With("controller", "proxy-pool-reach-notice")))
	}

	// Sensor pauses with an end time: cleared and recorded within a minute.
	if svc.Sensor != nil {
		w.ControllerManager.Register(controller.NewSensorPauseExpiryController(svc.Sensor, time.Minute, 200,
			log.With("controller", "sensor-pause-expiry")))
	}

	// Team memberships with an end date (RFC-050 W22): removed within a minute.
	if svc.Group != nil {
		w.ControllerManager.Register(controller.NewTeamMembershipExpiryController(svc.Group, time.Minute, 200,
			log.With("controller", "team-membership-expiry")))
	}

	// Idle Free workspaces: reminder, read-only, warnings, deletion due.
	if svc.IdleWorkspaces != nil {
		w.ControllerManager.Register(controller.NewIdleWorkspaceController(svc.IdleWorkspaces, 6*time.Hour,
			log.With("controller", "idle-workspaces")))
	}

	// Service-account keys whose creator lost service_accounts:manage are marked
	// revoked (the key-use check already refuses them).
	if svc.ServiceKeyGate != nil {
		w.ControllerManager.Register(controller.NewServiceKeyCreatorController(repos.ServiceAccount,
			svc.ServiceKeyGate, repos.MemberLifecycle, 5*time.Minute, log.With("controller", "service-key-creator")))
	}

	// AI agents without an active accountable owner or a fresh attestation
	// pause (every run start checks the same, fail closed).
	if svc.AIAnalysis != nil {
		if svc.Module != nil {
			svc.AIAnalysis.SetModuleGuard(svc.Module) // skip tenants with ai_triage off
		}
		w.ControllerManager.Register(controller.NewAIAgentSweepController(svc.AIAnalysis, time.Hour,
			log.With("controller", "ai-agent-sweep")))
		// Runs on AI workers end by their deadline, or when their analysis
		// job ended without a result: none waits forever.
		w.ControllerManager.Register(controller.NewAIWorkerRunSweepController(svc.AIAnalysis, time.Minute,
			log.With("controller", "ai-worker-run-sweep")))
	}
	// Work given to connected AI agents ends when nobody can do it any more.
	if svc.AIAgentWork != nil {
		w.ControllerManager.Register(controller.NewAIAgentWorkSweepController(svc.AIAgentWork, time.Minute,
			log.With("controller", "agent-work-sweep")))
	}
	// AI use cases whose automatic results people keep overriding fall back
	// from auto-apply to suggest.
	if svc.TenantAI != nil {
		w.ControllerManager.Register(controller.NewAIUseCaseDowngradeController(svc.TenantAI, 15*time.Minute,
			log.With("controller", "ai-use-case-downgrade")))
	}

	registerPurgeControllers(w.ControllerManager, cfg, repos, svc, log)
	registerAddressAutoAdd(w.ControllerManager, repos, svc, log)
	registerSignerLedgerSync(w.ControllerManager, svc, log)
	registerHeldResultRelease(w.ControllerManager, svc, cfg, log)

	approvalExpiry := controller.NewApprovalExpirationController(
		repos.FindingAcceptanceExpiry,
		svc.SLA,
		&controller.ApprovalExpirationControllerConfig{
			Interval:  1 * time.Hour,
			BatchSize: 100,
			Logger:    log.With("controller", "approval-expiration"),
		},
	)
	// Pending finding requests nobody decided by their decide-by time expire.
	if repos.FindingApproval != nil {
		approvalExpiry.SetOverdueRequests(repos.FindingApproval)
	}
	w.ControllerManager.Register(approvalExpiry)
	registerSecondPersonSettle(w.ControllerManager, svc, log)
	// The daily digest of finding requests waiting for each approver.
	if svc.Vulnerability != nil {
		w.ControllerManager.Register(controller.NewApprovalDigestController(svc.Vulnerability,
			log.With("controller", "approval-digest")))
	}
	// E-mail about people's own work, batched and limited per person.
	if svc.WorkMail != nil {
		w.ControllerManager.Register(controller.NewWorkEmailController(svc.WorkMail, log.With("controller", "work-email")))
	}
	if svc.AICheckMails != nil {
		w.ControllerManager.Register(controller.NewAICheckEmailController(svc.AICheckMails, log.With("controller", "ai-check-email")))
	}
	// Approver notices for requests VEX statements made, drained from the
	// requests table (the outbox) off the ingest path.
	if svc.Vulnerability != nil {
		w.ControllerManager.Register(controller.NewVEXRequestNoticeController(svc.Vulnerability,
			log.With("controller", "vex-request-notice")))
	}

	// A standing accepted risk or one-person false positive whose finding
	// turned worse is ended, flagged or withdrawn under the approval policy
	// (RFC-111 §6).
	if repos.FindingMaterialChange != nil && svc.Vulnerability != nil {
		w.ControllerManager.Register(controller.NewApprovalMaterialChangeController(
			repos.FindingMaterialChange, svc.Vulnerability, svc.SLA, svc.Vulnerability,
			10*time.Minute, 200, log.With("controller", "approval-material-change")))
	}

	// Asset identity model: derive identifiers for assets that predate it and
	// queue suspected duplicates for review (never merges).
	w.ControllerManager.Register(controller.NewAssetIdentityBackfillController(
		ingest.NewIdentityBackfill(repos.AssetIdentityBackfill, repos.AssetIdentifier, repos.AssetDedup,
			log.With("controller", "asset-identity-backfill")),
	))

	// Detected technologies (RFC-112): fill them for assets that predate
	// them and drop the component links ingest no longer creates.
	w.ControllerManager.Register(controller.NewAssetTechnologyBackfillController(
		assettechapp.NewBackfill(repos.AssetTechnologyBackfill,
			log.With("controller", "asset-technology-backfill"), cfg.Worker.AssetTechnologyBackfillReportOnly),
	))

	// Version-hidden technologies of curated public products: link the ones
	// stored before ingest linked them, so the matcher sees them.
	w.ControllerManager.Register(controller.NewAssetSoftwareLinkBackfillController(
		assettechapp.NewSoftwareLinkBackfill(repos.AssetTechnologyBackfill, repos.Software, softwareChangeSink(svc),
			log.With("controller", "asset-software-link-backfill")),
	))

	w.ControllerManager.Register(controller.NewScopeReconciliationController(
		repos.AccessControl,
		svc.ScopeRule,
		&controller.ScopeReconciliationControllerConfig{
			Interval: 30 * time.Minute,
			Logger:   log.With("controller", "scope-reconciliation"),
		},
	))

	// Tenable.sc sensor connector (RFC-047): settle finished connector_sync
	// commands and queue the next sync of each connector integration when due.
	if svc.TenableSC != nil && integrationdom.TenableConnectorEnabled {
		w.ControllerManager.Register(controller.NewTenableSCSyncController(repos.Integration, svc.TenableSC, log))
	}
	// Edge sync (RFC-159): settle finished relay jobs and queue the next
	// pull of each edge link when due.
	if svc.EdgeSync != nil {
		w.ControllerManager.Register(controller.NewEdgeSyncController(repos.EdgeLink, svc.EdgeSync, log))
	}

	// RFC-013 Phase 2c: periodically pull due DefectDojo integrations so the
	// co-existence sync is hands-off (nil-safe when the sync service is absent).
	if svc.DefectDojoSync != nil {
		w.ControllerManager.Register(controller.NewDefectDojoSyncController(
			repos.Integration,
			ddTenantSyncerAdapter{svc: svc.DefectDojoSync},
			log,
		))
	}

	// Threat intel — daily EPSS and hourly KEV refresh, a priority
	// recompute for only the findings whose CVE intel moved, and KEV
	// auto-escalation. Both report material changes to the vulnerability
	// event log (RFC-117).
	feeds := newFeedControllers(cfg, svc, repos, log)
	w.ControllerManager.Register(feeds.epss)
	w.ControllerManager.Register(feeds.kev)
	// Vulnerability bundles (RFC-066 §5.5): verified and imported into the
	// CVE corpus; nothing happens until VULNFEED_ROOT_KEY_ID is set and a
	// platform admin enables the "vulnfeed" source.
	if feeds.bundles != nil {
		// In relay mode the feed-relay controller imports, once the relay
		// delivered every file a release needs.
		w.ControllerManager.Register(controller.SkipWhen(feeds.bundles, relayMode(svc)))
	}
	// Feed relay (RFC-142): rounds for the designated platform sensor and
	// the import of what it relayed; the direct feed fetchers below stay
	// idle in relay mode.
	if svc.FeedRelay != nil {
		registerRelayFeeds(cfg, svc, feeds.importer)
		// Relay offline, stale feed, failed verification: the
		// administrators' channel (e-mail and the alert webhook).
		svc.FeedRelay.SetNotifier(adminNotifier(svc))
		w.ControllerManager.Register(controller.NewFeedRelayController(svc.FeedRelay))
	}

	// Freshness watch, every mode: stale data, failing or refused imports,
	// the newest record's age and the daily CVE count alert the
	// administrators and raise the banner every user sees.
	if svc.FeedWatch != nil {
		svc.FeedWatch.SetNotifier(adminNotifier(svc))
		w.ControllerManager.Register(svc.FeedWatch)
	}

	// Inventory vulnerability matching (RFC-066): versions × CVE ranges, then
	// each organization's findings.
	if svc.VulnMatch != nil {
		w.ControllerManager.Register(controller.NewVulnMatchController(svc.VulnMatch, log.With("controller", "vuln-match")))
	}

	// Emerging-threat alerts (RFC-117): events and matched findings to
	// alerts, immediate messages under the hourly cap and quiet hours, the
	// daily digest (channels, in-app, the e-mail digest preference).
	if svc.ThreatAlertPlanner != nil {
		var mail threatalertapp.Mailer
		if svc.Email != nil {
			mail = emergingThreatMailer{email: svc.Email, log: log}
		}
		var scopes threatalertapp.ScopeResolver
		if svc.DataScope != nil {
			scopes = svc.DataScope
		}
		var inApp threatalertapp.InAppNotifier
		if svc.Notification != nil {
			inApp = svc.Notification
		}
		var ob threatalertapp.Enqueuer
		if svc.Outbox != nil {
			ob = svc.Outbox
		}
		svc.ThreatAlertPlanner.SetSinks(ob, inApp, repos.MemberLifecycle, scopes, mail, deps.Config.SMTP.BaseURL)
		if svc.Module != nil {
			svc.ThreatAlertPlanner.SetModules(svc.ModuleGate)
		}
		w.ControllerManager.Register(controller.NewThreatAlertPlannerController(svc.ThreatAlertPlanner, log.With("controller", "threat-alert-planner")))
	}

	// Version check (RFC-105): wakes hourly; fetches the signed release feed
	// once a day when VERSION_CHECK_ENABLED and a root is pinned, weekly
	// after repeated failures. One replica fetches per check.
	w.ControllerManager.Register(controller.NewVersionCheckController(
		svc.VersionCheck,
		log.With("controller", "version-check"),
	))

	// System watch (RFC-114): stopped services, low disk, failed or stale
	// backups and expiring certificates set metrics and are told to the
	// platform administrators. It changes nothing.
	if deps.DB != nil {
		sys := newSystemCollector(cfg, deps.DB, deps.PingRedis, svc.VersionCheck, svc.OutboundProxy, svc.PlatformContentPacks)
		watcher := systemstatus.NewWatcher(sys, adminDeliverer(svc), settingsRepo(repos),
			cfg.System.WatchInterval, log)
		// Sensors silent for a day: each organization's administrators are told
		// in the app, the platform administrators get counts.
		if repos.Sensor != nil && repos.MemberLifecycle != nil && svc.Notification != nil {
			watcher.SetSilentSensors(repos.Sensor, repos.MemberLifecycle, svc.Notification)
			if svc.AssetCoverage != nil {
				svc.AssetCoverage.SetSensorNotices(repos.Sensor)
			}
		}
		w.ControllerManager.Register(watcher)
	}

	// Certificate-Transparency discovery — daily, fail-open, PUBLIC-data
	// external-exposure connector. Per tenant it queries CT for the tenant's
	// domain assets through a platform sensor (rate-limited, body-bounded) and emits
	// subdomain_discovered + certificate_expiring ExposureEvents. Inert until a
	// tenant owns domain assets; disable with CERT_MONITOR_ENABLED=false.
	// Names a permanent scope target or seed covers are confirmed: once at
	// start-up (the backfill) and every 6 h (RFC-054 §4.3).
	// Groups that fill themselves by a rule are evaluated again every hour
	// (asset changes trigger their own debounced evaluation).
	if svc.AssetGroup != nil {
		w.ControllerManager.Register(controller.NewAssetGroupRulesController(svc.AssetGroup, 0))
	}
	if svc.ScopeJoin != nil {
		if svc.Module != nil {
			svc.ScopeJoin.SetModuleGuard(svc.Module) // skip tenants with attack_surface off
		}
		w.ControllerManager.Register(controller.NewScopeJoinController(svc.ScopeJoin, 0))
		// Programs with a scope source are read again every 6 hours (RFC-065 §14).
		if svc.BountyProgram != nil {
			if svc.Module != nil {
				svc.BountyProgram.SetModuleGuard(svc.Module) // skip tenants with scope off
			}
			w.ControllerManager.Register(controller.NewProgramSyncController(svc.BountyProgram, 0))
		}
		// The public program feed (RFC-065 §16), when a bundle directory and
		// the root key id are configured.
		if svc.ProgramFeed != nil {
			if svc.Module != nil {
				svc.ProgramFeed.SetModuleGuard(svc.Module) // subscribers with scope off stay as they are
			}
			// The signed program feed's URL origins are not fetched in relay
			// mode (not relayed yet).
			var pf controller.Controller = controller.NewProgramFeedController("program-feed", svc.ProgramFeed)
			if len(cfg.Scope.ProgramFeedURLs) > 0 {
				pf = controller.SkipWhen(pf, relayMode(svc))
			}
			w.ControllerManager.Register(pf)
		}
		// The operator's local bundle (owner option A): imported only while
		// a platform administrator has the source enabled.
		if svc.ProgramFeedLocal != nil {
			if svc.Module != nil {
				svc.ProgramFeedLocal.SetModuleGuard(svc.Module)
			}
			w.ControllerManager.Register(controller.NewProgramFeedController("program-feed-local", svc.ProgramFeedLocal))
		}
		// Program data scope: assets a program covers stay assigned to its
		// group (RFC-065 §7), also those that arrived by discovery.
		if svc.ProgramAssigner != nil {
			assign := controller.NewProgramAssignmentController(svc.ProgramAssigner, 0)
			if svc.Module != nil {
				assign.SetModuleGuard(svc.Module) // skip tenants with scope off
			}
			w.ControllerManager.Register(assign)
		}
	}
	// Long intrusive (t2) scope entries are re-attested or fall back to t1
	// (RFC-054 §12.5).
	if svc.Scope != nil {
		w.ControllerManager.Register(controller.NewScopeAttestationController(svc.Scope, 0))
		// Scope rows left pending where approvals are no longer required
		// take effect through the signer's ledger (RFC-073 §6).
		w.ControllerManager.Register(controller.NewScopePendingController(svc.Scope, 0))
	}
	// Organizations the platform kept off against their owner's choice: tell
	// the owners, then let the choice apply (docs/architecture/scan-approval.md).
	if svc.ScanPolicy != nil {
		w.ControllerManager.Register(controller.NewScanApprovalHoldController(svc.ScanPolicy, 0))
	}

	// Each sweep runs only while a platform sensor serves CT lookups (the
	// platform makes no CT request itself); a sensor connected later is
	// picked up without a restart.
	if cfg.Worker.CertMonitorEnabled {
		w.ControllerManager.Register(controller.NewCertMonitorController(
			svc.CertMonitor,
			repos.Tenant,
			&controller.CertMonitorControllerConfig{
				Interval:    easmTick(cfg.Worker.CertMonitorInterval),
				Logger:      log.With("controller", "cert-monitor"),
				ModuleGuard: svc.Module, // skip tenants without the attack-surface module
				DNSFollowUp: dnsFollowUp(svc.EASMDNS),
			},
		))
	}

	if svc.CertExpiry != nil {
		svc.CertExpiry.SetModuleGuard(svc.Module) // skip tenants without the attack-surface module
		w.ControllerManager.Register(controller.NewCertificateExpiryController(
			svc.CertExpiry, 0, log.With("controller", "certificate-expiry")))
	}

	// EASM DNS-only checks — daily, fail-open, passive (RFC-036 P1): dangling
	// CNAME/NS and email posture of the tenant's own domains. On by default
	// (research/22 E3); disable platform-wide with EASM_DNS_CHECKS_ENABLED=false.
	// The CT controller also runs them for a tenant right after its CT sweep,
	// so names CT just promoted are checked in the same pass.
	if svc.EASMDNS != nil {
		w.ControllerManager.Register(controller.NewEASMDNSController(
			svc.EASMDNS,
			repos.Tenant,
			&controller.EASMDNSControllerConfig{
				Interval:    easmTick(cfg.Worker.EASMDNSInterval),
				Logger:      log.With("controller", "easm-dns-checks"),
				ModuleGuard: svc.Module,
			},
		))
	}

	// Domain registrations that end soon or have ended: hourly, from stored data.
	w.ControllerManager.Register(controller.NewDomainExpiryController(
		svc.DomainExpiry, repos.Tenant, svc.Module, log))

	// Passive lookalike-domain checks (RFC-083): hourly, bounded batches.
	if svc.EASMLookalikes != nil {
		w.ControllerManager.Register(controller.NewEASMLookalikeController(svc.EASMLookalikes, svc.Module, 0))
	}

	// Web page monitoring (RFC-138): due watches go through the coverage
	// dispatch path (scope and active-scan gates, signed jobs) as the
	// system, only for organizations with automatic coverage on, and only
	// once the fetch capability is in the stage catalog.
	if svc.PageMonitor != nil {
		if svc.Scan != nil && svc.ScanPolicy != nil {
			svc.PageMonitor.SetDispatch(svc.Scan, coverageapp.GovernanceSwitch{Modes: svc.ScanPolicy, Settings: svc.Tenant},
				func() bool { _, ok := stage.Lookup(stage.Key(pagemon.Capability)); return ok })
		}
		w.ControllerManager.Register(controller.NewPageMonitorController(svc.PageMonitor, svc.Module, 0))
	}

	// Network seeds (RFC-082): re-expanded weekly from public routing data.
	if svc.EASMNetworkSeeds != nil {
		w.ControllerManager.Register(controller.NewEASMNetworkSeedController(svc.EASMNetworkSeeds, svc.Module, 0))
	}

	// Web evidence retention (RFC-081): screenshots after 30 days (O7),
	// files of deleted rows, capture text after a year.
	if svc.WebEvidence != nil {
		w.ControllerManager.Register(controller.NewWebEvidenceRetentionController(svc.WebEvidence, 0, log))
	}

	// Weekly "what changed" digest of the attack surface (RFC-080): hourly
	// tick, once per organization and slot, on unless the organization turns
	// it off in its attack-surface settings.
	if repos.EASMChange != nil && svc.Tenant != nil {
		var ob easmapp.DigestEnqueuer
		if svc.Outbox != nil {
			ob = svc.Outbox
		}
		var inApp easmapp.DigestInApp
		if svc.Notification != nil {
			inApp = svc.Notification
		}
		var admins easmapp.DigestAdmins
		if repos.MemberLifecycle != nil {
			admins = repos.MemberLifecycle
		}
		w.ControllerManager.Register(controller.NewEASMWeeklyDigestController(
			easmapp.NewDigestJob(repos.EASMChange, svc.Tenant, ob, inApp, admins, log.With("job", "easm-weekly-digest")),
			repos.Tenant, svc.Module, 0, log,
		))
	}

	// Owner resolution — make the member whose email is owner_ref a primary owner (asset_owners)
	w.ControllerManager.Register(controller.NewOwnerResolutionController(
		deps.DB,
		log.With("controller", "owner-resolution"),
	))

	// Scheduled SCM repository/branch sync — disabled unless SCM_SYNC_INTERVAL
	// is set. Imports repos + branches for connected SCM integrations and flips
	// connections to "error" when their tokens expire.
	if cfg.Worker.SCMSyncInterval > 0 && svc.Integration != nil {
		w.ControllerManager.Register(controller.NewSCMSyncController(
			svc.Integration,
			cfg.Worker.SCMSyncInterval,
			log.With("controller", "scm-sync"),
		))
	}

	// Finding-priority recompute (docs/architecture/scoring-versions.md):
	// the worker drains the durable queue every 10 s, tenant-fair; the
	// reconcile queues stale findings at once and every open finding once a
	// day. This build's model versions are registered first so a model bump
	// makes the old values stale.
	if svc.Reclassifier != nil && svc.Scoring != nil {
		regCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := svc.Scoring.RegisterModels(regCtx); err != nil {
			log.Warn("register scoring model versions failed", "error", err)
		}
		cancel()
		w.ControllerManager.Register(controller.NewFindingPriorityController(
			svc.Reclassifier, 0, reclassify.DefaultQueueBatch, reclassify.DefaultPerTenant))
		w.ControllerManager.Register(controller.NewFindingPriorityReconcileController(svc.Reclassifier, 0))
	}

	// SLA escalation — marks overdue findings as breached every 15 min (RFC-005 Gap 7).
	// B4: attach outbox publisher so each breach fans out as
	// a notification. Nil-safe when Outbox service isn't configured.
	slaEscalation := controller.NewSLAEscalationController(
		deps.DB,
		log.With("controller", "sla-escalation"),
	)
	if svc != nil && svc.Outbox != nil {
		slaEscalation.SetBreachPublisher(sla.NewBreachOutboxAdapter(svc.Outbox))
		// Also fan out "approaching deadline" warnings (previously the warning
		// pass updated sla_status but notified no one).
		slaEscalation.SetWarningPublisher(sla.NewWarningOutboxAdapter(svc.Outbox))
	}
	if svc != nil && svc.WorkMail != nil {
		slaEscalation.SetOverdueMail(repos.WorkMail)
	}
	if svc != nil && svc.Notification != nil && svc.DataScope != nil && svc.Role != nil {
		slaEscalation.SetOverdueNotices(svc.Notification, svc.DataScope, svc.Role)
	}
	w.ControllerManager.Register(slaEscalation)

	// Asset risk score freshness: drain the rescore queue that database
	// triggers fill on every change to a score input, and queue the whole
	// inventory once a day as a safety net (docs/architecture/asset-risk-score.md).
	if svc != nil && svc.Asset != nil {
		svc.Asset.SetRiskQueue(postgres.NewAssetRiskQueueRepository(&postgres.DB{DB: deps.DB}), repos.Asset)
		if svc.Scoring != nil {
			svc.Asset.SetScoringVersions(svc.Scoring)
		}
		w.ControllerManager.Register(controller.NewAssetRiskScoreController(svc.Asset, 0))
		w.ControllerManager.Register(controller.NewAssetRiskReconcileController(svc.Asset, 0))
	}

	// Domain membership of assets: drain the queue that database triggers
	// fill on every asset and edge change (docs/architecture/asset-domain-membership.md).
	w.ControllerManager.Register(controller.NewAssetDomainMembershipController(postgres.NewAssetDomainMembershipRepository(&postgres.DB{DB: deps.DB}), 0,
		log.With("controller", "asset-domain-membership")))
	// Inventory health: refresh each tenant's health facts in batches
	// (docs/architecture/inventory-health.md).
	w.ControllerManager.Register(controller.NewAssetHealthController(postgres.NewAssetHealthRepository(&postgres.DB{DB: deps.DB}), 0,
		log.With("controller", "asset-health")))
	// Owner confirmation: once a day per tenant, ask the owners of key assets
	// to confirm they still own them; it never blocks anything
	// (docs/architecture/owner-confirmation.md).
	var ownerNotifier controller.OwnerConfirmationNotifier
	if svc != nil && svc.Notification != nil {
		ownerNotifier = svc.Notification
	}
	w.ControllerManager.Register(controller.NewOwnerConfirmationController(postgres.NewOwnerConfirmationRepository(&postgres.DB{DB: deps.DB}), ownerNotifier, 0,
		log.With("controller", "owner-confirmation")))
	// Open ports of assets: drain the queue that database triggers fill on
	// every port, address and edge change (docs/architecture/asset-ports.md).
	w.ControllerManager.Register(controller.NewAssetPortsController(postgres.NewAssetPortRepository(&postgres.DB{DB: deps.DB}), 0,
		log.With("controller", "asset-ports")))

	// The audit entries of report intake, queued with what they record
	// (docs/specs/intake-audit-entries.md).
	w.ControllerManager.Register(controller.NewAuditEntriesController(
		postgres.NewDurableJobRepository(&postgres.DB{DB: deps.DB}),
		jobs.AuditEntryHandler(postgres.NewAuditRepository(&postgres.DB{DB: deps.DB}), log), 0,
		log.With("controller", "audit-entries")))

	// Durable jobs: ticket status sync and invitation e-mails, queued in the
	// transaction of the change that needs them.
	if svc != nil {
		handlers := map[durablejob.Kind]controller.DurableJobHandler{}
		if svc.JiraSync != nil {
			handlers[durablejob.KindJiraStatusSync] = jobs.StatusSyncHandler(svc.JiraSync)
		}
		if svc.GitHubTicket != nil {
			handlers[durablejob.KindGitHubStatusSync] = jobs.StatusSyncHandler(svc.GitHubTicket)
		}
		if svc.Email != nil && svc.Encryptor != nil {
			handlers[durablejob.KindInvitationEmail] = jobs.InvitationEmailHandler(svc.Email, svc.Encryptor,
				postgres.NewTenantRepository(&postgres.DB{DB: deps.DB}), log)
		}
		// Re-judging blocked CI runs after a decision: the head check asks
		// the code host the way the decoration does.
		if repos.CIRun != nil && repos.SCMApp != nil {
			if ciSvc := newCIRunService(deps.Config, repos, svc, log); ciSvc != nil {
				ciSvc.SetHeadChecker(newCIDecorationJob(deps.Config, repos, svc, log))
				handlers[durablejob.KindCIRejudge] = jobs.CIRejudgeHandler(ciSvc)
			}
		}
		w.ControllerManager.Register(controller.NewDurableJobsController(
			postgres.NewDurableJobRepository(&postgres.DB{DB: deps.DB}), handlers, 0,
			log.With("controller", "durable-jobs")))
	}

	// Risk snapshot — computes daily risk/MTTR/SLA metrics per tenant (RFC-005 Gap 4)
	w.ControllerManager.Register(controller.NewRiskSnapshotController(
		deps.DB,
		log.With("controller", "risk-snapshot"),
	))

	// Remediation progress: complete campaigns whose tasks are done and
	// reopen completed ones with a live task again.
	if svc != nil && svc.RemediationCampaign != nil {
		if svc.Module != nil {
			svc.RemediationCampaign.SetModuleGuard(svc.Module) // skip tenants with remediation off
		}
		w.ControllerManager.Register(controller.NewRemediationProgressController(
			svc.RemediationCampaign,
			30*time.Minute,
			log.With("controller", "remediation-progress"),
		))
	}

	// Remediation tasks: recompute the state, deadline and counters of the
	// tasks whose member findings changed (a scan closed one, a fix claim).
	if svc != nil && svc.RemediationTask != nil {
		w.ControllerManager.Register(controller.NewRemediationTaskController(
			svc.RemediationTask, 2*time.Minute, log.With("controller", "remediation-tasks"),
		))
	}
	// Scope effects: close the findings of assets out of scope for good,
	// reopen those back in scope (research/320). Exclusion changes kick a
	// pass at once; this catches expiries, new findings and missed kicks.
	if svc != nil && svc.ScopeEffects != nil {
		w.ControllerManager.Register(controller.NewScopeEffectsController(
			svc.ScopeEffects, 5*time.Minute, log.With("controller", "scope-effects"),
		))
	}
	// Asset liveness: liveness states with their guards, findings of gone
	// assets closed as obsolete (where the organization turned it on) and
	// reopened when the asset is seen again.
	if svc != nil && svc.AssetLiveness != nil {
		svc.AssetLiveness.EnableNotifications(repos.MemberLifecycle, svc.Notification)
		w.ControllerManager.Register(controller.NewAssetLivenessController(
			svc.AssetLiveness, 15*time.Minute, log.With("controller", "asset-liveness"),
		))
	}
	// Tasks from a query in auto mode: add new matches as each task's owner
	// (suspends a task whose owner left or lost access).
	if svc != nil && svc.RemediationTask != nil {
		w.ControllerManager.Register(controller.NewRemediationTaskQueryController(
			svc.RemediationTask, 5*time.Minute, log.With("controller", "remediation-task-queries"),
		))
	}
	// Threat alert responses: later matches join their owner's task.
	if svc != nil && svc.ThreatResponse != nil {
		w.ControllerManager.Register(controller.NewThreatAlertResponseController(
			svc.ThreatResponse, 10*time.Minute, log.With("controller", "threat-alert-responses"),
		))
	}
	// Ticketing connections whose service did not answer their last test.
	if svc != nil && svc.Integration != nil {
		w.ControllerManager.Register(controller.NewTicketingConnectionRetryController(svc.Integration))
	}
	// Task issues: push each task's state to its tracker issue (move and a
	// progress comment) when it changed since the last push.
	if svc != nil && svc.JiraSync != nil && repos.TicketLink != nil {
		tickets := controller.NewTaskTicketController(
			repos.TicketLink, svc.JiraSync, time.Minute, log.With("controller", "task-tickets"),
		)
		if svc.Module != nil {
			tickets.SetModuleGuard(svc.Module) // no pushes for tenants with remediation off
		}
		w.ControllerManager.Register(tickets)
		// Daily check that linked issues still exist (a deleted issue
		// unlinks; the finding stays open).
		w.ControllerManager.Register(controller.NewTicketIssueCheckController(
			repos.TicketLink, svc.JiraSync, time.Hour, log.With("controller", "ticket-issue-check"),
		))
		// Changes of linked tickets, asked from Jira.
		if repos.JiraChanges != nil {
			w.ControllerManager.Register(controller.NewJiraChangeReadController(
				repos.JiraChanges, svc.JiraSync, svc.OrganizationGate, log.With("controller", "jira-change-reads"),
			))
		}
	}
	// Remediation suggestions: propose groups and tasks from the remediation
	// keys (never create them) and send the daily digest.
	if svc != nil && svc.RemediationSuggest != nil {
		if svc.Module != nil {
			svc.RemediationSuggest.SetModuleGuard(svc.Module)
		}
		if svc.Outbox != nil {
			svc.RemediationSuggest.SetNotifier(svc.Outbox)
		}
		w.ControllerManager.Register(controller.NewRemediationSuggestionController(
			svc.RemediationSuggest, 15*time.Minute, log.With("controller", "remediation-suggestions"),
		))
	}

	// Control test scheduler — daily sweep to mark stale detection coverage as overdue
	w.ControllerManager.Register(controller.NewControlTestSchedulerController(
		repos.ControlTest,
		&controller.ControlTestSchedulerConfig{
			Interval:    24 * time.Hour,
			StaleDays:   30,
			BatchSize:   500,
			Logger:      log.With("controller", "control-test-scheduler"),
			ModuleGuard: svc.Module, // skip tenants without the control-testing module
		},
	))

	// Ticket create policy: re-check held findings and file the ones that
	// now pass (severity/priority/KEV rose, policy loosened, new day for the
	// daily cap). Single leader through the controller lease.
	if svc.TicketPolicy != nil {
		if svc.Module != nil {
			svc.TicketPolicy.SetModuleChecker(svc.Module)
		}
		w.ControllerManager.Register(controller.NewTicketHoldReleaseController(
			svc.TicketPolicy, repos.TicketCreatePolicy, 2*time.Minute, 200,
			log.With("controller", "ticket-hold-release")))
	}

	// F-13: Priority-class audit log retention. Prevents unbounded growth of
	// priority_class_audit_log — every classification/enrichment writes a row.
	w.ControllerManager.Register(controller.NewPriorityAuditRetentionController(
		repos.PriorityAudit,
		&controller.PriorityAuditRetentionConfig{
			Interval:      24 * time.Hour,
			RetentionDays: 180,
			Logger:        log.With("controller", "priority-audit-retention"),
		},
	))

	// Deleted-asset purge: assets a person deleted (soft delete, no findings)
	// are hard-deleted 30 days later. Findings are never purged with them.
	if repos.Asset != nil {
		w.ControllerManager.Register(controller.NewAssetPurgeController(
			repos.Asset,
			&controller.AssetPurgeConfig{
				Interval:      24 * time.Hour,
				RetentionDays: 30,
				Logger:        log.With("controller", "asset-purge"),
			},
		))
	}

	// Scanner output retention: plugin output of findings closed more than
	// 365 days ago is dropped (research 24 P0-2, owner decision C9).
	if repos.Finding != nil {
		// Which handwritten findings hide a value: a search leaves out the
		// description of those (finding-evidence.md).
		w.ControllerManager.Register(controller.NewFindingTextChecksController(repos.Finding))
		w.ControllerManager.Register(controller.NewScannerOutputRetentionController(
			repos.Finding,
			&controller.ScannerOutputRetentionConfig{
				Logger: log.With("controller", "finding-scanner-output-retention"),
			},
		))
	}

	// Finding evidence retention: encrypted secret values past the tenant's
	// secret retention, evidence past 365 days (finding-evidence.md).
	if svc.Evidence != nil {
		w.ControllerManager.Register(controller.NewEvidenceRetentionController(
			svc.Evidence, time.Hour, log.With("controller", "finding-evidence-retention")))
	}

	// Stored findings screened with the match screen's rules
	// (held-findings.md, "Stored findings").
	if repos.Finding != nil && repos.Tenant != nil {
		w.ControllerManager.Register(controller.NewStoredFindingScreenController(
			ingest.NewStoredScreen(repos.Finding, repos.Tenant, log.With("component", "stored-finding-screen")),
			0, log.With("controller", "stored-finding-screen")))
	}

	// Attachment retention: evidence of deleted findings/campaigns after
	// STORAGE_ORPHAN_GRACE_DAYS, never-linked uploads after
	// STORAGE_UNLINKED_RETENTION_HOURS (file-storage.md).
	if svc.Attachment != nil {
		w.ControllerManager.Register(controller.NewAttachmentRetentionController(
			svc.Attachment, time.Hour, log.With("controller", "attachment-retention")))
	}

	// Report templates and stored reports still held in Postgres move to the
	// organization's file storage.
	if repos.PentestReport != nil && repos.PentestReportTemplate != nil {
		w.ControllerManager.Register(controller.NewReportFileMigrationController(
			[]controller.ReportBytesMover{repos.PentestReportTemplate, repos.PentestReport},
			time.Minute, log.With("controller", "report-file-migration")))
	}

	// Malware scan of new uploads, when STORAGE_CLAMD_ADDRESS is set.
	if svc.Attachment != nil && cfg.Storage.ClamdAddress != "" {
		w.ControllerManager.Register(controller.NewAttachmentScanController(
			svc.Attachment, 30*time.Second, log.With("controller", "attachment-malware-scan")))
	}

	// Sensor activity timeline retention: sensor_events past 90 days.
	if repos.SensorEvent != nil {
		w.ControllerManager.Register(controller.NewSensorEventRetentionController(
			repos.SensorEvent,
			&controller.SensorEventRetentionConfig{
				Interval:      6 * time.Hour,
				RetentionDays: 90,
				Logger:        log.With("controller", "sensor-event-retention"),
			},
		))
	}

	// Run timelines: command_events past 30 days (research/62 P0-4).
	if repos.CommandEvent != nil {
		w.ControllerManager.Register(controller.NewCommandEventRetentionController(
			repos.CommandEvent,
			&controller.CommandEventRetentionConfig{
				Interval:      6 * time.Hour,
				RetentionDays: 30,
				Logger:        log.With("controller", "command-event-retention"),
			},
		))
	}

	// Web surface (RFC-056 WS14): unseen 30 days -> gone, gone a year ->
	// deleted, change feed kept 90 days.
	if repos.WebEndpoint != nil {
		w.ControllerManager.Register(controller.NewWebSurfaceRetentionController(
			repos.WebEndpoint, log.With("controller", "web-surface-retention")))
	}

	// Verification of sensitive web paths: new or changed catalog endpoints
	// get the mapped signed templates, budgeted per tenant.
	if repos.WebEndpoint != nil && svc.Scan != nil && svc.Scope != nil {
		w.ControllerManager.Register(controller.NewWebVerifyController(
			webverifyapp.NewPlanner(postgres.NewWebVerifyRepository(&postgres.DB{DB: deps.DB}), svc.Scan, webverifyapp.ScopeRules{Svc: svc.Scope},
				webverifyapp.Config{}, log.With("controller", "web-verify")), 15*time.Minute))
	}

	// Per-task sensor logs (RFC-029 §4.4.1): kept 14 days.
	if repos.CommandLog != nil {
		w.ControllerManager.Register(controller.NewCommandLogRetentionController(
			repos.CommandLog, commandlog.Retention, log.With("controller", "command-log-retention")))
	}

	// Heartbeat history retention: buckets past 48 h (RFC-035, the Control
	// channel sparkline reads 24 h).
	if repos.SensorHeartbeatHistory != nil {
		w.ControllerManager.Register(controller.NewHeartbeatHistoryRetentionController(
			repos.SensorHeartbeatHistory, log.With("controller", "sensor-heartbeat-history-retention")))
	}

	// Platform job queue priority rebalancing. Without this the platform
	// command queue stays strictly FIFO and a noisy tenant can starve
	// quieter ones. Runs every 60 s — cheap SQL update, safe default.
	w.ControllerManager.Register(controller.NewQueuePriorityController(
		repos.Command,
		&controller.QueuePriorityControllerConfig{
			Interval: 60 * time.Second,
			Logger:   log.With("controller", "queue-priority"),
		},
	))

	// Admin-audit-log retention. Complements DataExpirationController
	// (which handles tenant audit_logs) by pruning the platform-level
	// admin_audit_logs table on the same 365-day window.
	//
	// Every knob is operator-configurable (ADMIN_AUDIT_RETENTION_*).
	// DryRun defaults to true so an upgrade never silently starts deleting
	// audit history: the controller reports what it WOULD delete and an
	// operator promotes to ADMIN_AUDIT_RETENTION_DRY_RUN=false once the
	// counts look right. Previously DryRun was hardcoded true with no way
	// to turn it off, so admin_audit_logs grew forever.
	if cfg.AdminAuditRetention.Enabled {
		arCfg := adminAuditRetentionConfig(cfg, log)
		w.ControllerManager.Register(controller.NewAuditRetentionController(repos.AdminAuditLog, arCfg))
		log.Info("admin audit retention controller registered",
			"retention_days", arCfg.RetentionDays,
			"dry_run", arCfg.DryRun,
			"interval", arCfg.Interval,
		)
	}

	// Controllers of the build's extensions (none in the default build).
	// One an extension cannot start fails the boot, like a core
	// controller's bad configuration.
	extCtrls, err := buildExtensions.Controllers(context.Background(), deps.Services.ExtensionHost)
	if err != nil {
		return nil, err
	}
	for _, c := range extCtrls {
		w.ControllerManager.Register(c)
	}

	// Audit hash-chain integrity verification. The admin endpoint
	// GET /api/v1/audit-logs/verify is pull-based; this controller
	// runs the same VerifyChain on every active tenant once an hour
	// and emits an ERROR-level log (SIEM alert keyword
	// "audit_chain_break") for every break and tells the platform
	// administrators. Closes the MTTD gap for tamper events where the
	// endpoint is never called.
	w.ControllerManager.Register(controller.NewAuditChainVerifyController(
		svc.Audit,
		repos.Tenant,
		&controller.AuditChainVerifyControllerConfig{
			Interval: time.Hour,
			// PerTenantLimit unset: walk every chain in full. A cap here
			// left everything past the first 10,000 entries unverified.
			Notifier:   adminDeliverer(svc),
			Settings:   settingsRepo(repos),
			AdminChain: adminChain(repos),
			// Logger: the controller adds its own "controller" attribute.
			Logger: log,
		},
	))

	// The asset coverage loop (RFC-093).
	if cfg.Worker.AssetCoverageEnabled && svc.AssetCoverage != nil {
		// Planning: due pairs become runs through the scope gate, as the
		// system; off for a tenant whose scan approval mode is Strict.
		if svc.Scan != nil && svc.ScanPolicy != nil {
			// The organization's info pass setting (scope settings).
			svc.AssetCoverage.EnableInfoPass(coverageapp.GovernanceSwitch{Modes: svc.ScanPolicy, Settings: svc.Tenant})
			svc.AssetCoverage.EnablePlanning(repos.AssetCoverage, svc.Scan,
				coverageapp.GovernanceSwitch{Modes: svc.ScanPolicy, Settings: svc.Tenant},
				// A due batch waits until it fills one task of its tool or
				// its oldest pair has waited a tenth of the cadence (at most
				// 6 h): pairs whose jittered due times are close share a run.
				coverageapp.Config{DailyBudget: cfg.Worker.AssetCoverageDailyBudget, FillBatches: true})
			// Readiness: a capability with no sensor or tool that could run
			// it gets no run; its pairs pause with the reason and resume by
			// themselves.
			svc.AssetCoverage.EnableReadiness(svc.Scan)
			// A port scan that carried a name's addresses settles the name.
			svc.AssetCoverage.WithAddressReader(repos.Attribution)
			// Path discovery (enumerate.web_paths): the organization's
			// switch, the daily request budget and the per-target program
			// and shared-edge refusals (docs/architecture/web-discovery.md).
			svc.AssetCoverage.SetPathDiscovery(svc.PathDiscovery)
			// No scope entry pauses coverage only when unclassified assets
			// are not scanned (RFC-054 §16): otherwise the gate decides per
			// target, low-impact for what no entry covers.
			if svc.ActiveGate != nil {
				svc.AssetCoverage.EnableUnclassified(svc.ActiveGate.UnclassifiedMode)
			}
			// Gaps, output drops and repeated failures alert the tenant's
			// administrators (in-app and integrations) at most once a day.
			svc.AssetCoverage.EnableAlerts(repos.AssetCoverage, repos.MemberLifecycle, svc.Notification, svc.Outbox)
			// Platform-side failures (the check did not run) are the
			// operator's signal: a metric and the platform administrators'
			// alert channel, never the organization's "keeps failing" alert.
			svc.AssetCoverage.EnableOperatorAlerts(repos.AssetCoverage, adminNotifier(svc))
		}
		w.ControllerManager.Register(controller.NewAssetCoverageController(svc.AssetCoverage, cfg.Worker.AssetCoverageInterval))

		// Exploration (docs/architecture/exploration.md): rules open leads and
		// the best open leads are dispatched through the same coverage run
		// path and daily budget, as the system, behind the dispatch gate.
		if svc.Scan != nil && svc.ScanPolicy != nil {
			db := &postgres.DB{DB: deps.DB}
			sw := coverageapp.GovernanceSwitch{Modes: svc.ScanPolicy, Settings: svc.Tenant}
			leads := postgres.NewExplorationRepository(db)
			rules := explorationapp.NewRules(leads, postgres.NewExplorationTriggerRepository(db), sw, svc.Audit, log)
			ctl := explorationapp.NewController(leads, postgres.NewExplorationControllerRepository(db), rules, svc.Scan,
				repos.AssetCoverage, sw, svc.Audit, log,
				explorationapp.ControllerConfig{DailyBudget: cfg.Worker.AssetCoverageDailyBudget})
			ctl.SetRollups(leads)
			w.ControllerManager.Register(controller.NewExplorationController(ctl, 0))
		}
	}

	// Automatic passive enrichment of new assets (RFC-075).
	if cfg.Worker.AssetEnrichmentEnabled && svc.AssetEnricher != nil {
		w.ControllerManager.Register(controller.NewAssetEnrichmentController(svc.AssetEnricher, 0))
	}

	// Asset lifecycle worker. Demotes assets that no scanner or
	// integration has re-observed within each tenant's configured
	// threshold. Backward compatible by default: a tenant that has
	// not enabled the feature in its settings is skipped entirely
	// inside the worker, so registering this controller is safe for
	// every deployment even before operators opt in.
	lifecycleWorker := assetapp.NewAssetLifecycleWorker(deps.DB, repos.Tenant, log)
	lifecycleWorker.SetAuditService(svc.Audit)
	lifecycleWorker.SetStateHistoryRepository(repos.AssetStateHistory)
	if svc.AssetLiveness != nil {
		lifecycleWorker.SetLivenessPreview(svc.AssetLiveness)
	}
	w.ControllerManager.Register(controller.NewAssetLifecycleController(
		lifecycleWorker,
		repos.Tenant,
		&controller.AssetLifecycleControllerConfig{
			Interval: 24 * time.Hour,
			Logger:   log.With("controller", "asset-lifecycle"),
		},
	))
	// Expose the worker to the HTTP layer so the admin dry-run
	// endpoint can call it without a duplicate instance.
	w.AssetLifecycleWorker = lifecycleWorker

	// Asset-graph enrichment. Infers high-confidence Exposes (host→service)
	// and RunsOn (application→host) edges from data scanners already ingest,
	// so the attack-path / exposure-chain / reachability engines have edges
	// beyond DNS to traverse over historical assets. Idempotent (edges use
	// ON CONFLICT DO NOTHING); ambiguous matches are filed as suggestions for
	// operator review rather than auto-applied.
	if svc.RelationshipSuggestion != nil {
		w.ControllerManager.Register(controller.NewGraphEnrichmentController(
			svc.RelationshipSuggestion,
			repos.Tenant,
			&controller.GraphEnrichmentControllerConfig{
				Interval:    time.Hour,
				Logger:      log.With("controller", "graph-enrichment"),
				ModuleGuard: svc.Module, // skip tenants without the attack-surface module
			},
		))
	}

	// Threat-model refresh. Regenerates each tenant's tenant-wide threat model
	// so it reflects the latest exposure chains and asset-graph edges (e.g.
	// edges the graph-enrichment pass above just inferred). Without this,
	// threat_model_threats only changes on manual API-triggered generation,
	// starving the priority-classification threat-model oracle of fresh data.
	// The generator has built-in no-op detection (InputHash), so a slower
	// cadence than graph-enrichment keeps cost down without going stale.
	if svc.ThreatModel != nil {
		w.ControllerManager.Register(controller.NewThreatModelRefreshController(
			svc.ThreatModel,
			repos.Tenant,
			&controller.ThreatModelRefreshControllerConfig{
				Interval:    2 * time.Hour,
				Logger:      log.With("controller", "threat-model-refresh"),
				ModuleGuard: svc.Module, // skip tenants without the threat-model module
			},
		))
	}

	// Async-ingest worker (RFC-005). Drains the ingest_jobs queue through the
	// normal ingest pipeline. Safe to register unconditionally: until the
	// accept path enqueues jobs (async mode), the queue is empty and the
	// worker reconciles to zero. Bounded batch/per-tick caps are the
	// backpressure that protects the DB pool under heavy ingest.
	if svc.Ingest != nil && repos.IngestJob != nil {
		jobs := ingest.NewJobProcessor(svc.Ingest)
		// Queued sensor payloads (v1 jobs and v2 segments) are opened, and
		// those still in plaintext sealed in place, with the CI upload sealer.
		jobs.SetPayloadSealer(svc.IngestQueue.Sealer(), repos.IngestJob, log)
		// Protocol v2 results jobs (RFC-026) run on the same queue whatever
		// INGEST_MODE is, whenever v2 results are enabled.
		if cfg.Ingest.V2Results && repos.IngestReport != nil {
			v2 := ingest.NewV2JobProcessor(svc.Ingest, repos.IngestReport, repos.IngestJob,
				protov2.DefaultLimits(), ingest.BlindingGuard{
					Ratio: cfg.Ingest.V2BlindingRatio, MinFindings: cfg.Ingest.V2BlindingMinFindings,
				}, log)
			v2.SetPayloadSealer(svc.IngestQueue.Sealer())
			v2.SetRunAgain(func(ctx context.Context, tenantID shared.ID) error {
				// The limits of a new report.
				now := time.Now()
				if err := ingestqueue.Admit(ctx, repos.IngestJob, tenantID, cfg.Ingest.MaxPendingPerTenant, now); err != nil {
					return err
				}
				return ingestqueue.AdmitBytes(ctx, repos.IngestJob, repos.IngestJob, tenantID, 0, cfg.Ingest.MaxQueuedBytesPerTenant, now)
			}, version.Get().Version)
			jobs.SetV2(v2)
		}
		// CI results and file imports accepted with 202 (RFC-122).
		if ciSvc := newCIRunService(cfg, repos, svc, log); ciSvc != nil {
			jobs.SetKind(ingestjob.KindCIResults, ingest.KindFuncs{ProcessFn: ciSvc.ProcessUploadJob, DeadLetterFn: ciSvc.DeadLetter})
		}
		if svc.WorkflowDispatcher != nil {
			jobs.SetKind(ingestjob.KindSideEffects, ingest.NewSideEffectProcessor(repos.Finding, svc.WorkflowDispatcher.RunFindingsCreated))
		}
		imp := newFindingImportService(cfg, repos, svc, log)
		jobs.SetKind(ingestjob.KindFindingImport, ingest.KindFuncs{ProcessFn: imp.ProcessImportJob, DeadLetterFn: imp.DeadLetter})
		w.ControllerManager.Register(controller.NewIngestWorkerController(
			repos.IngestJob,
			jobs,
			&controller.IngestWorkerControllerConfig{
				Interval:     2 * time.Second,
				BatchSize:    5,
				MaxPerTick:   50,
				LeaseTimeout: 5 * time.Minute,
				// The lease is renewed while a job runs; this caps one job.
				MaxJobDuration: cfg.Ingest.MaxJobDuration,
				Workers:        cfg.Ingest.Workers,
				Logger:         log.With("controller", "ingest-worker"),
			},
		))
	}

	return w, nil
}

// Start starts all background workers.
func (w *Workers) Start(ctx context.Context, log *logger.Logger) error {
	// Start job worker
	if w.JobWorker != nil {
		go func() {
			log.Info("starting job worker")
			if err := w.JobWorker.Start(); err != nil {
				log.Error("job worker error", "error", err)
			}
		}()
	}

	if w.AIQueue != nil {
		w.AIQueue.Start(ctx)
	}
	if w.AIChecks != nil {
		w.AIChecks.Start(ctx)
	}

	// Start AI triage recovery job
	if w.AITriageRecoveryJob != nil {
		w.AITriageRecoveryJob.Start()
	}

	// Start scan scheduler
	w.ScanScheduler.Start()

	// Start command expiration checker
	w.CommandExpirationChecker.Start()

	// Start notification scheduler
	w.OutboxScheduler.Start()

	// Start finding lifecycle scheduler
	w.FindingLifecycleScheduler.Start()

	// Shared stop channel for the ticker-driven cleanup goroutines below.
	w.cleanupStopCh = make(chan struct{})

	// Start notification cleanup worker (runs daily, 90-day retention)
	if w.notificationService != nil {
		w.NotificationCleanupTicker = time.NewTicker(24 * time.Hour)
		w.cleanupWG.Add(1)
		go func() {
			defer w.cleanupWG.Done()
			for {
				select {
				case <-w.cleanupStopCh:
					return
				case <-w.NotificationCleanupTicker.C:
					cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
					deleted, err := w.notificationService.CleanupOld(cleanupCtx, 90)
					if err != nil {
						log.Error("notification cleanup failed", "error", err)
					} else if deleted > 0 {
						log.Info("notification cleanup completed", "deleted", deleted)
					}
					cancel()
				}
			}
		}()
		log.Info("notification cleanup worker started", "interval", "24h", "retention_days", 90)
	}

	// Start session + refresh-token cleanup worker.
	//
	// PURPOSE: delete rows that the regular code paths leave behind.
	// Logout marks sessions as 'revoked' (UPDATE, not DELETE). Refresh
	// token rotation marks the old token as used (UPDATE, not DELETE).
	// Without this worker the sessions and refresh_tokens tables grow
	// unboundedly with every login.
	//
	// SCHEDULE: every hour. Cheap query (single DELETE filtered by
	// expires_at + status), runs against indexed columns. Hourly
	// keeps the tables tight without spamming the DB. We also fire
	// once at startup so a freshly-deployed server reclaims any
	// backlog from when this worker didn't exist.
	if w.sessionService != nil {
		runCleanup := func() {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			if _, err := w.signInDoors.DeleteStaleSignInDoors(cleanupCtx); err != nil {
				log.Error("sign-in count cleanup failed", "error", err)
			}
			sessionsDeleted, tokensDeleted, err := w.sessionService.CleanupExpiredSessions(cleanupCtx)
			if err != nil {
				log.Error("session cleanup failed", "error", err)
				return
			}
			if sessionsDeleted > 0 || tokensDeleted > 0 {
				log.Info("session cleanup completed",
					"sessions_deleted", sessionsDeleted,
					"refresh_tokens_deleted", tokensDeleted,
				)
			}
		}
		w.SessionCleanupTicker = time.NewTicker(1 * time.Hour)
		w.cleanupWG.Add(1)
		go func() {
			defer w.cleanupWG.Done()
			// Initial run on startup to clear historical backlog. Done INSIDE the
			// tracked goroutine (not a bare `go runCleanup()`) so graceful shutdown
			// — Workers.Stop() → cleanupWG.Wait() — waits for it to finish before
			// the DB is torn down, instead of leaving it racing a closed pool.
			runCleanup()
			for {
				select {
				case <-w.cleanupStopCh:
					return
				case <-w.SessionCleanupTicker.C:
					runCleanup()
				}
			}
		}()
		log.Info("session cleanup worker started", "interval", "1h")
	}

	// Start controller manager
	if err := w.ControllerManager.Start(ctx); err != nil {
		return err
	}
	log.Info("controller manager started", "controllers", w.ControllerManager.ControllerNames())

	return nil
}

// Stop stops all background workers gracefully.
func (w *Workers) Stop(log *logger.Logger) {
	// Stop job worker first
	if w.JobWorker != nil {
		log.Info("stopping job worker...")
		w.JobWorker.Shutdown()
		log.Info("job worker stopped")
	}

	if w.AIChecks != nil {
		w.AIChecks.Stop()
	}
	if w.AIQueue != nil {
		w.AIQueue.Stop()
	}

	// Stop AI triage recovery job
	if w.AITriageRecoveryJob != nil {
		w.AITriageRecoveryJob.Stop()
	}

	// Stop scan scheduler
	log.Info("stopping scan scheduler...")
	w.ScanScheduler.Stop()
	log.Info("scan scheduler stopped")

	// Stop command expiration checker
	log.Info("stopping command expiration checker...")
	w.CommandExpirationChecker.Stop()
	log.Info("command expiration checker stopped")

	// Stop notification scheduler
	log.Info("stopping notification scheduler...")
	w.OutboxScheduler.Stop()
	log.Info("notification scheduler stopped")

	// Stop finding lifecycle scheduler
	log.Info("stopping finding lifecycle scheduler...")
	w.FindingLifecycleScheduler.Stop()
	log.Info("finding lifecycle scheduler stopped")

	// Stop the ticker-driven cleanup workers. Signal them to exit, stop the
	// tickers, then join — time.Ticker.Stop() alone doesn't close the channel,
	// so the goroutines need the stop signal to actually return.
	if w.cleanupStopCh != nil {
		log.Info("stopping cleanup workers...")
		close(w.cleanupStopCh)
		if w.NotificationCleanupTicker != nil {
			w.NotificationCleanupTicker.Stop()
		}
		if w.SessionCleanupTicker != nil {
			w.SessionCleanupTicker.Stop()
		}
		w.cleanupWG.Wait()
		log.Info("cleanup workers stopped")
	}

	// Stop controller manager
	log.Info("stopping controller manager...")
	if err := w.ControllerManager.Stop(); err != nil {
		log.Error("controller manager stop error", "error", err)
	}
	log.Info("controller manager stopped")
}

// connectorCoverageDispatcher dispatches a coverage batch as a connector_scan
// of the batch's Tenable.sc connector (RFC-047 §9).
type connectorCoverageDispatcher struct {
	svc *tenablesc.Service
}

func (d connectorCoverageDispatcher) DispatchTenableScan(ctx context.Context, in scancoverage.DispatchTenableInput) (shared.ID, string, error) {
	if in.IntegrationID == nil {
		return shared.ID{}, "", errors.New("coverage batch names no Tenable.sc connector")
	}
	session := in.SessionID
	if session == "" {
		session = shared.NewID().String()
	}
	id, err := d.svc.DispatchCoverageBatch(ctx, in.TenantID, *in.IntegrationID, in.Targets, session, in.NewAddresses)
	return id, session, err
}

// easmTick is how often the CT and DNS controllers wake up: hourly (or the
// interval, when shorter), so a tenant's own interval (6 h and up, P0-11)
// takes effect; each name is re-queried only once its window has passed.
func easmTick(interval time.Duration) time.Duration {
	return min(interval, time.Hour)
}

// dnsFollowUp returns the DNS checks for the CT controller to run after each
// tenant's CT sweep, or nil when they are off (a typed nil would not be nil).
func dnsFollowUp(s *easmdnsapp.Service) controller.EASMDNSChecker {
	if s == nil {
		return nil
	}
	return s
}

// softwareChangeSink is the matcher's queue of changed assets, nil (not a
// nil pointer in an interface) when matching is not wired.
func softwareChangeSink(svc *Services) assettechapp.SoftwareChangeSink {
	if svc == nil || svc.VulnMatch == nil {
		return nil
	}
	return svc.VulnMatch
}

// newCIDecorationJob builds the job that posts CI verdicts to the code host;
// the re-judge uses its head check.
func newCIDecorationJob(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) *cirunapp.DecorationJob {
	var poster cirunapp.GitHubPoster
	if app := newGitHubApp(cfg, log); app != nil {
		poster = app
	}
	job := cirunapp.NewDecorationJob(repos.CIRun, repos.SCMApp, poster, cfg.SMTP.BaseURL, log)
	gl := scmappsvc.NewService(repos.SCMApp, nil, cfg.Auth.JWTSecret, nil, log)
	gl.SetGitLab(repos.SCMApp, svc.Encryptor, scmappsvc.DefaultGitLabFactory)
	job.SetGitLab(gl)
	return job
}
