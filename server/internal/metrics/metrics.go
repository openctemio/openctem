// Package metrics
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Scan workflow metrics
var (
	// ScanRunsTotal tracks total scan runs by status
	ScanRunsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_runs_total",
			Help: "Total number of scan runs by status",
		},
		[]string{"status"},
	)

	// ScanRunsInProgress tracks currently running scan workflows
	ScanRunsInProgress = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "scan_runs_in_progress",
			Help: "Number of scan runs currently in progress",
		},
		[]string{},
	)

	// StepRunsTotal tracks total step runs by status
	StepRunsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_run_steps_total",
			Help: "Total number of step runs by status",
		},
		[]string{"step_key", "status"},
	)
)

// Command metrics
var (
	// CommandsTotal tracks total commands by type and status
	CommandsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "commands_total",
			Help: "Total number of commands by type and status",
		},
		[]string{"type", "status"},
	)

	// CommandsExpired tracks expired commands
	CommandsExpired = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "commands_expired_total",
			Help: "Total number of expired commands",
		},
		[]string{},
	)
)

// Scan metrics
var (
	// ScanScheduleOutcomes counts what each due scheduled occurrence became:
	// triggered, skipped_overlap (previous run still active),
	// skipped_misfire (missed while nothing could start it),
	// deferred_window, duplicate_occurrence (it had a run already), failed
	// (a blocked or failed run says why), and retry, counted per attempt
	// that failed for an internal reason and is tried again.
	ScanScheduleOutcomes = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_schedule_outcomes_total",
			Help: "Scheduled scan occurrences by outcome (triggered, skipped_overlap, skipped_misfire, deferred_window, deferred_scope_check, duplicate_occurrence, failed, retry)",
		},
		[]string{"outcome"},
	)

	// ScanScheduleStartDelay is how long after its scheduled time a
	// scheduled run started: it grows when the scheduler has a backlog.
	ScanScheduleStartDelay = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "scan_schedule_start_delay_seconds",
			Help:    "Seconds between the scheduled time of a run and its start",
			Buckets: []float64{15, 60, 120, 300, 900, 1800, 3600, 7200, 21600, 86400},
		},
	)

	// ScansScheduled tracks scheduled scan triggers
	ScansScheduled = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scans_scheduled_total",
			Help: "Total number of scheduled scan triggers",
		},
		[]string{},
	)

	// ScanTargetSelectorExpansions counts the dynamic target selectors a run
	// start expanded from the inventory (RFC-068), by kind (wildcard, cidr)
	// and outcome (expanded, empty, capped: more assets than one selector
	// may add).
	ScanTargetSelectorExpansions = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_target_selector_expansions_total",
			Help: "Dynamic scan target selectors expanded at run start, by kind and outcome",
		},
		[]string{"kind", "outcome"},
	)

	// ScanStageTargetsSkipped counts targets a chained workflow stage left
	// out because a run-wide limit was reached (over_cap, hop_limit): the
	// signal of a runaway in-run expansion.
	ScanStageTargetsSkipped = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_stage_targets_skipped_total",
			Help: "Targets a chained scan stage left out at a run limit, by reason",
		},
		[]string{"reason"},
	)

	// ScanStageStreamWaves counts the plannings of streamed workflow stages
	// (RFC-137): kind start (the first wave), wave, close or stop (its source
	// failed); outcome
	// dispatched, empty, deferred (a predecessor report is still being
	// ingested), deadline (the run's deadline was too close), error or
	// dependency_failed.
	ScanStageStreamWaves = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_stage_stream_waves_total",
			Help: "Waves of streamed scan stages, by kind and outcome",
		},
		[]string{"kind", "outcome"},
	)

	// ScanStageTimeToFirstSuccessor is how long after a step started its
	// streamed successor got its first targets.
	ScanStageTimeToFirstSuccessor = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "scan_stage_time_to_first_successor_seconds",
			Help:    "Seconds from a step's start to its streamed successor's first dispatch",
			Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200},
		},
		[]string{"mode"},
	)

	// ScanStageBarrierWaitSaved is how much earlier a streamed stage got its
	// first targets than waiting for its predecessors to finish would have
	// handed them.
	ScanStageBarrierWaitSaved = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "scan_stage_barrier_wait_saved_seconds",
			Help:    "Seconds a streamed scan stage started before its predecessors finished",
			Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 600, 1200, 1800, 3600, 7200},
		},
	)
)

// Finding lifecycle metrics
var (
	// FindingsExpired tracks findings expired by lifecycle rules
	FindingsExpired = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "findings_expired_total",
			Help: "Total number of findings expired by lifecycle rules",
		},
		[]string{"reason"},
	)

	// FindingsAutoResolved tracks findings auto-resolved by full coverage scans
	FindingsAutoResolved = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "findings_auto_resolved_total",
			Help: "Total number of findings auto-resolved by full coverage scans",
		},
		[]string{},
	)
)

// Rule source sync metrics (docs/architecture/content-sources.md).
var (
	// ContentSourceSyncsTotal counts rule source syncs by result: new
	// (a candidate snapshot), unchanged, or failed.
	ContentSourceSyncsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "content_source_syncs_total",
			Help: "Rule source syncs by result (new, unchanged, failed)",
		},
		[]string{"result"},
	)
)

// Async ingest metrics (RFC-005). Exposed so operators can watch queue depth,
// throughput, and end-to-end latency before/while running INGEST_MODE=async.
var (
	// IngestJobsEnqueuedTotal counts payloads accepted into the async queue.
	// The "duplicate" label is "true" when an identical payload was already
	// queued (idempotency hit).
	IngestJobsEnqueuedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ingest_jobs_enqueued_total",
			Help: "Total async ingest jobs enqueued, by duplicate (idempotency) status",
		},
		[]string{"duplicate"},
	)

	// IngestJobsProcessedTotal counts worker outcomes: completed, retried, dead.
	IngestJobsProcessedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ingest_jobs_processed_total",
			Help: "Total async ingest jobs processed by the worker, by outcome",
		},
		[]string{"outcome"},
	)

	// IngestJobDurationSeconds is end-to-end latency from enqueue to completion.
	IngestJobDurationSeconds = promauto.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "ingest_job_duration_seconds",
			Help:    "End-to-end async ingest latency (enqueue to completion) in seconds",
			Buckets: []float64{0.1, 0.5, 1, 5, 10, 30, 60, 120, 300, 600, 1800},
		},
	)

	// Sensor protocol v2 results (RFC-026). Every label comes from a closed
	// set (route names, problem types, fixed outcomes), never from a tool
	// name, an id or any other sensor-supplied string.

	// IngestV2RequestsTotal counts answered v2 requests by route, method,
	// outcome (accepted, ok, refused) and problem type ("none" on success).
	IngestV2RequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ingest_v2_requests_total",
			Help: "Sensor protocol v2 requests (results and the control plane), by route, method, outcome and problem type",
		},
		[]string{"route", "method", "outcome", "problem"},
	)

	// IngestV2Bytes is the size of accepted v2 request content, as sent
	// (encoded) and after the content coding was removed (decoded).
	IngestV2Bytes = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "ingest_v2_bytes",
			Help:    "Sensor protocol v2 results content size in bytes, by stage (encoded, decoded)",
			Buckets: prometheus.ExponentialBuckets(1024, 4, 10), // 1 KiB .. 256 MiB
		},
		[]string{"stage"},
	)

	// SensorUnsolicitedResultsTotal counts sensor reports that named no
	// command (RFC-040 §5.3), by what happened to them: applied (a collector
	// or CI runner), warned (another role, applied because the tenant's mode
	// is warn), quarantined, or refused (the quarantine was full).
	SensorUnsolicitedResultsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sensor_unsolicited_results_total",
			Help: "Sensor reports without a command, by outcome (applied, warned, quarantined, refused)",
		},
		[]string{"outcome"},
	)

	// IngestLateReportsTotal counts unbound sensor reports that name the
	// command and lease epoch they were made for (late reports): accepted
	// as observations of the run the sensor held (late_applied), refused
	// because the sensor never held that lease (superseded), taken as
	// unsolicited because it is the command's last one, or unknown in the
	// sensor's tenant.
	IngestLateReportsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ingest_late_reports_total",
			Help: "Late sensor reports (X-OpenCTEM-Late-Command), by outcome (late_applied, superseded, accepted, unknown)",
		},
		[]string{"outcome"},
	)

	// SensorResultsOutsideJobTotal counts items of command-bound sensor
	// reports that lie outside the command's targets or addresses, by kind:
	// asset and finding (recorded as discoveries), asset_refused and
	// finding_refused (over the per-report cap).
	SensorResultsOutsideJobTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sensor_results_outside_job_total",
			Help: "Items of command-bound sensor reports outside the command's targets, by kind (asset, finding: recorded; asset_refused, finding_refused: over the per-report cap)",
		},
		[]string{"kind"},
	)

	// SensorResultChangesWithheldTotal counts changes a sensor report was not
	// allowed to make because no command covering the object stood behind
	// it (RFC-040 §5.3): kind asset (an existing asset left unchanged) or
	// reopen (a finding a person resolved left resolved).
	SensorResultChangesWithheldTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sensor_result_changes_withheld_total",
			Help: "Changes withheld from sensor reports with no command covering the object, by kind (asset, reopen)",
		},
		[]string{"kind"},
	)

	// IngestV2ItemsTotal counts processed v2 items by kind (asset, finding)
	// and result (accepted, rejected, quarantined).
	IngestV2ItemsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ingest_v2_items_total",
			Help: "Sensor protocol v2 results items processed, by kind and result",
		},
		[]string{"kind", "result"},
	)

	// FindingsCoverageAutoResolve counts findings that coverage-scoped
	// auto-resolve closed ("resolved"), would have closed in dry-run mode
	// ("would_resolve") or held behind the blinding guard ("held").
	FindingsCoverageAutoResolve = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "findings_coverage_auto_resolve_total",
			Help: "Non-repository findings closed, or that would be closed, by coverage-scoped auto-resolve, by mode and result",
		},
		[]string{"mode", "result"},
	)

	// CoverageAutoResolveEvaluations counts coverage evaluations of scan
	// commands by mode and decision (eligible or why not).
	CoverageAutoResolveEvaluations = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "coverage_auto_resolve_evaluations_total",
			Help: "Coverage-scoped auto-resolve evaluations of scan commands, by mode and decision",
		},
		[]string{"mode", "decision"},
	)

	// IngestV2ReportsTotal counts v2 reports reaching a final state, with the
	// commit's auto-resolve outcome (applied, held, skipped; "none" for
	// expired and failed reports).
	IngestV2ReportsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ingest_v2_reports_total",
			Help: "Sensor protocol v2 results reports reaching a final state, by state and auto-resolve outcome",
		},
		[]string{"state", "auto_resolve"},
	)

	// SensorProtocolRequestsTotal counts sensor requests by protocol version
	// and route name, both from closed sets (RFC-029 §5.3).
	SensorProtocolRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sensor_protocol_requests_total",
			Help: "Sensor protocol requests, by protocol version and route",
		},
		[]string{"protocol", "route"},
	)

	// IngestQueueDepth is the number of not-yet-terminal (pending+processing)
	// jobs, refreshed each worker cycle. The key backpressure signal.
	IngestV2CommitIntegrityTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "openctem_ingest_v2_commit_integrity_total",
			Help: "Sensor report commits by integrity: single, manifest, digest_only, or the refusal code (hash_mismatch, size_mismatch, count_mismatch, report_hash_mismatch, manifest_invalid)",
		},
		[]string{"result"},
	)

	IngestQueueDepth = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "ingest_queue_depth",
			Help: "Async ingest jobs awaiting or in processing across all tenants",
		},
	)

	// IngestQueueOldestSeconds is the import lag per lane: how long the
	// oldest claimable job has waited (0 = nothing waiting), refreshed each
	// worker cycle. Depth says how much is queued; this says how far behind
	// imports are. No tenant label (cardinality); per-tenant views come from
	// ingest_jobs.
	IngestQueueOldestSeconds = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "openctem_ingest_queue_oldest_seconds",
			Help: "Age of the oldest claimable ingest job per lane (0 = none waiting)",
		},
		[]string{"lane"},
	)
)

// Dispatch (RFC-046 §12). No tenant, sensor or run labels (B9): per-tenant
// views come from logs and traces.
var (
	// CommandClaimsTotal counts commands sensors claimed, by how: "claim"
	// (one by id) or "claim_n" (claimed by the poll).
	CommandClaimsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "command_claims_total",
			Help: "Commands claimed by sensors, by mode (claim, claim_n)",
		},
		[]string{"mode"},
	)

	// CommandClaimDuration is how long a sensor's claim takes on the
	// platform, by mode: "claim" (one by id) or "claim_n" (the poll, which
	// selects, gates, re-checks scope, claims and signs a batch).
	CommandClaimDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "command_claim_duration_seconds",
			Help:    "How long a sensor's claim takes on the platform, by mode (claim, claim_n)",
			Buckets: []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		},
		[]string{"mode"},
	)

	// CommandClaimWait is how long a claimed command waited for a sensor:
	// from when it was due (created, or the opening of its scan window) to
	// its claim, by priority class.
	CommandClaimWait = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "command_claim_wait_seconds",
			Help:    "How long a command waited from due to claimed, by priority class",
			Buckets: []float64{1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200},
		},
		[]string{"class"},
	)

	// CommandClaimSkippedTotal counts candidates a poll selected but did
	// not hand out, by why they wait: "local_policy" (the sensor's reported
	// policy refuses them), "no_slot" (the sensor has no free scan slot),
	// "scope_changed" (the scope narrowed them away), "window_hold" (outside
	// their scan window), "program_hold" (a bug-bounty program rule holds
	// them), "taken" (another sensor took them first, or one of their hosts
	// is busy).
	CommandClaimSkippedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "command_claim_skipped_total",
			Help: "Poll candidates not handed out, by reason (local_policy, no_slot, scope_changed, window_hold, program_hold, taken)",
		},
		[]string{"reason"},
	)

	// CommandClaimPagesTotal counts the extra candidate pages claims read
	// because the checks after the query withheld a whole page (research/191
	// W-2), by mode (poll, shared).
	CommandClaimPagesTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "command_claim_pages_total",
			Help: "Extra candidate pages claims read because a whole page was withheld, by mode (poll, shared)",
		},
		[]string{"mode"},
	)

	// CommandHostSplitsTotal counts pending commands split at claim time
	// because some of their hosts were busy: the targets on free hosts
	// started, the others waited in a new command of the same step.
	CommandHostSplitsTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "command_host_splits_total",
			Help: "Pending commands split at claim time so the targets on free hosts start while the others wait",
		},
	)

	// CommandLeasesExpiredTotal counts commands taken back from a sensor
	// whose lease ran out (it stopped renewing) and re-queued.
	CommandLeasesExpiredTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "command_leases_expired_total",
			Help: "Commands re-queued because the sensor holding them let the lease expire",
		},
	)

	// CommandLeasesExtendedAfterGapTotal counts expired command leases given
	// one more lease on the first recovery pass after a platform gap,
	// instead of being re-queued.
	CommandLeasesExtendedAfterGapTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "command_leases_extended_after_gap_total",
			Help: "Expired command leases extended by one lease after a platform gap instead of re-queued",
		},
	)

	// CommandsStalledTotal counts running commands re-queued because they
	// finished no target within their stall window or ran far past their
	// task budget (research/122).
	CommandsStalledTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "commands_stalled_total",
			Help: "Running commands re-queued because they stalled or overran their task budget",
		},
	)

	// ScanRunsReapedTotal counts runs the timeout controller ended, by
	// reason: "deadline" (past its deadline; ends partial or timeout) or
	// "unclaimed" (no sensor picked any work up in time).
	ScanRunsReapedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "scan_runs_reaped_total",
			Help: "Scan runs ended by the timeout controller, by reason (deadline, unclaimed)",
		},
		[]string{"reason"},
	)

	// JobSigningTotal counts claimed commands sent to the job signer, by
	// outcome: "signed", "refused" (the signer said no) or "unavailable"
	// (no answer). A command not signed is not handed out.
	JobSigningTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sensor_job_signing_total",
			Help: "Claimed commands sent to the job signer, by outcome (signed, refused, unavailable)",
		},
		[]string{"outcome"},
	)

	// PortScanPortsTotal counts port scans that named no ports, handed to a
	// sensor whose local policy lists ports.allow: "filled" (the allowed
	// ports were set on the job) or "refused" (no allowed port; failed at
	// claim, its step skipped).
	PortScanPortsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "sensor_port_scan_ports_total",
			Help: "Port scans without ports for a sensor with ports.allow, by outcome (filled, refused)",
		},
		[]string{"outcome"},
	)

	// SignerRefusalsTotal counts the job signer's refusals by reason
	// (out_of_ledger, tier_exceeds_ledger, target_excluded, rate limits,
	// malformed statements; RFC-040 §5.11 detection A10). The signer's own
	// signing log is the record a compromised API cannot rewrite; this is
	// the alerting signal.
	SignerRefusalsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "openctem_signer_refusals_total",
			Help: "Job statements the job signer refused, by reason",
		},
		[]string{"reason"},
	)

	// SignerLedgerFeedTotal counts scope changes sent to the job signer's
	// ledger, by kind (widen, narrow, sync) and outcome (applied, refused,
	// unavailable).
	SignerLedgerFeedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "openctem_signer_ledger_feed_total",
			Help: "Scope changes sent to the job signer's ledger, by kind and outcome",
		},
		[]string{"kind", "outcome"},
	)
)
