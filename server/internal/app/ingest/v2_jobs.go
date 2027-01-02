package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/safetext"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestpayload"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// V2JobProcessor processes the protocol v2 jobs of the RFC-005 queue: one job
// per segment and one per commit. A segment job ingests its segment and
// records the outcome under its segment number; whichever job sees the
// committed report complete (the last segment or the commit itself) claims
// the finalization, which runs exactly once.
type V2JobProcessor struct {
	service *Service
	sensors queuedSensorChecker // nil refuses every job (fail closed)
	reports ingestreport.Repository
	jobs    ingestjob.V2Repository
	limits  protov2.Limits
	guard   BlindingGuard
	logger  *logger.Logger
	now     func() time.Time
	// sealer opens sealed segments; nil leaves sealed segments waiting
	// (retried).
	sealer *ingestpayload.Sealer
	// lastPurge is when Housekeep last purged the staging tables.
	lastPurge time.Time
	// The server's own new attempts of failed reports (run_again.go).
	runAgainAdmit RunAgainAdmit
	version       string
	lastRunAgain  time.Time
	// lastStranded is when Housekeep last looked for stranded reports.
	lastStranded time.Time
}

// SetPayloadSealer sets the sealer of queued segments (the CI upload
// sealer, see V2Receiver.SetPayloadSealer).
func (p *V2JobProcessor) SetPayloadSealer(s *ingestpayload.Sealer) { p.sealer = s }

// Staging retention: what a report that will never be applied may keep.
// Variables so a test can change them.
var (
	// StagingRetention is how long failed and expired reports, and finished
	// jobs without a report, are kept (for the sensor's status reads, for
	// running a failed report again and for diagnosis) before they are
	// deleted.
	StagingRetention = ingestreport.Retention
	// stagingPurgeEvery is how often Housekeep purges (it runs every drain
	// cycle).
	stagingPurgeEvery = 10 * time.Minute
	// stagingPurgeBatch caps the rows one purge step touches.
	stagingPurgeBatch = 5000
)

// sealPlaintextBatch bounds one in-place sealing step; sealPlaintextSteps
// bounds the steps of one Housekeep run. sealPlaintextAge leaves alone a
// plaintext segment queued moments ago by a replica of the previous release
// (a worker is likely applying it right now); the next run seals it.
var (
	sealPlaintextBatch = 100
	// sealPlaintextBytes bounds the stored payload bytes one step holds in
	// memory (a segment may be 64 MiB; a row over it is sealed alone).
	sealPlaintextBytes int64 = 64 << 20
	sealPlaintextSteps       = 20
	sealPlaintextAge         = 5 * time.Minute
)

// PlaintextSealer is implemented by the postgres job repository.
type PlaintextSealer interface {
	SealPlaintextSensorPayloadsForPlatform(ctx context.Context, olderThan time.Time, batch int, maxBytes int64,
		seal func(*ingestjob.Job) error) (ingestjob.SealRun, error)
}

// stagingPurger is implemented by the postgres report repository.
type stagingPurger interface {
	PurgeStaging(ctx context.Context, before time.Time, batch int) (ingestreport.StagingPurge, error)
}

// NewV2JobProcessor wires the v2 job processor.
func NewV2JobProcessor(svc *Service, reports ingestreport.Repository, jobs ingestjob.V2Repository, limits protov2.Limits, guard BlindingGuard, log *logger.Logger) *V2JobProcessor {
	if log == nil {
		log = logger.NewNop()
	}
	return &V2JobProcessor{service: svc, sensors: svc, reports: reports, jobs: jobs, limits: limits, guard: guard,
		logger: log.With("component", "ingest-v2"), now: time.Now}
}

// ErrorReportDropped is the public error of a v2 job whose report the
// worker's re-check refused to apply (DroppedJob): the job is dead with its
// payload kept, never completed and emptied.
const ErrorReportDropped = "report_dropped"

// v2JobResult is stored on a completed v2 job.
type v2JobResult struct {
	ReportID string `json:"report_id"`
	Segment  *int   `json:"segment,omitempty"`
	Accepted int    `json:"accepted_findings"`
	Rejected int    `json:"rejected_findings"`
}

// Process runs one v2 job. A returned error is retried by the worker; on the
// last attempt the report is marked failed so the sensor sees it and may
// re-send.
func (p *V2JobProcessor) Process(ctx context.Context, job *ingestjob.Job) ([]byte, error) {
	ctx = WithQueueJob(ctx, job.ID().String())
	seg := job.V2()
	if seg == nil {
		return nil, errors.New("v2 processor: job has no v2 binding")
	}
	rep, err := p.reports.GetByID(ctx, seg.ReportRef)
	if err != nil {
		return nil, fmt.Errorf("v2 processor: load report: %w", err)
	}
	result := v2JobResult{ReportID: rep.ReportID, Segment: seg.Seq}
	if rep.State == protov2.StateCompleted {
		// Finalized already (its payloads may be gone): a late retry of one
		// of its jobs has nothing left to do.
		return json.Marshal(result)
	}
	// The sensor may have been revoked, disabled or deleted while the
	// report waited in the queue (RFC-040 §5.2): its work is dropped, the
	// report fails so the sensor sees it, and nothing is retried.
	if p.sensors == nil {
		return nil, errors.New("v2 processor: sensor status check is not configured")
	}
	agt, dropped, err := p.sensors.QueuedWorkSensor(ctx, rep.TenantID, &rep.SensorID, rep.CommandID, rep.CommandLeaseEpoch, rep.ReportID)
	if err != nil {
		return nil, err
	}
	if dropped != nil {
		if err := p.reports.MarkFailed(ctx, rep.ID, p.failure(dropped.failReason())); err != nil {
			return nil, fmt.Errorf("v2 processor: fail report of a dropped sensor: %w", err)
		}
		// A chained step waiting for this report plans on what it has.
		p.service.commandIngestedNow(ctx, rep.TenantID, rep.CommandID)
		// Not applied, but never discarded (research/467 D0, research/436):
		// the job ends dead, which keeps its sealed segment for the
		// staging retention, so the report can be re-driven (an identical
		// re-send by the sensor, or a person) once the reason is gone. A
		// completed job would empty the payload, and the sensor may have
		// deleted its copy on the 202.
		return nil, ingestjob.Permanent(ErrorReportDropped, errors.New("not applied: "+dropped.Reason))
	}

	// A late report (its run lost the lease, v2_late.go) is applied only
	// while its command exists and this sensor is the recorded holder of
	// the epoch it ran under; its items are bound to that run's targets and
	// tool as observations (late_apply.go).
	var late *Binding
	if rep.LateCommandID != nil {
		b, reason, err := p.service.lateBinding(ctx, rep)
		if err != nil {
			return nil, err
		}
		if reason != "" {
			if err := p.service.dropQueuedReport(ctx, rep, reason); err != nil {
				return nil, err
			}
			if err := p.reports.MarkFailed(ctx, rep.ID, p.failure(ingestreport.FailRunNotCurrent)); err != nil {
				return nil, fmt.Errorf("v2 processor: fail a late report: %w", err)
			}
			return nil, ingestjob.Permanent(ErrorReportDropped, errors.New("not applied: "+reason))
		}
		late = b
	}

	// A shared sensor's report is written into the command's tenant (the
	// report's, set at accept) as that tenant never sees the sensor:
	// evidence says sensor:platform (docs/rfcs/RFC-100-shared-sensors.md §8).
	sharedSensor := agt != nil && agt.IsShared()
	if !seg.IsCommit() {
		r, err := p.processSegment(ctx, rep, job, *seg.Seq, sharedSensor, late)
		if err != nil {
			p.failOnLastAttempt(ctx, job, rep)
			return nil, err
		}
		result.Accepted, result.Rejected = r.AcceptedFindings, r.RejectedFindings
	}
	if err := p.finalize(ctx, rep, sharedSensor, late); err != nil {
		p.failOnLastAttempt(ctx, job, rep)
		return nil, err
	}
	return json.Marshal(result)
}

func (p *V2JobProcessor) failOnLastAttempt(ctx context.Context, job *ingestjob.Job, rep *ingestreport.Report) {
	if job.Attempts() < job.MaxAttempts() {
		return
	}
	p.failReport(ctx, rep)
}

// failDead fails the report of a job that ended dead, when the job could not
// do so itself: it crashed, or its worker was gone on the last attempt.
func (p *V2JobProcessor) failDead(ctx context.Context, job *ingestjob.Job) {
	rep, err := p.reports.GetByID(ctx, job.V2().ReportRef)
	if err != nil {
		p.logger.Error("v2: failed to read the report of a dead job", "job_id", job.ID().String(), "error", err)
		return
	}
	if rep.State.IsFinal() {
		return
	}
	p.failReport(ctx, rep)
}

func (p *V2JobProcessor) failReport(ctx context.Context, rep *ingestreport.Report) {
	if err := p.reports.MarkFailed(ctx, rep.ID, p.failure(ingestreport.FailNotSaved)); err != nil {
		p.logger.Error("v2: failed to mark report failed", "report_ref", rep.ID.String(), "error", err)
		return
	}
	metrics.IngestV2ReportsTotal.WithLabelValues(string(protov2.StateFailed), "none").Inc()
	// The report will never commit: a chained step waiting for it plans now
	// on what its predecessors produced (research/62 SG-10).
	p.service.commandIngestedNow(ctx, rep.TenantID, rep.CommandID)
}

func (p *V2JobProcessor) provenance(rep *ingestreport.Report, seq int, job *ingestjob.Job, sharedSensor bool) Provenance {
	prov := Provenance{
		TenantID: rep.TenantID, SensorID: rep.SensorID, SensorType: rep.SensorType, SharedSensor: sharedSensor,
		CommandID: rep.CommandID, ScanZoneID: rep.ScanZoneID,
		ReportRef: rep.ID, ReportID: rep.ReportID, SegmentSeq: seq, MediaType: rep.MediaType,
	}
	if job != nil && job.V2() != nil {
		prov.ContentDigest = job.V2().ContentDigest
	}
	return prov
}

func (p *V2JobProcessor) processSegment(ctx context.Context, rep *ingestreport.Report, job *ingestjob.Job, seq int, sharedSensor bool, late *Binding) (ingestreport.SegmentOutcome, error) {
	payload, err := openSegment(p.sealer, job)
	if errors.Is(err, errNoSegmentSealer) {
		// A configuration gap, not a bad segment: retried.
		return ingestreport.SegmentOutcome{}, err
	}
	if err != nil {
		// Sealed under a key the server no longer has, or altered at rest:
		// retrying cannot open it. Recorded as a rejected segment.
		p.logger.Error("v2: stored segment does not open", "report_ref", rep.ID.String(), "segment", seq,
			"key_id", job.PayloadKeyID())
		o := ingestreport.SegmentOutcome{Errors: []protov2.ItemError{{
			Pointer: "", Code: protov2.CodeProcessingFailed, Detail: protov2.DetailProcessingFailed}}}
		return o, p.reports.RecordSegmentOutcome(ctx, rep.ID, seq, o, nil)
	}
	report, err := ParseV2Report(payload, p.limits)
	if err != nil {
		// The payload was validated before it was accepted; failing now
		// means it is unusable, and retrying will not change that. Record it
		// as a rejected segment instead of failing the report.
		p.logger.Error("v2: stored segment no longer parses", "report_ref", rep.ID.String(), "segment", seq)
		o := ingestreport.SegmentOutcome{Errors: []protov2.ItemError{{
			Pointer: "", Code: protov2.CodeProcessingFailed, Detail: protov2.DetailProcessingFailed}}}
		return o, p.reports.RecordSegmentOutcome(ctx, rep.ID, seq, o, nil)
	}
	prov := p.provenance(rep, seq, job, sharedSensor)
	prov.Late = late
	if rep.FailedAt != nil {
		prov.RanAgain, prov.ReceivedAt = true, rep.ReceivedAt
	}
	if rep.CommandID == nil && late == nil {
		// A report without a command (RFC-040 §5.3): quarantined or applied
		// with the unsolicited limits, decided here once per segment. A late
		// report was authorized when its run was handed out: its items are
		// bound to that run's targets and tool instead.
		if o, held, err := p.service.admitV2Segment(ctx, prov, report); err != nil {
			return ingestreport.SegmentOutcome{}, err
		} else if held {
			if err := p.reports.RecordSegmentOutcome(ctx, rep.ID, seq, o, nil); err != nil {
				return ingestreport.SegmentOutcome{}, err
			}
			observeItems(o)
			return o, nil
		}
	}
	res, err := p.service.IngestV2Segment(ctx, prov, report)
	if err != nil {
		return ingestreport.SegmentOutcome{}, fmt.Errorf("v2: ingest segment: %w", err)
	}
	if err := p.reports.RecordSegmentOutcome(ctx, rep.ID, seq, res.Outcome, res.Touched); err != nil {
		return ingestreport.SegmentOutcome{}, err
	}
	observeItems(res.Outcome)
	return res.Outcome, nil
}

// finalize claims and runs the commit-time steps when the report is committed
// and every segment has an outcome. Losing the claim is not an error: another
// job, or a later one, finalizes.
func (p *V2JobProcessor) finalize(ctx context.Context, rep *ingestreport.Report, sharedSensor bool, late *Binding) error {
	claimed, ok, err := p.reports.ClaimFinalize(ctx, rep.ID)
	if err != nil {
		return fmt.Errorf("v2: claim finalize: %w", err)
	}
	if !ok {
		return nil
	}
	var header V2Header
	if err := json.Unmarshal(claimed.Header, &header); err != nil {
		p.logger.Error("v2: stored header does not parse", "report_ref", claimed.ID.String())
	}
	prov := p.provenance(claimed, -1, nil, sharedSensor)
	prov.Late = late
	finishCtx := ctx
	res := p.service.CommitV2Report(ctx, prov, header, claimed.TouchedAssetIDs, p.guard)
	if late == nil {
		// A complete report of a trusted collector: the assets its source
		// created and no longer lists are marked not seen. A late report
		// is observations only: it never marks anything unseen.
		p.service.sweepCollectorReport(ctx, claimed, header, p.guard)
	} else {
		finishCtx = p.service.auditLateApplied(ctx, claimed, late)
	}
	if err := p.reports.Finish(finishCtx, claimed.ID, protov2.StateCompleted, res.AutoResolved, res.AutoResolve); err != nil {
		return fmt.Errorf("v2: finish report: %w", err)
	}
	metrics.IngestV2ReportsTotal.WithLabelValues(string(protov2.StateCompleted), res.AutoResolve).Inc()
	p.service.recordV2ReportStats(ctx, claimed)
	// The command may already be completed: then this report was the last
	// half of its coverage evidence.
	if claimed.CommandID != nil {
		p.service.EvaluateCommandCoverage(ctx, claimed.TenantID, *claimed.CommandID)
		// A chained step waiting for this report's ingest is planned now.
		p.service.commandIngestedNow(ctx, claimed.TenantID, claimed.CommandID)
	}
	if err := p.jobs.ClearV2Payloads(ctx, claimed.ID); err != nil {
		p.logger.Warn("v2: could not clear segment payloads", "report_ref", claimed.ID.String(), "error", err)
	}
	p.logger.Info("v2 report completed", "report_ref", claimed.ID.String(), "report_id", claimed.ReportID,
		"segments", claimed.SegmentsReceived, "auto_resolve", res.AutoResolve, "auto_resolved", res.AutoResolved)
	return nil
}

// Housekeep fails the reports nothing works on any more (failStranded, before
// one of them expires and loses its data), expires uncommitted reports past
// their window, runs the failed reports that are due again (runFailedAgain)
// and, every stagingPurgeEvery, purges the staging data of reports that will
// never be applied (PurgeStaging). The worker calls it on every drain cycle.
func (p *V2JobProcessor) Housekeep(ctx context.Context) {
	p.failStranded(ctx)
	n, err := p.reports.ExpireStale(ctx, p.now())
	if err != nil {
		p.logger.Warn("v2: expiry sweep failed", "error", err)
		return
	}
	if n > 0 {
		metrics.IngestV2ReportsTotal.WithLabelValues(string(protov2.StateExpired), "none").Add(float64(n))
		p.logger.Info("v2: expired uncommitted reports", "count", n)
	}
	p.runFailedAgain(ctx)
	p.purgeStaging(ctx)
}

// SealPlaintextSegments seals in place the plaintext sensor payloads queued
// before olderThan, in batches bounded by rows and by bytes, and returns how
// many it sealed. A payload it cannot seal is logged (job and tenant ids and
// the error, never content) and skipped.
func (p *V2JobProcessor) SealPlaintextSegments(ctx context.Context, repo PlaintextSealer, olderThan time.Time) (int, error) {
	return sealPlaintextSensorPayloads(ctx, p.sealer, repo, olderThan, p.logger)
}

func sealPlaintextSensorPayloads(ctx context.Context, sealer *ingestpayload.Sealer, repo PlaintextSealer,
	olderThan time.Time, log *logger.Logger,
) (int, error) {
	if sealer == nil {
		return 0, errNoSegmentSealer
	}
	total := 0
	for range sealPlaintextSteps {
		run, err := repo.SealPlaintextSensorPayloadsForPlatform(ctx, olderThan, sealPlaintextBatch, sealPlaintextBytes,
			func(j *ingestjob.Job) error { return sealSegment(sealer, j) })
		total += run.Sealed
		for _, f := range run.Failed {
			log.Error("ingest: a queued sensor payload could not be sealed and is left as is",
				"job_id", f.JobID.String(), "tenant_id", f.TenantID.String(), "error", sanitizeSealError(f.Err))
		}
		if err != nil || run.Picked == 0 {
			return total, err
		}
	}
	return total, nil
}

// sanitizeSealError is the error text of a failed seal, bounded; the sealer's
// errors carry no payload content.
func sanitizeSealError(err error) string {
	const maxLen = 200
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	return safetext.TruncateBytes(msg, maxLen)
}

// purgeStaging bounds the staging tables: without it, every segment of a
// report that is abandoned, expires or fails kept its decoded payload (up
// to 64 MiB) forever, and a sensor could fill the database disk by opening,
// filling and abandoning reports.
func (p *V2JobProcessor) purgeStaging(ctx context.Context) {
	purger, ok := p.reports.(stagingPurger)
	now := p.now()
	if !ok || (!p.lastPurge.IsZero() && now.Sub(p.lastPurge) < stagingPurgeEvery) {
		return
	}
	p.lastPurge = now
	out, err := purger.PurgeStaging(ctx, now.Add(-StagingRetention), stagingPurgeBatch)
	if err != nil {
		p.logger.Warn("v2: staging purge failed", "error", err)
		return
	}
	if out != (ingestreport.StagingPurge{}) {
		p.logger.Info("v2: purged staging data", "payloads_cleared", out.PayloadsCleared,
			"reports_deleted", out.ReportsDeleted, "jobs_deleted", out.JobsDeleted)
	}
}

// observeItems counts a segment's items in ingest_v2_items_total.
func observeItems(o ingestreport.SegmentOutcome) {
	for _, c := range []struct {
		kind, result string
		n            int
	}{
		{"asset", "accepted", o.AcceptedAssets}, {"asset", "rejected", o.RejectedAssets},
		{"asset", "quarantined", o.QuarantinedAssets},
		{"finding", "accepted", o.AcceptedFindings}, {"finding", "rejected", o.RejectedFindings},
		{"finding", "quarantined", o.QuarantinedFindings},
	} {
		if c.n > 0 {
			metrics.IngestV2ItemsTotal.WithLabelValues(c.kind, c.result).Add(float64(c.n))
		}
	}
}
