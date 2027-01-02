package ingest

// Accept side of sensor protocol v2 results (RFC-026 §3,
// docs/rfcs/RFC-026-sensor-results-ingest.md): the checks that need the
// database, then store and enqueue. The edge middleware has already
// authenticated the sensor, checked the headers, verified the digest and
// decoded the content with a bound; this file decides what the verified
// bytes may become.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ingestqueue"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestjob"
	"github.com/openctemio/openctem/server/pkg/domain/ingestpayload"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tooldom "github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// v2CommandReader is the slice of the command repository the receiver needs.
type v2CommandReader interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*command.Command, error)
}

// v2QueueDepth is the slice of the ingest queue the receiver needs for
// per-tenant backpressure: the tenant's unfinished jobs and its recent drain
// (the Retry-After is computed from it).
type v2QueueDepth = ingestqueue.DepthReader

// V2Receiver accepts v2 segments and commits.
type V2Receiver struct {
	reports    ingestreport.Repository
	jobs       ingestjob.V2Repository
	queue      v2QueueDepth
	commands   v2CommandReader
	limits     protov2.Limits
	maxPending int
	// maxQueuedBytes bounds a tenant's queued payload bytes (0: unbounded);
	// maxPending's continuation allowance applies to it too.
	maxQueuedBytes int64
	// sealer seals queued segments; nil refuses every new segment.
	sealer *ingestpayload.Sealer
	logger *logger.Logger
	now    func() time.Time
}

// NewV2Receiver wires the receiver. maxPendingPerTenant bounds a tenant's
// queue (0 disables the check), as INGEST_MAX_PENDING_PER_TENANT does for v1.
func NewV2Receiver(reports ingestreport.Repository, jobs ingestjob.V2Repository, queue v2QueueDepth,
	commands v2CommandReader, limits protov2.Limits, maxPendingPerTenant int, log *logger.Logger,
) *V2Receiver {
	if log == nil {
		log = logger.NewNop()
	}
	return &V2Receiver{reports: reports, jobs: jobs, queue: queue, commands: commands, limits: limits,
		maxPending: maxPendingPerTenant, logger: log.With("component", "ingest-v2"), now: time.Now}
}

// SetMaxQueuedBytes bounds the decoded payload bytes one tenant may have
// queued (INGEST_MAX_QUEUED_BYTES_PER_TENANT; 0 disables the check). A new
// report is refused at the limit, a continuation of an open report at twice
// it, with a Retry-After like the job limit gives. The queue must also read
// bytes (ingestqueue.BytesReader), else every segment is refused (fail
// closed).
func (v *V2Receiver) SetMaxQueuedBytes(n int64) { v.maxQueuedBytes = n }

// SetPayloadSealer sets the sealer queued segments are stored under (the
// CI upload sealer). Without one every new segment is refused: a segment is
// never stored in plaintext.
func (v *V2Receiver) SetPayloadSealer(s *ingestpayload.Sealer) { v.sealer = s }

// Limits are the limits the receiver enforces (published on hello).
func (v *V2Receiver) Limits() protov2.Limits { return v.limits }

// V2Body is the verified content of a request.
type V2Body struct {
	Decoded []byte
	Digest  string
}

// V2Target names the report a request addresses: the sensor that sent it,
// the optional command it is bound to, and the report id.
type V2Target struct {
	Sensor    *sensor.Sensor
	CommandID string // "" for the unsolicited form
	ReportID  string
	UserAgent string
	// LeaseEpoch is the lease epoch the sensor states it holds CommandID
	// under (X-OpenCTEM-Lease-Epoch); nil when not sent. A shared sensor
	// must send it (OpenSharedCommand); an organization sensor's, when sent,
	// must be current (OpenCommand).
	LeaseEpoch *int
	// EpochPromised: the request names protov2.FeatureResultsLeaseEpoch,
	// so a command-bound request without LeaseEpoch is refused.
	EpochPromised bool
	// LateCommand and LateLeaseEpoch are the command and lease epoch an
	// unbound report states it was made for (protov2.HeaderLateCommand,
	// HeaderLateLeaseEpoch): provenance, never a binding (v2_late.go).
	// LateCommand is "" when not sent.
	LateCommand    string
	LateLeaseEpoch *int
}

// Problem returns a *V2ReportError for a problem type.
func problem(t protov2.ProblemType) *V2ReportError { return &V2ReportError{Problem: t} }

// PutResult is the outcome of a PUT.
type PutResult struct {
	Status protov2.Status
	// Created is false for an identical replay (200); true when the segment
	// was stored now, or a failed report was re-queued (202).
	Created bool
}

// openCommand returns the command a bound request names, when it is assigned
// to this sensor and still open (RFC-023 C-8): claimed and not finished, or
// finished less than CommandGraceAfterFinish ago. Anything else is
// command-not-found, so a sensor learns nothing about other commands.
func (v *V2Receiver) openCommand(ctx context.Context, tenantID shared.ID, t V2Target) (*command.Command, error) {
	if t.CommandID == "" {
		return nil, nil
	}
	if t.Sensor == nil || t.Sensor.TenantID == nil || *t.Sensor.TenantID != tenantID {
		return nil, problem(protov2.ProblemCommandNotFound)
	}
	// A sensor that promised the epoch and sent none cannot say which run
	// its results belong to: binding them to the command's current run
	// could file a late report of a run taken back under the next one.
	if t.EpochPromised && t.LeaseEpoch == nil {
		return nil, problem(protov2.ProblemCommandNotFound)
	}
	cmd, err := OpenCommand(ctx, v.commands, t.Sensor, t.CommandID, t.LeaseEpoch, v.now())
	if err != nil {
		return nil, problem(protov2.ProblemCommandNotFound)
	}
	return cmd, nil
}

// commandTool is the tool a command asks for (payload "scanner", else
// "preferred_tool"; the same keys the zone claim predicate reads), or "".
func commandTool(cmd *command.Command) string {
	if cmd == nil {
		return ""
	}
	return command.PayloadTool(cmd.Payload)
}

func sameCommand(rep *ingestreport.Report, cmd *command.Command) bool {
	switch {
	case rep.CommandID == nil && cmd == nil:
		return true
	case rep.CommandID != nil && cmd != nil:
		return *rep.CommandID == cmd.ID
	default:
		return false
	}
}

// tenantOf is the tenant an organization sensor reports for: always its
// own. A shared sensor (no tenant) is refused here: it reports only through
// a command it holds (bind), never on a route that names no command.
func tenantOf(s *sensor.Sensor) (shared.ID, error) {
	if s == nil || s.IsShared() || s.TenantID == nil || s.TenantID.IsZero() {
		return shared.ID{}, problem(protov2.ProblemScopeDenied)
	}
	return *s.TenantID, nil
}

// bind is the tenant and command a write (PUT or commit) is accepted for.
//
// An organization sensor writes into its own tenant, for a command of that
// tenant it holds (openCommand) or none (the unsolicited form, governed by
// the tenant's result policy). An unsolicited write that names a superseded
// lease this sensor held is a late report (late, v2_late.go): no command,
// provenance only.
//
// A shared sensor (docs/rfcs/RFC-100-shared-sensors.md §8, RFC-040 §11.2)
// has no tenant: it may write only the results of a shared job it holds
// under the lease epoch it states, and they go into the COMMAND's tenant,
// read from the stored command. Unsolicited results are refused
// (scope-denied): a shared sensor never pushes.
func (v *V2Receiver) bind(ctx context.Context, t V2Target) (shared.ID, *command.Command, *lateRun, error) {
	if t.Sensor == nil || !t.Sensor.IsShared() {
		tenantID, err := tenantOf(t.Sensor)
		if err != nil {
			return shared.ID{}, nil, nil, err
		}
		// A late report of a run the platform handed out again is applied
		// as observations when this sensor held it, refused otherwise
		// (v2_late.go); any other late report goes on unsolicited.
		late, err := v.checkLate(ctx, tenantID, t)
		if err != nil {
			return shared.ID{}, nil, nil, err
		}
		// A paused sensor is heard only for work it already had. What it did
		// on its own waits for the pause to end: the refusal is retryable, so
		// the sensor keeps the report.
		if t.CommandID == "" && late == nil && t.Sensor.IsPaused(v.now()) && !v.ranLast(ctx, tenantID, t) {
			return shared.ID{}, nil, nil, problem(protov2.ProblemUnavailable)
		}
		cmd, err := v.openCommand(ctx, tenantID, t)
		return tenantID, cmd, late, err
	}
	if t.CommandID == "" {
		return shared.ID{}, nil, nil, problem(protov2.ProblemScopeDenied)
	}
	reader, ok := v.commands.(SharedCommandReader)
	if !ok {
		return shared.ID{}, nil, nil, problem(protov2.ProblemScopeDenied)
	}
	cmd, err := OpenSharedCommand(ctx, reader, t.Sensor, t.CommandID, t.LeaseEpoch, v.now())
	if err != nil {
		return shared.ID{}, nil, nil, problem(protov2.ProblemCommandNotFound)
	}
	return cmd.TenantID, cmd, nil, nil
}

// Put stores one segment. seq is the segment number; whole is true for the
// single-request form (PUT /results/{id}), which is segment 0 plus an
// implicit commit.
//
//nolint:cyclop,gocognit,funlen // the RFC-026 §3.3 decision sequence, one check per step
func (v *V2Receiver) Put(ctx context.Context, t V2Target, seq int, whole bool, body V2Body) (*PutResult, error) {
	tenantID, cmd, late, err := v.bind(ctx, t)
	if err != nil {
		return nil, err
	}
	now := v.now()

	rep, err := v.reports.Get(ctx, tenantID, t.Sensor.ID, t.ReportID)
	switch {
	case errors.Is(err, ingestreport.ErrNotFound):
		rep = nil
	case err != nil:
		return nil, err
	}

	if rep != nil {
		if !sameCommand(rep, cmd) || !sameLate(rep, late) {
			return nil, problem(protov2.ProblemBindingMismatch)
		}
		// Replay or conflict on a segment the server already holds.
		existing, err := v.jobs.GetV2Segment(ctx, rep.ID, seq)
		switch {
		case err == nil:
			return v.replay(ctx, rep, existing, body, now)
		case !errors.Is(err, shared.ErrNotFound):
			return nil, err
		}
		if whole || rep.ImplicitCommit {
			// A whole report is exactly one segment; a second, different
			// one under the same id is a conflict, not a new segment.
			return nil, problem(protov2.ProblemReportConflict)
		}
		if rep.Committed() {
			return nil, problem(protov2.ProblemReportCommitted)
		}
		if rep.Expired(now) {
			return nil, problem(protov2.ProblemReportExpired)
		}
	}

	report, err := ParseV2Report(body.Decoded, v.limits)
	if err != nil {
		var verr *V2ReportError
		if errors.As(err, &verr) && verr.Cause != nil {
			v.logger.Info("v2: segment refused by CTIS 2.0 validation",
				"sensor_id", t.Sensor.ID.String(), "error", logger.SanitizeError(verr.Cause))
		}
		return nil, err
	}
	// Canonical before the checks and the header digest, so every segment
	// of a report, and ingest_reports.tool_name, carry one name.
	report.Tool.Name = tooldom.CanonicalName(report.Tool.Name)
	// The sensor's effective tools: what it reports installed (none before
	// its first report).
	if !SensorDeclaresTool(t.Sensor.EffectiveTools(), report.Tool.Name) {
		return nil, problem(protov2.ProblemToolNotPermitted)
	}
	if ct := commandTool(cmd); ct != "" && !tooldom.SameTool(ct, report.Tool.Name) {
		return nil, problem(protov2.ProblemToolNotPermitted)
	}
	// A late report keeps only the tool of the run it was made for.
	if late != nil {
		if ct := commandTool(late.cmd); ct != "" && !tooldom.SameTool(ct, report.Tool.Name) {
			return nil, problem(protov2.ProblemToolNotPermitted)
		}
	}
	header, headerDigest, err := V2HeaderOf(report)
	if err != nil {
		return nil, err
	}
	if rep != nil && rep.HeaderDigest != headerDigest {
		return nil, problem(protov2.ProblemSegmentHeaderMismatch)
	}

	if v.sealer == nil {
		v.logger.Error("v2: no segment sealer configured; refusing the segment")
		return nil, problem(protov2.ProblemUnavailable)
	}

	if err := v.admit(ctx, tenantID, rep != nil, int64(len(body.Decoded)), now); err != nil {
		return nil, err
	}

	if rep == nil {
		if rep, err = v.createReport(ctx, t, tenantID, cmd, late, whole, header, headerDigest, report.Tool.Name, now); err != nil {
			return nil, err
		}
	}

	ok, err := v.reports.ReserveSegment(ctx, rep.ID, len(report.Assets), len(report.Findings),
		v.limits.MaxAssetsPerReport, v.limits.MaxFindingsPerReport, now.Add(v.uncommittedTTL()))
	if err != nil {
		return nil, err
	}
	if !ok {
		// Refused for size, or the report closed since the read above
		// (committed, expired or failed): the answer differs.
		cur, gerr := v.reports.GetByID(ctx, rep.ID)
		switch {
		case gerr != nil:
			return nil, gerr
		case cur.Committed():
			return nil, problem(protov2.ProblemReportCommitted)
		case cur.State != protov2.StateReceiving:
			if cur.State == protov2.StateExpired || cur.Expired(now) {
				return nil, problem(protov2.ProblemReportExpired)
			}
			return nil, problem(protov2.ProblemReportCommitted)
		}
		return nil, &V2ReportError{Problem: protov2.ProblemReportTooLarge}
	}

	s := seq
	job := ingestjob.NewV2Job(tenantID, &t.Sensor.ID, t.ReportID, ingestjob.V2Segment{
		ReportRef: rep.ID, Seq: &s, ContentDigest: body.Digest, MediaType: protov2.MediaTypeCTIS,
	}, body.Decoded)
	if err := sealSegment(v.sealer, job); err != nil {
		return nil, errors.Join(fmt.Errorf("v2: seal segment: %w", err),
			v.releaseSegment(ctx, rep.ID, len(report.Assets), len(report.Findings)))
	}
	stored, created, err := v.jobs.EnqueueV2(ctx, job)
	if err != nil {
		return nil, errors.Join(err, v.releaseSegment(ctx, rep.ID, len(report.Assets), len(report.Findings)))
	}
	if !created {
		// A concurrent request stored this segment first.
		if relErr := v.releaseSegment(ctx, rep.ID, len(report.Assets), len(report.Findings)); relErr != nil {
			v.logger.Error("v2: release duplicate segment", "report_id", rep.ID.String(), "error", logger.SanitizeError(relErr))
		}
		return v.replay(ctx, rep, stored, body, now)
	}

	if whole {
		// One segment is the whole report: complete by construction.
		sum := sha256.Sum256(body.Decoded)
		facts := ingestreport.CommitFacts{SegmentCount: 1, Implicit: true, Integrity: protov2.IntegritySingle,
			ContentSHA256: protov2.ReportRoot([][]byte{sum[:]})}
		if err := v.commit(ctx, rep, facts, now); err != nil {
			return nil, err
		}
	}
	st, err := v.status(ctx, rep.ID, now)
	if err != nil {
		return nil, err
	}
	return &PutResult{Status: st, Created: true}, nil
}

// createReport creates the report a first segment names. A concurrent
// request that created it first wins; this request then continues on that
// row when its header and binding agree.
func (v *V2Receiver) createReport(ctx context.Context, t V2Target, tenantID shared.ID, cmd *command.Command, late *lateRun,
	whole bool, header []byte, headerDigest, toolName string, now time.Time,
) (*ingestreport.Report, error) {
	if !whole {
		n, err := v.reports.CountOpen(ctx, t.Sensor.ID, now)
		if err != nil {
			return nil, err
		}
		if n >= v.limits.MaxOpenReportsPerSensor {
			return nil, problem(protov2.ProblemTooManyOpenReport)
		}
	}
	rep := &ingestreport.Report{
		ID: shared.NewID(), TenantID: tenantID, SensorID: t.Sensor.ID, ReportID: t.ReportID,
		State: protov2.StateReceiving, MediaType: protov2.MediaTypeCTIS, SensorType: string(t.Sensor.Type),
		UserAgent: truncateString(sanitizeIngestLogField(t.UserAgent), 256), HeaderDigest: headerDigest, Header: header,
		ToolName: toolName, ImplicitCommit: whole,
		ExpiresAt: now.Add(v.uncommittedTTL()), ReceivedAt: now,
	}
	if cmd != nil {
		rep.CommandID = &cmd.ID
		rep.ScanZoneID = cmd.ScanZoneID
		// The run the report belongs to: the worker re-checks it.
		epoch := cmd.LeaseEpoch
		rep.CommandLeaseEpoch = &epoch
	}
	if late != nil {
		// Provenance only: the report stays unbound (no CommandID).
		id, epoch := late.cmd.ID, late.epoch
		rep.LateCommandID, rep.LateLeaseEpoch = &id, &epoch
		rep.ScanZoneID = late.cmd.ScanZoneID
	}
	err := v.reports.Create(ctx, rep)
	if err == nil {
		return rep, nil
	}
	if !errors.Is(err, ingestreport.ErrExists) {
		return nil, err
	}
	existing, err := v.reports.Get(ctx, tenantID, t.Sensor.ID, t.ReportID)
	if err != nil {
		return nil, err
	}
	if existing.HeaderDigest != headerDigest {
		return nil, problem(protov2.ProblemSegmentHeaderMismatch)
	}
	if !sameCommand(existing, cmd) || !sameLate(existing, late) {
		return nil, problem(protov2.ProblemBindingMismatch)
	}
	return existing, nil
}

// replay answers a PUT for a segment the server already holds: the same
// digest is an idempotent replay (and re-queues a failed report), a
// different digest is a conflict.
func (v *V2Receiver) replay(ctx context.Context, rep *ingestreport.Report, existing *ingestjob.Job, body V2Body, now time.Time) (*PutResult, error) {
	if existing.V2() == nil || existing.V2().ContentDigest != body.Digest {
		return nil, problem(protov2.ProblemReportConflict)
	}
	created := false
	if rep.State == protov2.StateFailed {
		// A reopen puts jobs back on the queue: admit it as a continuation
		// like any other segment, so replay cannot skip the tenant ceiling.
		if err := v.admit(ctx, rep.TenantID, true, 0, now); err != nil {
			return nil, err
		}
		queued, err := v.reports.RunAgain(ctx, ingestreport.FailedReport{ID: rep.ID, TenantID: rep.TenantID}, ingestreport.Attempt{Now: now, ExpiresAt: now.Add(v.uncommittedTTL())})
		if err != nil {
			return nil, err
		}
		if !queued {
			// Another request queued it, or a job of it still runs: that
			// job must end first, so the sensor tries again.
			cur, err := v.reports.GetByID(ctx, rep.ID)
			if err != nil {
				return nil, err
			}
			if cur.State == protov2.StateFailed {
				return nil, problem(protov2.ProblemUnavailable)
			}
		}
		created = true
	}
	st, err := v.status(ctx, rep.ID, now)
	if err != nil {
		return nil, err
	}
	return &PutResult{Status: st, Created: created}, nil
}

// Commit closes a segmented report (POST .../commit). An identical repeated
// commit is a replay (created=false).
func (v *V2Receiver) Commit(ctx context.Context, t V2Target, req protov2.CommitRequest) (*PutResult, error) {
	tenantID, cmd, late, err := v.bind(ctx, t)
	if err != nil {
		return nil, err
	}
	if req.SegmentCount < 1 || req.SegmentCount > v.limits.MaxSegmentsPerReport || len(req.SegmentDigests) != req.SegmentCount {
		return nil, problem(protov2.ProblemInvalidRequest)
	}
	want := make([]string, len(req.SegmentDigests))
	for i, d := range req.SegmentDigests {
		c, ok := protov2.CanonicalSHA256(d)
		if !ok {
			return nil, problem(protov2.ProblemInvalidRequest)
		}
		want[i] = c
	}

	now := v.now()
	rep, err := v.reports.Get(ctx, tenantID, t.Sensor.ID, t.ReportID)
	if errors.Is(err, ingestreport.ErrNotFound) {
		return nil, problem(protov2.ProblemReportNotFound)
	}
	if err != nil {
		return nil, err
	}
	if !sameCommand(rep, cmd) || !sameLate(rep, late) {
		return nil, problem(protov2.ProblemBindingMismatch)
	}

	stored, err := v.jobs.V2SegmentDigests(ctx, rep.ID)
	if err != nil {
		return nil, err
	}
	matches := len(stored) == req.SegmentCount
	for i := 0; matches && i < req.SegmentCount; i++ {
		if stored[i] != want[i] {
			matches = false
		}
	}

	if rep.Committed() {
		if rep.ImplicitCommit || !matches || rep.SegmentCount == nil || *rep.SegmentCount != req.SegmentCount {
			return nil, problem(protov2.ProblemReportCommitted)
		}
		st, err := v.status(ctx, rep.ID, now)
		if err != nil {
			return nil, err
		}
		return &PutResult{Status: st, Created: false}, nil
	}
	if rep.Expired(now) {
		return nil, problem(protov2.ProblemReportExpired)
	}
	if !matches {
		return nil, problem(protov2.ProblemSegmentSetMismatch)
	}
	contents, err := v.jobs.V2SegmentContents(ctx, rep.ID)
	if err != nil {
		return nil, err
	}
	facts, err := v.commitFacts(rep, req, contents)
	if err != nil {
		return nil, err
	}
	if err := v.commit(ctx, rep, facts, now); err != nil {
		return nil, err
	}
	st, err := v.status(ctx, rep.ID, now)
	if err != nil {
		return nil, err
	}
	return &PutResult{Status: st, Created: true}, nil
}

func (v *V2Receiver) commit(ctx context.Context, rep *ingestreport.Report, facts ingestreport.CommitFacts, now time.Time) error {
	ok, err := v.reports.Commit(ctx, rep.ID, facts, now)
	if err != nil {
		return err
	}
	if !ok {
		// Closed by another request, or a segment arrived after the set was
		// verified (the commit refuses a count that moved): only the first
		// is "committed"; the second is retryable against the fresh set.
		cur, gerr := v.reports.GetByID(ctx, rep.ID)
		if gerr != nil {
			return gerr
		}
		if cur.Committed() || cur.State != protov2.StateReceiving {
			return problem(protov2.ProblemReportCommitted)
		}
		return problem(protov2.ProblemUnavailable)
	}
	job := ingestjob.NewV2Job(rep.TenantID, &rep.SensorID, rep.ReportID, ingestjob.V2Segment{ReportRef: rep.ID}, nil)
	if _, _, err := v.jobs.EnqueueV2(ctx, job); err != nil {
		return fmt.Errorf("enqueue v2 commit: %w", err)
	}
	return nil
}

// continuationFactor is how far past the tenant's queue limit a segment of a
// report that was already admitted may still be accepted. Admission is per
// report: refusing segment 7 of a report whose segment 0 was accepted leaves
// a report that expires and never counts, so a started report is let finish
// up to this hard ceiling, which keeps the worst case bounded (open reports
// per sensor are capped as well).
const continuationFactor = 2

// admit is the queue back-pressure for one segment. A new report is refused
// at the tenant's limit, a continuation of an open report at the ceiling
// (continuationFactor). Fail closed: a depth that cannot be read refuses the
// segment (503, the sensor retries after the advised delay), it never waves
// it in. A refusal carries a Retry-After from the tenant's recent drain.
func (v *V2Receiver) admit(ctx context.Context, tenantID shared.ID, continuation bool, incoming int64, now time.Time) error {
	if v.maxPending <= 0 && v.maxQueuedBytes <= 0 {
		return nil
	}
	limit, byteLimit := v.maxPending, v.maxQueuedBytes
	if continuation {
		limit *= continuationFactor
		byteLimit *= continuationFactor
	}
	err := ingestqueue.Admit(ctx, v.queue, tenantID, limit, now)
	if err == nil {
		var queued ingestqueue.BytesReader
		if q, ok := v.queue.(ingestqueue.BytesReader); ok {
			queued = q
		}
		err = ingestqueue.AdmitBytes(ctx, v.queue, queued, tenantID, incoming, byteLimit, now)
	}
	if err == nil {
		return nil
	}
	var full *ingestqueue.ErrQueueFull
	if errors.As(err, &full) {
		return &V2ReportError{Problem: protov2.ProblemQueueFull, RetryAfter: full.RetryAfter}
	}
	cause := ingestqueue.Cause(err)
	if cause == nil {
		cause = err
	}
	v.logger.Warn("v2 ingest: queue depth unreadable; segment refused", "error", cause)
	return problem(protov2.ProblemUnavailable)
}

// Status returns the status resource of a report the sensor owns.
func (v *V2Receiver) Status(ctx context.Context, t V2Target) (protov2.Status, error) {
	tenantID, err := tenantOf(t.Sensor)
	if err != nil {
		return protov2.Status{}, err
	}
	rep, err := v.reports.Get(ctx, tenantID, t.Sensor.ID, t.ReportID)
	if errors.Is(err, ingestreport.ErrNotFound) {
		return protov2.Status{}, problem(protov2.ProblemReportNotFound)
	}
	if err != nil {
		return protov2.Status{}, err
	}
	st := rep.Status(v.now())
	if !rep.Committed() && st.State == protov2.StateReceiving {
		// The held segments, so a sensor resuming the upload sends only
		// the missing ones.
		digests, err := v.jobs.V2SegmentDigests(ctx, rep.ID)
		if err != nil {
			return protov2.Status{}, err
		}
		st.Segments.Held = make([]int, 0, len(digests))
		for seq := range digests {
			st.Segments.Held = append(st.Segments.Held, seq)
		}
		slices.Sort(st.Segments.Held)
	}
	return st, nil
}

// Abandon gives up an uncommitted segmented report (DELETE). Its upserts
// stay; it never auto-resolves.
func (v *V2Receiver) Abandon(ctx context.Context, t V2Target) error {
	tenantID, err := tenantOf(t.Sensor)
	if err != nil {
		return err
	}
	rep, err := v.reports.Get(ctx, tenantID, t.Sensor.ID, t.ReportID)
	if errors.Is(err, ingestreport.ErrNotFound) {
		return problem(protov2.ProblemReportNotFound)
	}
	if err != nil {
		return err
	}
	if rep.Committed() {
		return problem(protov2.ProblemReportCommitted)
	}
	if rep.Expired(v.now()) {
		return nil // already gone the same way
	}
	if _, err := v.reports.Abandon(ctx, rep.ID); err != nil {
		return err
	}
	return nil
}

func (v *V2Receiver) status(ctx context.Context, id shared.ID, now time.Time) (protov2.Status, error) {
	rep, err := v.reports.GetByID(ctx, id)
	if err != nil {
		return protov2.Status{}, err
	}
	return rep.Status(now), nil
}

func (v *V2Receiver) uncommittedTTL() time.Duration {
	if v.limits.UncommittedTTLSeconds > 0 {
		return time.Duration(v.limits.UncommittedTTLSeconds) * time.Second
	}
	return protov2.DefaultUncommittedTTL
}

// releaseSegment gives back the report's segment reservation after the segment
// was not stored; a failure is returned so the caller reports it.
func (v *V2Receiver) releaseSegment(ctx context.Context, reportID shared.ID, assets, findings int) error {
	if err := v.reports.ReleaseSegment(ctx, reportID, assets, findings); err != nil {
		return fmt.Errorf("v2: release segment: %w", err)
	}
	return nil
}
