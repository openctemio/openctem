package ingest

// The audit entries of report intake (docs/specs/intake-audit-entries.md).
// A person's decision writes its entry in the transaction of the change. All
// other entries are durable jobs: queued in the transaction of the change
// where there is one, else around the intake (beginIntake, endIntake), so a
// report never waits for its organization's audit chain and every intake has
// its entry.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/dberr"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AuditQueue keeps audit entries until they are written
// (postgres.DurableJobRepository).
type AuditQueue interface {
	// Enqueue queues jobs, due after delay.
	Enqueue(ctx context.Context, delay time.Duration, jobs ...durablejob.Job) error
	// EnqueueInstead queues jobs, due now, and takes back the pending job
	// with instead's subject, in one transaction.
	EnqueueInstead(ctx context.Context, instead durablejob.Job, jobs ...durablejob.Job) error
}

// Variables so a test can change them.
var (
	// noEndAfter is how long an intake may run before the entry that no end
	// was recorded is written.
	noEndAfter = durablejob.MaxDelay
	// auditQueueTimeout caps one try to queue entries.
	auditQueueTimeout = 5 * time.Second
	// auditQueueKeepTrying is how long the entries of a stored report are
	// tried beside the intake when the first try failed.
	auditQueueKeepTrying = 30 * time.Minute
)

// SetAuditQueue wires the queue of audit entries. It needs the audit service
// (SetAuditService), which attributes the entries.
func (s *Service) SetAuditQueue(q AuditQueue) {
	s.auditQueue = q
	s.findingProcessor.closing = s.withClosingEntry
}

func (s *Service) queuesAudit() bool { return s.auditQueue != nil && s.auditSvc != nil }

// auditEntryNamespace derives the ids of an intake's entries.
var auditEntryNamespace = uuid.MustParse("6f0f6f0c-7c51-5a37-9a3f-2f9c1f6f4b1e")

type queueJobKey struct{}

// queueJob is the job of the ingest queue an intake runs in. A job that runs
// again meets its reports in the same order.
type queueJob struct {
	id      string
	intakes atomic.Int64
}

// WithQueueJob names the intakes run under ctx by the queue job. The id is the
// server's own; nothing a sender chose may take its place.
func WithQueueJob(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, queueJobKey{}, &queueJob{id: id})
}

type intakeNameKey struct{}

// withIntakeName names an intake: its queue job and its place in it, the same
// after an interruption. Ingest calls it before anything can fail, so a report
// that is refused keeps its place. Outside a queue job nothing runs again: the
// name is new.
func withIntakeName(ctx context.Context) context.Context {
	name := "once:" + shared.NewID().String()
	if j, _ := ctx.Value(queueJobKey{}).(*queueJob); j != nil {
		name = "job:" + j.id + "|" + strconv.FormatInt(j.intakes.Add(1), 10)
	}
	return context.WithValue(ctx, intakeNameKey{}, name)
}

type intakeKey struct{}

// intake collects the entries of a running intake.
type intake struct {
	name   string
	report string // the report id; new on every run when the sender gave none
	tenant shared.ID
	noEnd  durablejob.Job
	mu     sync.Mutex
	jobs   []durablejob.Job
	seen   map[string]int
	ended  bool
}

// entryID is the id of the intake's n-th entry with this action and result:
// a run after an interruption gives its entries the same ids.
func (in *intake) entryID(what string) shared.ID {
	return shared.IDFromUUID(uuid.NewSHA1(auditEntryNamespace, []byte(in.tenant.String()+"|"+in.name+"|"+what)))
}

// entryJob is the durable job of one entry. A zero id gets a new one.
func (s *Service) entryJob(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent, id shared.ID) (durablejob.Job, error) {
	entry, err := s.auditSvc.BuildEntry(ctx, actx, event)
	if err != nil {
		return durablejob.Job{}, err
	}
	if entry.TenantID() == nil {
		return durablejob.Job{}, fmt.Errorf("%w: an intake entry needs an organization", shared.ErrValidation)
	}
	if !id.IsZero() {
		entry.WithID(id)
	}
	payload, err := audit.EncodeEntry(entry, actingLabel(ctx))
	if err != nil {
		return durablejob.Job{}, err
	}
	return durablejob.Job{Kind: durablejob.KindAuditEntry, TenantID: *entry.TenantID(), SubjectID: entry.ID(), Payload: payload}, nil
}

// actingLabel is the label of the agent or API key ctx acts for; nil for a
// person, a sensor and the platform.
func actingLabel(ctx context.Context) *vialabel.Label {
	if l, ok := vialabel.From(ctx); ok {
		return &l
	}
	if p, ok := aianalysis.ProvenanceFrom(ctx); ok {
		l := vialabel.AIAgent(p.TenantID, nil, p.AIAgentID, p.AIAgentName)
		return &l
	}
	return nil
}

// beginIntake queues, before the intake stores anything, the entry that no end
// was recorded; endIntake takes it back. An error means that nothing was stored
// and the report must run again.
func (s *Service) beginIntake(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, report *ctis.Report, reportID string) (context.Context, error) {
	if !s.queuesAudit() {
		return ctx, nil
	}
	name, _ := ctx.Value(intakeNameKey{}).(string)
	in := &intake{name: name, report: reportID, tenant: tenantID, seen: map[string]int{}}
	tool := UnknownValue
	if report.Tool != nil && report.Tool.Name != "" {
		tool = report.Tool.Name
	}
	job, err := s.entryJob(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, auditapp.AuditEvent{
		Action: audit.ActionIngestFailed, ResourceType: audit.ResourceTypeIngest, ResourceID: reportID, ResourceName: tool,
		Result:  audit.ResultFailure,
		Message: "No end of this intake was recorded within an hour of its start; part or all of the report may be stored",
		Metadata: map[string]any{
			"sensor_id": agt.ID.String(), "sensor_name": agt.Name, "report_id": reportID, "end_recorded": false,
			"assets_received": len(report.Assets), "findings_received": len(report.Findings),
		},
	}, in.entryID("no-end"))
	if err == nil {
		qctx, cancel := context.WithTimeout(ctx, auditQueueTimeout)
		err = s.auditQueue.Enqueue(qctx, noEndAfter, job)
		cancel()
	}
	if err != nil {
		if dberr.IsTransient(err) {
			s.logger.Warn("the intake's audit entry could not be queued; the report is retried",
				"report_id", logger.SanitizeValue(reportID), "error", logger.SanitizeError(err))
			return ctx, retryLater("audit", err)
		}
		s.logger.Error("the intake's audit entry could not be queued; the intake goes on",
			"report_id", logger.SanitizeValue(reportID), "error", logger.SanitizeError(err))
	}
	in.noEnd = job
	return context.WithValue(ctx, intakeKey{}, in), nil
}

// endIntake queues the entries of an intake that ended in place of the one that
// no end was recorded. The report is stored: a failure never fails it.
func (s *Service) endIntake(ctx context.Context) {
	in, _ := ctx.Value(intakeKey{}).(*intake)
	if in == nil {
		return
	}
	in.mu.Lock()
	jobs := in.jobs
	in.ended, in.jobs = true, nil
	in.mu.Unlock()
	s.queueUntilStored(ctx, func(ctx context.Context) error {
		if in.noEnd.SubjectID.IsZero() {
			return s.auditQueue.Enqueue(ctx, 0, jobs...)
		}
		return s.auditQueue.EnqueueInstead(ctx, in.noEnd, jobs...)
	})
}

// queueEntry queues an entry: with the end of the running intake, else now. It
// reports false when entries are not queued (the caller writes it).
func (s *Service) queueEntry(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) bool {
	if !s.queuesAudit() {
		return false
	}
	in, _ := ctx.Value(intakeKey{}).(*intake)
	if in != nil {
		in.mu.Lock()
		defer in.mu.Unlock()
		if !in.ended && in.tenant.String() == actx.TenantID {
			resource := event.ResourceID
			if resource == in.report {
				resource = "report"
			}
			what := string(event.Action) + "|" + string(event.Result) + "|" + resource
			in.seen[what]++
			job, err := s.entryJob(ctx, actx, event, in.entryID(what+"|"+strconv.Itoa(in.seen[what])))
			if err != nil {
				s.logger.Error("audit entry could not be built", "action", event.Action.String(), "error", err)
				return true
			}
			in.jobs = append(in.jobs, job)
			return true
		}
	}
	job, err := s.entryJob(ctx, actx, event, shared.ID{})
	if err != nil {
		s.logger.Error("audit entry could not be built", "action", event.Action.String(), "error", err)
		return true
	}
	s.queueUntilStored(ctx, func(ctx context.Context) error { return s.auditQueue.Enqueue(ctx, 0, job) })
	return true
}

// queueUntilStored runs queue now and, when the database does not answer,
// again beside the caller until it does.
func (s *Service) queueUntilStored(ctx context.Context, queue func(context.Context) error) {
	try := func(parent context.Context) error {
		qctx, cancel := context.WithTimeout(parent, auditQueueTimeout)
		defer cancel()
		return queue(qctx)
	}
	base := context.WithoutCancel(ctx)
	err := try(base)
	if err == nil {
		return
	}
	if !dberr.IsTransient(err) {
		s.logger.Error("audit entries could not be queued", "error", logger.SanitizeError(err))
		return
	}
	s.logger.Warn("audit entries could not be queued yet; trying again", "error", logger.SanitizeError(err))
	s.backgroundUntilStop("ingest:audit-entries", auditQueueKeepTrying, func(stop context.Context) {
		for wait := time.Second; ; wait = min(2*wait, 30*time.Second) {
			timer := time.NewTimer(wait)
			select {
			case <-stop.Done():
				timer.Stop()
				if err := try(base); err != nil {
					s.logger.Error("audit entries could not be queued", "error", logger.SanitizeError(err))
				}
				return
			case <-timer.C:
			}
			err := try(base)
			if err == nil {
				return
			}
			if !dberr.IsTransient(err) {
				s.logger.Error("audit entries could not be queued", "error", logger.SanitizeError(err))
				return
			}
		}
	})
}

// withEntry asks the repository write ctx is passed to to queue the entry in
// its transaction. It reports false when entries are not queued.
func (s *Service) withEntry(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) (context.Context, bool) {
	if !s.queuesAudit() {
		return ctx, false
	}
	job, err := s.entryJob(ctx, actx, event, shared.ID{})
	if err != nil {
		s.logger.Error("audit entry could not be built", "action", event.Action.String(), "error", err)
		return ctx, false
	}
	return durablejob.WithEnqueue(ctx, job), true
}

// withClosingEntry asks the status write of findings ctx is passed to to queue
// the entry build makes of the ids it closed, in its transaction. It reports
// false when entries are not queued.
func (s *Service) withClosingEntry(ctx context.Context, tenantID shared.ID, build func(closed []shared.ID) auditapp.AuditEvent) (context.Context, bool) {
	if !s.queuesAudit() {
		return ctx, false
	}
	return durablejob.WithEnqueueMoved(ctx, func(closed []shared.ID) ([]durablejob.Job, error) {
		job, err := s.entryJob(ctx, auditapp.AuditContext{TenantID: tenantID.String()}, build(closed), shared.ID{})
		if err != nil {
			return nil, err
		}
		return []durablejob.Job{job}, nil
	}), true
}

type closingResourceKey struct{}

// withClosingResource names what the entries of findings closed by a report are
// about.
func withClosingResource(ctx context.Context, resource string) context.Context {
	return context.WithValue(ctx, closingResourceKey{}, resource)
}

func closingResourceOf(ctx context.Context) string {
	r, _ := ctx.Value(closingResourceKey{}).(string)
	return r
}

// closingResource is the command a report answers, else the report.
func closingResource(b Binding, reportID string) string {
	if b.CommandID != nil {
		return b.CommandID.String()
	}
	return reportID
}

// closingContext is ctx for a write that closes findings, with the entry it
// queues.
func (p *FindingProcessor) closingContext(ctx context.Context, tenantID shared.ID, build func([]shared.ID) auditapp.AuditEvent) (context.Context, bool) {
	if p.closing == nil {
		return ctx, false
	}
	return p.closing(ctx, tenantID, build)
}

// auditedIDs are the finding ids an entry lists, at most maxAuditedFindingIDs.
func auditedIDs(ids []shared.ID) []string {
	out := make([]string, 0, min(len(ids), maxAuditedFindingIDs))
	for _, id := range ids[:min(len(ids), maxAuditedFindingIDs)] {
		out = append(out, id.String())
	}
	return out
}

// decisionEntry is the entry of a person's decision, for the transaction of the
// change; nil when no audit service is wired.
func (s *Service) decisionEntry(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) (*audit.AuditLog, error) {
	if s.auditSvc == nil {
		return nil, nil //nolint:nilnil // no audit wired
	}
	entry, err := s.auditSvc.BuildEntry(ctx, actx, event)
	if err != nil {
		return nil, err
	}
	if err := entry.Fit(); err != nil {
		return nil, err
	}
	return entry, nil
}

// queueDropped queues the entry of a queued report that is dropped, before
// anything says so: an error means the job must run again.
func (s *Service) queueDropped(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent, reason string) error {
	id := shared.ID{}
	if j, _ := ctx.Value(queueJobKey{}).(*queueJob); j != nil {
		tenant, _ := shared.IDFromString(actx.TenantID)
		id = (&intake{name: "job:" + j.id, tenant: tenant}).entryID("dropped|" + strings.TrimSpace(reason))
	}
	job, err := s.entryJob(ctx, actx, event, id)
	if err != nil {
		return err
	}
	qctx, cancel := context.WithTimeout(ctx, auditQueueTimeout)
	defer cancel()
	return s.auditQueue.Enqueue(qctx, 0, job)
}
