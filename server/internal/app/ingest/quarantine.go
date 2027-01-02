package ingest

// Unsolicited sensor results (docs/rfcs/RFC-040-platform-sensor-mutual-distrust.md
// §5.3, owner decision Q6 (a)): the gate every sensor report without a
// command passes, the quarantine it may land in, and the review of what is
// there.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// CodeResultsQuarantined is the error code of a report held for review.
const CodeResultsQuarantined = "RESULTS_QUARANTINED"

// CodeCommandNotFound is the error code of a report that names a command
// that is not assigned to the sensor, or not open.
const CodeCommandNotFound = "COMMAND_NOT_FOUND"

// CodeToolNotPermitted is the error code of a bound report whose tool is not
// the command's tool.
const CodeToolNotPermitted = "TOOL_NOT_PERMITTED"

// ErrCommandNotFound: the named command is not assigned to this sensor, or
// is not open. Deliberately the same for every case, so a sensor learns
// nothing about other sensors' commands.
var ErrCommandNotFound = shared.NewDomainError(CodeCommandNotFound,
	"no open command with this id is assigned to this sensor", shared.ErrNotFound)

// ErrToolNotPermitted: a bound report's tool is not the command's tool.
var ErrToolNotPermitted = shared.NewDomainError(CodeToolNotPermitted,
	"the report's tool is not the tool of the command it names", shared.ErrValidation)

// CodePushIngestNotGranted is the error code of a report without a command
// from a sensor whose grant does not allow push ingest (RFC-052 §5.3).
const CodePushIngestNotGranted = "PUSH_INGEST_NOT_GRANTED"

// ErrPushIngestNotGranted: the report names no command and the sensor's
// grant does not allow results without a job (allow_push_ingest is off).
// The report is refused, not quarantined.
var ErrPushIngestNotGranted = shared.NewDomainError(CodePushIngestNotGranted,
	"this sensor's grant does not allow results without a job (push ingest is off in its grant); "+
		"an administrator turns it on in the sensor's grant; the report was refused", shared.ErrForbidden)

// ErrPushIngestUntrusted: the grant allows results without a job but the
// sensor is not trusted, and push ingest is always off while it is New.
// Same code as ErrPushIngestNotGranted; the message names trust.
var ErrPushIngestUntrusted = shared.NewDomainError(CodePushIngestNotGranted,
	"this sensor's grant allows results without a job, but the sensor is not trusted; "+
		"an administrator must set its trust level to trusted; the report was refused", shared.ErrForbidden)

// Why a report without a command was refused (PushRefusalObserver).
const (
	PushRefusedGrant = "grant" // the grant has push ingest off
	PushRefusedTrust = "trust" // the grant allows it; the sensor is not trusted
)

// IsPushIngestRefused reports whether err is either push ingest refusal.
func IsPushIngestRefused(err error) bool {
	return errors.Is(err, ErrPushIngestNotGranted) || errors.Is(err, ErrPushIngestUntrusted)
}

// GrantReader reads a sensor's grant (RFC-052 §5).
type GrantReader interface {
	Get(ctx context.Context, tenantID, sensorID shared.ID) (*sensor.Grant, error)
}

// PushRefusalObserver is told about results without a job that a grant
// refused (timeline and audit). Satisfied by the sensor service.
type PushRefusalObserver interface {
	// reason is PushRefusedGrant or PushRefusedTrust.
	ObservePushRefusal(ctx context.Context, tenantID, sensorID shared.ID, route, reason string)
}

// SetGrants makes the unsolicited gate check the sensor's grant first:
// without push ingest in the effective grant, a report that names no
// command is refused before the role and the tenant policy are consulted.
func (s *Service) SetGrants(g GrantReader, o PushRefusalObserver) { s.grants, s.pushRefusals = g, o }

// QuarantinedError is returned for a report that was stored for review and
// not applied.
type QuarantinedError struct {
	ID shared.ID
}

func (e *QuarantinedError) Error() string {
	return "results quarantined: this sensor's role may not send results without a command assigned to it; " +
		"the report was stored for review and not applied"
}

// commandReader is the slice of the command repository result binding needs.
type commandReader interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*command.Command, error)
}

// SetCommandReader wires the command store used to bind reports to commands.
func (s *Service) SetCommandReader(r commandReader) { s.commands = r }

// SetResultQuarantine wires the policy and quarantine store. Without it every
// tenant behaves as in "warn" mode.
func (s *Service) SetResultQuarantine(repo sensorresult.Repository, limits sensorresult.Limits) {
	s.results = repo
	s.resultLimits = limits
}

// ResultPolicy returns the tenant's policy for unsolicited results. Without a
// store it is "warn", so nothing is ever quarantined where it cannot be kept.
func (s *Service) ResultPolicy(ctx context.Context, tenantID shared.ID) sensorresult.Policy {
	if s.results == nil {
		return sensorresult.Policy{TenantID: tenantID, Mode: sensorresult.ModeWarn}
	}
	p, err := s.results.GetPolicy(ctx, tenantID)
	if err != nil {
		// Fail toward the stricter behavior the tenant would get by default.
		s.logger.Warn("could not read the sensor result policy; using the default", "tenant_id", tenantID.String(), "error", err)
		return sensorresult.DefaultPolicy(tenantID)
	}
	return p
}

// unsolicitedMode is the mode an unsolicited report of agt gets in the
// tenant: the stored policy as saved, else warn for the tenant's own trusted
// sensor and quarantine for any other (sensorresult.Policy.ModeFor). Trust is
// read from the sensor's grant in this tenant; a shared sensor, a sensor of
// another tenant, a missing or unreadable grant, or no grant reader at all
// count as not trusted (fail toward quarantine).
func (s *Service) unsolicitedMode(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID) sensorresult.Mode {
	p := s.ResultPolicy(ctx, tenantID)
	if p.Stored || s.results == nil {
		return p.Mode
	}
	return p.ModeFor(s.trustedOwnSensor(ctx, agt, tenantID))
}

// trustedOwnSensor reports whether agt is one of the tenant's own sensors
// and its grant in the tenant is Trusted.
func (s *Service) trustedOwnSensor(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID) bool {
	if agt == nil || agt.ID.IsZero() || agt.IsShared() || agt.TenantID == nil || *agt.TenantID != tenantID || s.grants == nil {
		return false
	}
	g, err := s.grants.Get(ctx, tenantID, agt.ID)
	if err != nil || g == nil {
		return false
	}
	return g.TrustLevel == sensor.TrustTrusted
}

// OpenCommand returns the command a sensor's report names when it is assigned
// to that sensor and open: claimed and not finished, or finished less than
// protov2.CommandGraceAfterFinish ago (RFC-023 C-8). When the sensor states
// the lease epoch it holds the command under (leaseEpoch, the
// X-OpenCTEM-Lease-Epoch it was given at the claim), it must be the current
// one: results of a run the platform took back and handed out again (to
// this sensor or another) are refused. Anything else, including a command
// of another sensor, is ErrCommandNotFound.
//
// It is the organization sensor's check: the command is looked up in the
// sensor's own tenant, and a shared job (is_platform_job) is never one of an
// organization sensor's commands, whoever holds it. A shared sensor binds
// its reports with OpenSharedCommand.
func OpenCommand(ctx context.Context, commands commandReader, agt *sensor.Sensor, commandID string, leaseEpoch *int, now time.Time) (*command.Command, error) {
	if commands == nil || agt == nil || agt.TenantID == nil || agt.IsShared() {
		return nil, ErrCommandNotFound
	}
	id, err := shared.IDFromString(commandID)
	if err != nil {
		return nil, ErrCommandNotFound
	}
	tenantID := *agt.TenantID
	cmd, err := commands.GetByTenantAndID(ctx, tenantID, id)
	if err != nil || cmd == nil || cmd.TenantID != tenantID || cmd.IsPlatformJob || !heldOpen(cmd, agt.ID, now) ||
		(leaseEpoch != nil && *leaseEpoch != cmd.LeaseEpoch) {
		return nil, ErrCommandNotFound
	}
	return cmd, nil
}

// SharedCommandReader finds a shared job by its holder. The tenant is read
// from the command row, never supplied by the caller: a shared sensor has
// none (CommandRepository.GetHeldSharedJobForPlatform).
type SharedCommandReader interface {
	GetHeldSharedJobForPlatform(ctx context.Context, sensorID, commandID shared.ID) (*command.Command, error)
}

// OpenSharedCommand is OpenCommand for a shared sensor (scope instance,
// docs/rfcs/RFC-100-shared-sensors.md §8): the command must be a shared job
// (is_platform_job) that this sensor holds under the lease epoch it states
// (leaseEpoch, the X-OpenCTEM-Lease-Epoch it was given at the claim), and
// open or finished within the grace window. Its report is then written into
// the COMMAND's tenant (the returned command's TenantID); nothing the sensor
// sends names a tenant. A missing or old epoch, another sensor's job, a
// tenant job or an unknown id are all ErrCommandNotFound, so the sensor
// learns nothing about commands it does not hold.
func OpenSharedCommand(ctx context.Context, commands SharedCommandReader, agt *sensor.Sensor, commandID string, leaseEpoch *int, now time.Time) (*command.Command, error) {
	if commands == nil || agt == nil || !agt.IsShared() || agt.TenantID != nil || leaseEpoch == nil {
		return nil, ErrCommandNotFound
	}
	id, err := shared.IDFromString(commandID)
	if err != nil {
		return nil, ErrCommandNotFound
	}
	cmd, err := commands.GetHeldSharedJobForPlatform(ctx, agt.ID, id)
	if err != nil || cmd == nil || cmd.ID != id || !cmd.IsPlatformJob || cmd.TenantID.IsZero() ||
		cmd.LeaseEpoch != *leaseEpoch || !heldOpen(cmd, agt.ID, now) {
		return nil, ErrCommandNotFound
	}
	return cmd, nil
}

// heldOpen: sensorID holds cmd, and cmd is claimed and not finished, or
// finished less than protov2.CommandGraceAfterFinish ago.
func heldOpen(cmd *command.Command, sensorID shared.ID, now time.Time) bool {
	if cmd.SensorID == nil || *cmd.SensorID != sensorID {
		return false
	}
	switch cmd.Status {
	case command.CommandStatusAcknowledged, command.CommandStatusRunning:
		return true
	case command.CommandStatusCompleted, command.CommandStatusFailed:
		return cmd.CompletedAt != nil && now.Sub(*cmd.CompletedAt) <= protov2.CommandGraceAfterFinish
	}
	return false
}

// bindingFromCommandID rebuilds the binding of a report the accept side bound
// to a command (v2 segments are processed later, the command may have
// finished since). A command that cannot be read keeps the binding but with
// no targets: the report then changes no existing asset.
func (s *Service) bindingFromCommandID(ctx context.Context, tenantID shared.ID, id *shared.ID) Binding {
	if id == nil {
		return Binding{}
	}
	cid := *id
	b := Binding{Kind: BindingCommand, CommandID: &cid}
	if s.commands != nil {
		if cmd, err := s.commands.GetByTenantAndID(ctx, tenantID, cid); err == nil && cmd != nil {
			b.Targets = CommandTargets(cmd)
			b.Tool = commandTool(cmd)
			b.CommandType = cmd.Type
			b.StepRunID = cmd.StepRunID
			b.ScanZoneID = cmd.ScanZoneID
		}
	}
	return b
}

// sensorTypeOf is the sensor's role: from the authenticated sensor, or its
// stored row when the caller built a minimal one (the async worker).
func (s *Service) sensorTypeOf(ctx context.Context, agt *sensor.Sensor) sensor.SensorType {
	if agt.Type != "" || s.sensorRepo == nil || agt.ID.IsZero() {
		return agt.Type
	}
	if stored, err := s.sensorRepo.GetByID(ctx, agt.ID); err == nil && stored != nil {
		return stored.Type
	}
	return agt.Type
}

// unsolicitedSubmission is a report that named no command, as it arrived.
type unsolicitedSubmission struct {
	Protocol sensorresult.Protocol
	Route    string
	ReportID string
	Segment  *int
	Report   *ctis.Report
}

// admitUnsolicited is the gate for a sensor report that names no command. A
// collector or CI runner, and any sensor of a tenant in "warn" mode, may
// proceed (warned says it was the latter). Otherwise the report is stored in
// the quarantine and a *QuarantinedError is returned (sensorresult.ErrFull
// when the quarantine is full: the report is refused).
func (s *Service) admitUnsolicited(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, sub unsolicitedSubmission) (warned bool, err error) {
	if err := s.admitPush(ctx, agt.ID, tenantID, sub.Route); err != nil {
		return false, err
	}
	sensorType := s.sensorTypeOf(ctx, agt)
	if RoleMayPushUnsolicited(sensorType) {
		metrics.SensorUnsolicitedResultsTotal.WithLabelValues("applied").Inc()
		return false, nil
	}
	if s.unsolicitedMode(ctx, agt, tenantID) == sensorresult.ModeWarn {
		metrics.SensorUnsolicitedResultsTotal.WithLabelValues("warned").Inc()
		s.logger.Warn("unsolicited sensor report applied (tenant mode warn; quarantine mode would hold it for review)",
			"sensor_id", agt.ID.String(), "sensor_type", string(sensorType), "tenant_id", tenantID.String(),
			"route", sub.Route, "report_id", sanitizeIngestLogField(sub.ReportID))
		return true, nil
	}

	// A quarantined report is stored as is: mask raw secrets and e-mail
	// addresses first, as Ingest does before it applies one.
	redactReportSecrets(sub.Report)
	maskReportEmails(sub.Report)
	payload, err := json.Marshal(sub.Report)
	if err != nil {
		return false, fmt.Errorf("encode quarantined report: %w", err)
	}
	item := &sensorresult.Item{
		TenantID:   tenantID,
		SensorID:   agt.ID,
		SensorType: string(sensorType),
		Protocol:   sub.Protocol,
		Route:      sub.Route,
		ReportID:   sub.ReportID,
		Segment:    sub.Segment,
		Reason:     sensorresult.ReasonNoCommand,
		Payload:    payload,
	}
	if sub.Report != nil {
		item.AssetsCount = len(sub.Report.Assets)
		item.FindingsCount = len(sub.Report.Findings)
		if sub.Report.Tool != nil {
			item.ToolName = sub.Report.Tool.Name
		}
		if item.ReportID == "" {
			// The receiver's own id: metadata.id is the producer's key.
			item.ReportID = reportIDOf(ctx)
		}
		if item.ReportID == "" {
			item.ReportID = shared.NewID().String()
		}
	}
	item.ID = shared.NewID()
	event := auditapp.NewSuccessEvent(audit.ActionSensorResultsQuarantined, audit.ResourceTypeSensor, agt.ID.String()).
		WithResourceName(agt.Name).
		WithMessage("Sensor report without a command quarantined for review").
		WithSeverity(audit.SeverityMedium).
		WithMetadata("sensor_type", string(sensorType)).
		WithMetadata("route", sub.Route).
		WithMetadata("report_id", item.ReportID).
		WithMetadata("tool_name", item.ToolName).
		WithMetadata("assets_count", item.AssetsCount).
		WithMetadata("findings_count", item.FindingsCount)
	if err := s.storeHeld(ctx, item, event); err != nil {
		if errors.Is(err, sensorresult.ErrFull) {
			metrics.SensorUnsolicitedResultsTotal.WithLabelValues("refused").Inc()
			s.logger.Warn("unsolicited sensor report refused: the results quarantine is full",
				"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(), "route", sub.Route)
		}
		return false, err
	}
	// The hold counts on the receipt the release will count on: the item's
	// own report id names both.
	s.recordQuarantined(withReportID(ctx, item.ReportID), agt, tenantID, sub.Report)
	metrics.SensorUnsolicitedResultsTotal.WithLabelValues("quarantined").Inc()
	s.logger.Info("unsolicited sensor report quarantined",
		"sensor_id", agt.ID.String(), "sensor_type", string(sensorType), "tenant_id", tenantID.String(),
		"route", sub.Route, "quarantine_id", item.ID.String(),
		"assets", item.AssetsCount, "findings", item.FindingsCount)
	return false, &QuarantinedError{ID: item.ID}
}

// storeHeld stores a report in the results quarantine with its audit entry,
// in one transaction. An item held already keeps the entry it has.
func (s *Service) storeHeld(ctx context.Context, item *sensorresult.Item, event auditapp.AuditEvent) error {
	event = event.WithMetadata("quarantine_id", item.ID.String())
	actx := auditapp.AuditContext{TenantID: item.TenantID.String()}
	cctx, queued := s.withEntry(ctx, actx, event)
	if err := s.results.Create(cctx, item, s.resultLimits); err != nil {
		return err
	}
	if !queued && !item.Again {
		s.auditAsync(ctx, actx, event)
	}
	return nil
}

// auditAsync records a tenant audit event without holding up the caller:
// queued with the running intake (audit_entries.go) or, without a queue
// (tests), written beside the caller with the values of its context.
func (s *Service) auditAsync(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) {
	if (s.auditSvc == nil && s.auditRepo == nil) || s.queueEntry(ctx, actx, event) {
		return
	}
	s.background("ingest:quarantine-audit-log", func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.writeIngestAuditLog(ctx, actx, event); err != nil {
			s.logger.Warn("failed to persist audit log", "action", event.Action.String(), "error", err)
		}
	})
}

// recordWithheld counts the changes an ingest was not allowed to make.
func recordWithheld(out *Output) {
	if out.AssetsLimited > 0 {
		metrics.SensorResultChangesWithheldTotal.WithLabelValues("asset").Add(float64(out.AssetsLimited))
	}
	if out.ReopensWithheld > 0 {
		metrics.SensorResultChangesWithheldTotal.WithLabelValues("reopen").Add(float64(out.ReopensWithheld))
	}
}

// =============================================================================
// Review
// =============================================================================

// ErrQuarantineUnavailable: the quarantine store is not wired.
var ErrQuarantineUnavailable = errors.New("the results quarantine is not configured")

// ListQuarantined returns a page of the tenant's quarantined reports.
func (s *Service) ListQuarantined(ctx context.Context, tenantID shared.ID, f sensorresult.ListFilter) ([]sensorresult.Item, int, error) {
	if s.results == nil {
		return nil, 0, ErrQuarantineUnavailable
	}
	return s.results.List(ctx, tenantID, f)
}

// GetQuarantined returns one quarantined report with its payload.
func (s *Service) GetQuarantined(ctx context.Context, tenantID, id shared.ID) (*sensorresult.Item, error) {
	if s.results == nil {
		return nil, ErrQuarantineUnavailable
	}
	return s.results.Get(ctx, tenantID, id)
}

// AcceptQuarantined applies a quarantined report as a person's decision: it
// may change the existing assets it names and reopen findings, like a report
// bound to a command, but it never auto-resolves anything (no command says
// what was covered). The item is claimed first, so two concurrent accepts
// apply it once, and marked accepted only once the apply succeeded: a
// failed apply leaves it pending, to be accepted again. When the report is
// stored but the item could not be marked (ErrAppliedNotAccepted), the next
// accept only marks it: nothing is applied a second time.
func (s *Service) AcceptQuarantined(ctx context.Context, actx auditapp.AuditContext, tenantID, id, by shared.ID) (*Output, error) {
	if s.results == nil {
		return nil, ErrQuarantineUnavailable
	}
	item, err := s.results.Get(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if item.Status != sensorresult.StatusPending {
		return nil, sensorresult.ErrAlreadyReviewed
	}
	return s.applyQuarantined(ctx, actx, tenantID, item, &by, nil)
}

// ErrAppliedNotAccepted: the report is stored, but the item could not be marked
// accepted together with its audit entry. Accepting it again finishes it.
var ErrAppliedNotAccepted = errors.New("the report was stored, but the held item could not be closed")

// autoRelease says a quarantined item is applied by the platform, not a
// person: Reason is the audited sentence.
type autoRelease struct{ Reason string }

// applyQuarantined applies a pending item (see AcceptQuarantined). by is nil
// for an auto-release; the item is then audited as such.
func (s *Service) applyQuarantined(ctx context.Context, actx auditapp.AuditContext, tenantID shared.ID, item *sensorresult.Item, by *shared.ID, auto *autoRelease) (*Output, error) {
	id := item.ID
	var report ctis.Report
	if err := json.Unmarshal(item.Payload, &report); err != nil {
		return nil, fmt.Errorf("%w: the stored report does not parse: %v", shared.ErrValidation, err) //nolint:errorlint // detail
	}
	before, err := s.results.ClaimForApply(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	applied, startedAt := sensorresult.ApplyState(before)

	// Accepting applies what the sensor sent with a person's authority, but
	// keeps the protections of protocol v2 for every item (protocol v1 is
	// retired; items it stored would otherwise keep its looser handling): a
	// finding needs a real asset, and the shared CVE catalog is never
	// written from sensor data.
	opts := Options{Binding: TrustedBinding(), Admitted: true, DeferAutoResolve: true, DeferSensorStats: true,
		RequireAssetForFindings: true, NoCatalogWrites: true,
		ReleasedFromQuarantine: true, SenderName: item.SensorName}
	agt := &sensor.Sensor{ID: item.SensorID, TenantID: &tenantID, Type: sensor.SensorType(item.SensorType), Status: sensor.SensorStatusActive}
	var (
		out    *Output
		ingErr error
	)
	result := map[string]any{}
	if applied == sensorresult.AppliedYes {
		// An earlier accept stored the report: only the item is left to mark.
		out, result = appliedBefore(before)
	} else {
		ictx := ctx
		if !startedAt.IsZero() {
			// An earlier accept may have stored part of it.
			ictx = withFirstApply(ctx, startedAt)
		}
		out, ingErr = s.Ingest(ictx, agt, Input{Report: &report, ReportID: item.ReportID, Options: opts})
		if out != nil {
			result = map[string]any{
				resAssetsCreated: out.AssetsCreated, resAssetsUpdated: out.AssetsUpdated,
				resFindingsCreated: out.FindingsCreated, resFindingsUpdated: out.FindingsUpdated,
				resFindingsReopened: out.FindingsAutoReopened, "errors": len(out.Errors),
			}
		}
	}
	if auto != nil {
		result["auto_accepted"] = true
		result["reason"] = auto.Reason
	}

	action, message := audit.ActionSensorResultsAccepted, "Quarantined sensor report accepted and applied"
	if applied == sensorresult.AppliedYes {
		message = "Quarantined sensor report accepted; an earlier accept had already stored it"
	}
	if auto != nil {
		action, message = audit.ActionSensorResultAutoAccepted, "Quarantined sensor report released: "+auto.Reason
	}
	stamp := func(e auditapp.AuditEvent) auditapp.AuditEvent {
		e = e.WithMetadata("quarantine_id", id.String())
		if auto != nil {
			e = e.WithMetadata("actor", "system").WithMetadata("reason", auto.Reason)
		}
		return e
	}
	actx.TenantID = tenantID.String()
	if ingErr == nil {
		// That the report is stored is known before the item is marked: what
		// fails from here on applies nothing again.
		result[sensorresult.ResultApplied] = true
		s.keepResult(ctx, tenantID, id, result)
		// Accepted with its entry: both or neither. Without them the item stays
		// held and can be accepted again.
		event := stamp(auditapp.NewSuccessEvent(action, audit.ResourceTypeSensor, item.SensorID.String()).
			WithResourceName(item.SensorName).
			WithMessage(message).
			WithMetadata("report_id", item.ReportID).
			WithMetadata("tool_name", item.ToolName).
			WithMetadata("result", maps.Clone(result)))
		err := s.results.Review(context.WithoutCancel(ctx), tenantID, id, sensorresult.StatusAccepted, by,
			func(sensorresult.Applied) (*audit.AuditLog, error) { return s.decisionEntry(ctx, actx, event) })
		if err == nil {
			return out, nil
		}
		s.logger.Error("quarantined report applied but not marked accepted", "quarantine_id", id.String(), "error", err)
		ingErr = err
		if !errors.Is(err, sensorresult.ErrAlreadyReviewed) {
			ingErr = ErrAppliedNotAccepted // the cause is in the log
		}
	}
	result["error"] = logger.SanitizeError(ingErr)
	if err := s.results.ReleaseApply(context.WithoutCancel(ctx), tenantID, id); err != nil {
		s.logger.Warn("could not release the claim of a failed apply", "quarantine_id", id.String(), "error", err)
	}
	s.keepResult(ctx, tenantID, id, result)
	s.auditAsync(ctx, actx, stamp(auditapp.NewFailureEvent(action, audit.ResourceTypeSensor, item.SensorID.String(), ingErr)))
	return nil, ingErr
}

// The counts of an item's result.
const (
	resAssetsCreated    = "assets_created"
	resAssetsUpdated    = "assets_updated"
	resFindingsCreated  = "findings_created"
	resFindingsUpdated  = "findings_updated"
	resFindingsReopened = "findings_auto_reopened"
)

// appliedBefore is what the accept that stored the report did.
func appliedBefore(raw []byte) (*Output, map[string]any) {
	result := map[string]any{}
	_ = json.Unmarshal(raw, &result)
	delete(result, "error")
	if _, auto := result["auto_accepted"]; auto {
		result["auto_accepted"], result["reason"] = false, "" // set again when this accept is one
	}
	n := func(key string) int {
		f, _ := result[key].(float64)
		return int(f)
	}
	return &Output{AssetsCreated: n(resAssetsCreated), AssetsUpdated: n(resAssetsUpdated),
		FindingsCreated: n(resFindingsCreated), FindingsUpdated: n(resFindingsUpdated),
		FindingsAutoReopened: n(resFindingsReopened)}, result
}

func (s *Service) keepResult(ctx context.Context, tenantID, id shared.ID, result map[string]any) {
	raw, err := json.Marshal(result)
	if err == nil {
		err = s.results.SetResult(context.WithoutCancel(ctx), tenantID, id, raw)
	}
	if err != nil {
		s.logger.Warn("could not store the result of an accepted report", "quarantine_id", id.String(), "error", err)
	}
}

// discardedMessage says what discarding a held report means: it never claims
// that a report an earlier accept stored was not used.
func discardedMessage(a sensorresult.Applied) string {
	switch a {
	case sensorresult.AppliedYes:
		return "Held sensor report closed; an earlier accept had already stored it"
	case sensorresult.AppliedPossibly:
		return "Held sensor report closed; an earlier accept did not finish, so part of it may be stored"
	default:
		return "Quarantined sensor report discarded"
	}
}

// DiscardQuarantined closes a quarantined report without applying it. What an
// earlier accept stored stays, and the entry says so.
func (s *Service) DiscardQuarantined(ctx context.Context, actx auditapp.AuditContext, tenantID, id, by shared.ID) error {
	if s.results == nil {
		return ErrQuarantineUnavailable
	}
	item, err := s.results.Get(ctx, tenantID, id)
	if err != nil {
		return err
	}
	actx.TenantID = tenantID.String()
	return s.results.Review(ctx, tenantID, id, sensorresult.StatusDiscarded, &by, func(applied sensorresult.Applied) (*audit.AuditLog, error) {
		return s.decisionEntry(ctx, actx, auditapp.NewSuccessEvent(audit.ActionSensorResultsDiscarded, audit.ResourceTypeSensor, item.SensorID.String()).
			WithResourceName(item.SensorName).
			WithMessage(discardedMessage(applied)).
			WithMetadata("quarantine_id", id.String()).
			WithMetadata("report_id", item.ReportID).
			WithMetadata("tool_name", item.ToolName).
			WithMetadata("applied", string(applied)))
	})
}

// ErrStepUpUnavailable: loosening the policy needs step-up, and none is
// wired (fail closed).
var ErrStepUpUnavailable = errors.New("step-up re-authentication is not available")

// SetStepUpGate wires step-up re-authentication for loosening the policy for
// unsolicited results (docs/architecture/step-up-reauth.md).
func (s *Service) SetStepUpGate(g shared.RecentAuthGate) { s.stepUp = g }

// UpdateResultPolicy replaces the tenant's policy for unsolicited results and
// audits the change. Applying results instead of holding them, or accepting
// advisory evidence, loosens it and needs the acting user's recent
// re-authentication (sensitive tier); without a gate a loosening is refused.
func (s *Service) UpdateResultPolicy(ctx context.Context, actx auditapp.AuditContext, tenantID shared.ID, mode sensorresult.Mode, allowAdvisory bool, by shared.ID) (sensorresult.Policy, error) {
	if s.results == nil {
		return sensorresult.Policy{}, ErrQuarantineUnavailable
	}
	if _, err := sensorresult.ParseMode(string(mode)); err != nil {
		return sensorresult.Policy{}, err
	}
	before := s.ResultPolicy(ctx, tenantID)
	if sensorresult.Loosens(before, mode, allowAdvisory) {
		if s.stepUp == nil {
			return sensorresult.Policy{}, ErrStepUpUnavailable
		}
		if err := stepup.Require(ctx, s.stepUp, actx.ActorID, stepup.TierSensitive); err != nil {
			return sensorresult.Policy{}, err
		}
	}
	p := sensorresult.Policy{TenantID: tenantID, Mode: mode, AllowAdvisoryEvidence: allowAdvisory, UpdatedBy: &by}
	actx.TenantID = tenantID.String()
	entry, err := s.decisionEntry(ctx, actx, auditapp.NewSuccessEvent(audit.ActionSensorResultPolicyUpdated, audit.ResourceTypeSettings, "sensor-result-policy").
		WithMessage("Policy for sensor results without a command updated").
		WithMetadata("mode_before", string(before.Mode)).
		WithMetadata("mode_after", string(p.Mode)).
		WithMetadata("allow_advisory_evidence_before", before.AllowAdvisoryEvidence).
		WithMetadata("allow_advisory_evidence_after", p.AllowAdvisoryEvidence))
	if err != nil {
		return sensorresult.Policy{}, err
	}
	if err := s.results.SavePolicy(ctx, &p, entry); err != nil {
		return sensorresult.Policy{}, err
	}
	return p, nil
}

// admitV2Segment runs the unsolicited gate for one segment of a v2 report
// that names no command. held is true when the segment was not applied: its
// outcome counts every item as quarantined (stored for review) or, when the
// quarantine is full, rejected.
func (s *Service) admitV2Segment(ctx context.Context, prov Provenance, report *ctis.Report) (ingestreport.SegmentOutcome, bool, error) {
	agt := &sensor.Sensor{ID: prov.SensorID, TenantID: &prov.TenantID, Type: sensor.SensorType(prov.SensorType), Status: sensor.SensorStatusActive}
	seq := prov.SegmentSeq
	_, err := s.admitUnsolicited(ctx, agt, prov.TenantID, unsolicitedSubmission{
		Protocol: sensorresult.ProtocolV2, Route: "v2", ReportID: prov.ReportID, Segment: &seq, Report: report,
	})
	var qe *QuarantinedError
	switch {
	case err == nil:
		return ingestreport.SegmentOutcome{}, false, nil
	case errors.As(err, &qe):
		return ingestreport.SegmentOutcome{
			QuarantinedAssets: len(report.Assets), QuarantinedFindings: len(report.Findings),
			Errors: []protov2.ItemError{{Segment: &seq, Pointer: "", Code: protov2.CodeQuarantinedNoCommand, Detail: protov2.DetailQuarantined}},
		}, true, nil
	case errors.Is(err, sensorresult.ErrFull):
		return ingestreport.SegmentOutcome{
			RejectedAssets: len(report.Assets), RejectedFindings: len(report.Findings),
			Errors: []protov2.ItemError{{Segment: &seq, Pointer: "", Code: protov2.CodeQuarantineFull, Detail: protov2.DetailQuarantineFull}},
		}, true, nil
	case IsPushIngestRefused(err):
		detail := protov2.DetailPushIngestNotGranted
		if errors.Is(err, ErrPushIngestUntrusted) {
			detail = protov2.DetailPushIngestUntrusted
		}
		return ingestreport.SegmentOutcome{
			RejectedAssets: len(report.Assets), RejectedFindings: len(report.Findings),
			Errors: []protov2.ItemError{{Segment: &seq, Pointer: "", Code: protov2.CodePushIngestNotGranted, Detail: detail}},
		}, true, nil
	default:
		return ingestreport.SegmentOutcome{}, false, err
	}
}

// AdmitQueued runs the unsolicited gate for a v1 report the accept side is
// about to queue (INGEST_MODE=async): nil lets it be queued, a
// *QuarantinedError means it was stored for review instead, and
// sensorresult.ErrFull that it was refused.
func (s *Service) AdmitQueued(ctx context.Context, agt *sensor.Sensor, reportID string, report *ctis.Report) error {
	if err := s.validateSensor(agt); err != nil {
		return err
	}
	_, err := s.admitUnsolicited(ctx, agt, *agt.TenantID, unsolicitedSubmission{
		Protocol: sensorresult.ProtocolV1, Route: "ctis", ReportID: reportID, Report: report,
	})
	return err
}

// admitPush is the grant's half of the unsolicited gate: nil when the
// sensor's effective grant allows results without a job (or grants are not
// wired). A sensor without a grant row, which the schema does not allow, is
// refused too (fail closed); a read error is returned as is.
func (s *Service) admitPush(ctx context.Context, sensorID, tenantID shared.ID, route string) error {
	if s.grants == nil {
		return nil
	}
	g, err := s.grants.Get(ctx, tenantID, sensorID)
	if err != nil && !errors.Is(err, shared.ErrNotFound) {
		return fmt.Errorf("read sensor grant: %w", err)
	}
	if g != nil && g.Effective().AllowPushIngest {
		return nil
	}
	// Name the missing half: the grant itself, or trust (push ingest is in
	// the grant but forced off while the sensor is not trusted).
	reason, refusal := PushRefusedGrant, ErrPushIngestNotGranted
	if g != nil && g.AllowPushIngest {
		reason, refusal = PushRefusedTrust, ErrPushIngestUntrusted
	}
	metrics.SensorUnsolicitedResultsTotal.WithLabelValues("refused_grant").Inc()
	if s.pushRefusals != nil {
		s.pushRefusals.ObservePushRefusal(ctx, tenantID, sensorID, route, reason)
	}
	return refusal
}

// recordQuarantined records, on the sensor report's receipt, each finding
// of a quarantined report as quarantined (the quarantine policy decided;
// nothing became a finding). Best effort: the report is safely stored.
func (s *Service) recordQuarantined(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, report *ctis.Report) {
	if s.receipts == nil || report == nil || len(report.Findings) == 0 {
		return
	}
	out := &Output{}
	for i := range report.Findings {
		addItem(out, report, &report.Findings[i], ingestreceipt.DispositionQuarantined, ingestreceipt.ReasonNoCommand,
			ingestreceipt.PolicyQuarantine, nil)
	}
	d := &ingestreceipt.Delta{TenantID: tenantID, Source: receiptSource(agt, Binding{Kind: BindingUnsolicited}, Options{}, reportIDOf(ctx)),
		Instance: receiptInstance(agt, Binding{Kind: BindingUnsolicited}, Options{}, report),
		Received: len(report.Findings), Items: out.Items, At: time.Now(),
		Outcomes: map[string]int{ingestreceipt.OutcomeQuarantined: len(report.Findings)}}
	if report.Tool != nil {
		d.Tool = report.Tool.Name
	}
	if _, err := s.receipts.Record(ctx, d); err != nil {
		metrics.IngestReceiptWriteFailures.WithLabelValues("quarantine").Inc()
		s.logger.Warn("quarantine receipt not recorded", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}
