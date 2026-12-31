package ingest

// Applying a late report (docs/architecture/sensor-result-binding.md, "Late
// results"). The accept side (v2_late.go) took the report as a late report
// of a run this sensor held and lost; here the worker re-checks that and
// applies its items as observations of that run:
//
//   - the command still exists in the report's tenant, is not a shared job,
//     and the report's sensor is the recorded holder of the stated epoch
//     (command_lease_holders); otherwise the report is dropped like any
//     report of a run that is no longer the sensor's (failed, audited, its
//     sealed segments kept for the staging retention);
//   - its tool must be the run's tool; located assets outside the run's
//     targets (with their findings and dependencies) and items outside the
//     tool's contract are held in the results quarantine (reason late_run),
//     whatever the tenant's mode, and counted on the segment outcome;
//   - the rest is ingested under BindingLate: never bound to the command,
//     so nothing of the replacing run is completed, settled, closed or
//     auto-resolved; no existing asset is changed and no finding a person
//     resolved is reopened;
//   - each applied report is audited (sensor.late_results_applied) with the
//     tenant, sensor, command, both epochs and the counts, never a payload.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/openctemio/ctis/v2"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Why a queued late report is dropped.
const (
	reasonLateNotHeld   = "the sensor did not hold the command under the lease epoch its late report states"
	reasonLateUnchecked = "the late report cannot be checked: no command store"
)

// lateBinding re-checks a queued late report and returns the binding its
// items are applied under; reason says why it is dropped instead. An error
// (a lookup failure) is retried.
func (s *Service) lateBinding(ctx context.Context, rep *ingestreport.Report) (*Binding, string, error) {
	if rep == nil || rep.LateCommandID == nil {
		return nil, "", nil
	}
	if s.commands == nil {
		return nil, reasonLateUnchecked, nil
	}
	cmd, err := s.commands.GetByTenantAndID(ctx, rep.TenantID, *rep.LateCommandID)
	switch {
	case errors.Is(err, shared.ErrNotFound) || (err == nil && cmd == nil):
		return nil, reasonCommandGone, nil
	case err != nil:
		return nil, "", fmt.Errorf("%s: %w", errQueuedCommandRead, err)
	}
	if cmd.TenantID != rep.TenantID || cmd.IsPlatformJob || rep.LateLeaseEpoch == nil || *rep.LateLeaseEpoch < 1 {
		return nil, reasonLateNotHeld, nil
	}
	held, err := heldEpoch(ctx, s.commands, rep.TenantID, cmd.ID, rep.SensorID, *rep.LateLeaseEpoch)
	if err != nil {
		return nil, "", err
	}
	if !held {
		return nil, reasonLateNotHeld, nil
	}
	id := cmd.ID
	return &Binding{
		Kind: BindingLate, Targets: append(CommandTargets(cmd), command.ScopeStoppedTargets(cmd.Payload)...), Tool: commandTool(cmd), CommandType: cmd.Type,
		Capability: command.PayloadCapability(cmd.Payload), ScanZoneID: cmd.ScanZoneID,
		LateCommandID: &id, LateLeaseEpoch: *rep.LateLeaseEpoch,
	}, "", nil
}

// dropQueuedReport records the drop of a queued report (logged, counted
// and audited as ingest.failed, denied, with the reason).
func (s *Service) dropQueuedReport(ctx context.Context, rep *ingestreport.Report, reason string) {
	metrics.IngestLateReportsTotal.WithLabelValues("late_dropped").Inc()
	s.logger.Warn("ingest worker: dropped queued late report",
		"tenant_id", rep.TenantID.String(), "sensor_id", rep.SensorID.String(),
		"report_id", sanitizeIngestLogField(rep.ReportID), "reason", reason)
	sid := rep.SensorID
	s.auditDroppedJob(ctx, rep.TenantID, &sid, rep.ReportID, reason)
}

// lateOutside returns the check that a report asset of a late report lies
// outside the targets of the run it was made for. Only located assets (a
// name, an address, a service, a web application) are checked; the others
// are bound by the tool's contract. A job with target names covers names at
// or under them and the addresses the report's in-bound assets resolve to
// (the bound-report rule, job_bound.go); an address-only job covers assets
// that name one of its addresses. A located asset whose host cannot be read
// is outside.
func lateOutside(b Binding, report *ctis.Report) func(a *ctis.Asset) bool {
	sc := &alterScope{targets: newCoverTargets(b.Targets), hostBound: true, allowed: map[shared.ID]bool{}}
	byName := hostTarget(sc.targets)
	if byName {
		sc.primeJobBound(report)
	}
	return func(a *ctis.Asset) bool {
		rt := resolveCTISAssetType(a)
		if !locatedType(rt.stored.Type) {
			return false
		}
		name := asset.NormalizeName(getAssetName(a), rt.normType, rt.normSubType)
		if !byName {
			for _, addr := range reportedAddresses(name, a.Properties) {
				if ip, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil && sc.jobCoversAddr(ip) {
					return false
				}
			}
			return true
		}
		host, _ := parseLocator(name)
		if rt.stored.Type == asset.AssetTypeService {
			if h, _, _, ok := asset.SplitServiceName(name); ok {
				host = h
			}
		}
		return !sc.jobCoversHost(host)
	}
}

// holdLate splits a late report by its tool's contract and its run's
// targets, holds what falls outside in the results quarantine (reason
// late_run, whatever the tenant's mode) and returns the rest to apply, with
// the same accounting as bindOutputTypesFlagged.
func (s *Service) holdLate(ctx context.Context, agt *sensor.Sensor, tenantID shared.ID, binding Binding, tool string,
	report *ctis.Report, rules outputRules, opts Options,
) (kept *ctis.Report, held, lost int, holds *contractHolds, flagged *contractMismatch) {
	sp := splitByContract(report, rules)
	if !sp.anyHeld() {
		return report, 0, 0, nil, nil
	}
	quarantineID, again := "", false
	if s.results != nil {
		payload, err := json.Marshal(sp.held)
		if err == nil {
			item := &sensorresult.Item{
				TenantID: tenantID, SensorID: agt.ID, SensorType: string(s.sensorTypeOf(ctx, agt)),
				Protocol: sensorresult.ProtocolV2, Route: opts.Route, ReportID: reportIDOf(ctx),
				Reason: sensorresult.ReasonLateRun, Payload: payload,
				AssetsCount: len(sp.held.Assets), FindingsCount: len(sp.held.Findings), ToolName: tool,
			}
			if err = s.results.Create(ctx, item, s.resultLimits); err == nil {
				quarantineID, again = item.ID.String(), item.Again
			}
		}
		if err != nil {
			s.logger.Warn("late report items outside its run were not kept: the quarantine refused them",
				"sensor_id", agt.ID.String(), "tenant_id", tenantID.String(), "error", err)
		}
	}
	metrics.SensorUnsolicitedResultsTotal.WithLabelValues("late_run_held").Inc()
	event := auditapp.NewSuccessEvent(audit.ActionSensorResultsQuarantined, audit.ResourceTypeSensor, agt.ID.String()).
		WithResourceName(agt.Name).
		WithSeverity(audit.SeverityMedium).
		WithMetadata("reason", string(sensorresult.ReasonLateRun)).
		WithMetadata("tool_name", truncateString(sanitizeIngestLogField(tool), 128)).
		WithMetadata("report_id", reportIDOf(ctx)).
		WithMetadata("held_assets", sp.heldCount()).
		WithMetadata("held_findings", sp.heldFindings).
		WithMetadata("held_dependencies", sp.heldDependencies).
		WithMetadata("types", sp.typeSummary()).
		WithMetadata("quarantine_id", quarantineID).
		WithMetadata("late_lease_epoch", binding.LateLeaseEpoch).
		WithMessage(fmt.Sprintf("Late report: %d asset(s), %d finding(s) and %d dependency(ies) outside the lost run's targets or its tool's contract were held for review, not applied",
			sp.heldCount(), sp.heldFindings, sp.heldDependencies))
	if binding.LateCommandID != nil {
		event = event.WithMetadata("command_id", binding.LateCommandID.String())
	}
	// A report that ran again wrote its entry the first time. The entry follows
	// the item, so a process that stops between the two leaves an item without one.
	if !again {
		s.auditAsync(auditapp.AuditContext{TenantID: tenantID.String()}, event)
	}
	holds = &contractHolds{assetRefs: sp.heldAssetRefs, findings: sp.heldFindingIdx, lost: quarantineID == ""}
	if quarantineID == "" {
		return sp.kept, 0, sp.heldFindings, holds, nil
	}
	return sp.kept, sp.heldFindings, 0, holds, nil
}

// auditLateApplied audits a finalized late report: tenant, sensor, command,
// the epoch it ran under and the command's epoch now, and what became of
// its items. Never the payload.
func (s *Service) auditLateApplied(ctx context.Context, rep *ingestreport.Report, late *Binding) {
	if rep == nil || late == nil || late.LateCommandID == nil {
		return
	}
	var total ingestreport.SegmentOutcome
	for _, o := range rep.Outcomes {
		total.AcceptedAssets += o.AcceptedAssets
		total.AcceptedFindings += o.AcceptedFindings
		total.QuarantinedAssets += o.QuarantinedAssets
		total.QuarantinedFindings += o.QuarantinedFindings
		total.RejectedAssets += o.RejectedAssets
		total.RejectedFindings += o.RejectedFindings
	}
	current := -1
	if s.commands != nil {
		if cmd, err := s.commands.GetByTenantAndID(ctx, rep.TenantID, *late.LateCommandID); err == nil && cmd != nil {
			current = cmd.LeaseEpoch
		}
	}
	metrics.IngestLateReportsTotal.WithLabelValues("late_completed").Inc()
	s.logger.Info("late sensor report applied as observations",
		"tenant_id", rep.TenantID.String(), "sensor_id", rep.SensorID.String(),
		"report_id", sanitizeIngestLogField(rep.ReportID), "command_id", late.LateCommandID.String(),
		"stated_lease_epoch", late.LateLeaseEpoch, "lease_epoch", current,
		"findings_applied", total.AcceptedFindings, "findings_held", total.QuarantinedFindings,
		"findings_refused", total.RejectedFindings)
	event := auditapp.NewSuccessEvent(audit.ActionSensorLateResultsApplied, audit.ResourceTypeSensor, rep.SensorID.String()).
		WithSeverity(audit.SeverityMedium).
		WithMetadata("sensor_id", rep.SensorID.String()).
		WithMetadata("command_id", late.LateCommandID.String()).
		WithMetadata("report_id", truncateString(sanitizeIngestLogField(rep.ReportID), 256)).
		WithMetadata("tool_name", truncateString(sanitizeIngestLogField(rep.ToolName), 128)).
		WithMetadata("stated_lease_epoch", late.LateLeaseEpoch).
		WithMetadata("lease_epoch", current).
		WithMetadata("assets_received", rep.AssetsReceived).
		WithMetadata("findings_received", rep.FindingsReceived).
		WithMetadata("assets_applied", total.AcceptedAssets).
		WithMetadata("findings_applied", total.AcceptedFindings).
		WithMetadata("assets_held", total.QuarantinedAssets).
		WithMetadata("findings_held", total.QuarantinedFindings).
		WithMetadata("assets_refused", total.RejectedAssets).
		WithMetadata("findings_refused", total.RejectedFindings).
		WithMessage(fmt.Sprintf("Late results of a lost run applied as observations: %d finding(s) applied, %d held for review, %d refused; the current run was not changed",
			total.AcceptedFindings, total.QuarantinedFindings, total.RejectedFindings))
	s.auditAsync(auditapp.AuditContext{TenantID: rep.TenantID.String()}, event)
}
