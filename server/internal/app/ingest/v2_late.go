package ingest

// Late reports (docs/architecture/sensor-result-binding.md, "Late results").
// A sensor whose command-bound report is refused as command-not-found sends
// it again without the command, naming the command and the lease epoch it
// was made for (protov2.HeaderLateCommand, HeaderLateLeaseEpoch). When the
// platform took that run back and handed the command out again:
//
//   - the report is accepted as a late report when the authenticated sensor
//     is the recorded holder of the stated epoch (command_lease_holders,
//     written at every claim). Its items are observations: kept only inside
//     the old run's targets and tool (the rest is held for review), never
//     bound to the command, so they never complete, settle, close or
//     auto-resolve anything of the replacing run and never reopen a finding
//     a person resolved;
//   - otherwise (no holder on record, another sensor held it) the report is
//     refused with lease-superseded (final; the sensor dead-letters it).
//
// Any other late report goes on as an unsolicited report, as before.
//
// The headers never bind a report to a command: the command is looked up in
// the authenticated sensor's own tenant only, a shared job is never one of
// an organization sensor's commands, and an id that is not found there
// (another tenant's, unknown, malformed epoch) is treated exactly like an
// absent header. The only distinguishable answers, a late acceptance or
// lease-superseded, are given for a command of the sensor's own tenant whose
// lease moved past the stated epoch.

import (
	"context"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// LeaseHolderReader names the sensor that held a lease epoch of a command
// of tenantID (postgres.CommandRepository, table command_lease_holders);
// shared.ErrNotFound when none is on record. Without it no late report is
// applied (fail closed).
type LeaseHolderReader interface {
	LeaseHolder(ctx context.Context, tenantID, commandID shared.ID, epoch int) (shared.ID, error)
}

// lateOutcome is what a late report's provenance decides.
type lateOutcome string

const (
	// lateUnknown: the stated command is not one of the sensor's tenant
	// (or the epoch is not one it was handed out under); the report goes
	// on as if it named none.
	lateUnknown lateOutcome = "unknown"
	// lateCurrent: the stated lease is still the command's last one, held
	// by this sensor; the report goes on unsolicited.
	lateCurrent lateOutcome = "accepted"
	// lateSuperseded: the command was handed out again after the stated
	// lease (a later epoch, or taken back from this sensor). Applied as a
	// late report when this sensor held that lease, refused otherwise.
	lateSuperseded lateOutcome = "superseded"
	// lateApplied: a superseded lease this sensor held (metric label).
	lateApplied lateOutcome = "late_applied"
)

// lateRun is the provenance of an accepted late report: the command its
// lost run belonged to and the lease epoch it ran under.
type lateRun struct {
	cmd   *command.Command
	epoch int
}

// decideLate is the outcome for a late report of sensorID in tenantID that
// states cmd (nil: not found) under epoch.
func decideLate(cmd *command.Command, tenantID, sensorID shared.ID, epoch *int) lateOutcome {
	if cmd == nil || cmd.TenantID != tenantID || cmd.IsPlatformJob || epoch == nil ||
		*epoch < 1 || *epoch > cmd.LeaseEpoch {
		return lateUnknown
	}
	if *epoch < cmd.LeaseEpoch || cmd.SensorID == nil || *cmd.SensorID != sensorID {
		return lateSuperseded
	}
	return lateCurrent
}

// heldEpoch reports whether sensorID is the recorded holder of the epoch of
// commandID in tenantID. A lookup error is returned (the request is
// retried); no reader or no record is false.
func heldEpoch(ctx context.Context, r any, tenantID, commandID, sensorID shared.ID, epoch int) (bool, error) {
	hr, ok := r.(LeaseHolderReader)
	if !ok {
		return false, nil
	}
	holder, err := hr.LeaseHolder(ctx, tenantID, commandID, epoch)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("late report: read lease holder: %w", err)
	}
	return holder == sensorID, nil
}

// checkLate decides an unbound write's late provenance. It returns the late
// run when the report is accepted as a late report, a ProblemLeaseSuperseded
// error when it names a superseded lease this sensor did not hold, and
// (nil, nil) otherwise. A bound write, or one without the header, is not
// looked at.
func (v *V2Receiver) checkLate(ctx context.Context, tenantID shared.ID, t V2Target) (*lateRun, error) {
	if t.CommandID != "" || t.LateCommand == "" || t.Sensor == nil {
		return nil, nil
	}
	var cmd *command.Command
	if id, err := shared.IDFromString(t.LateCommand); err == nil && v.commands != nil {
		if c, err := v.commands.GetByTenantAndID(ctx, tenantID, id); err == nil {
			cmd = c
		}
	}
	out := decideLate(cmd, tenantID, t.Sensor.ID, t.LateLeaseEpoch)
	if out == lateSuperseded {
		held, err := heldEpoch(ctx, v.commands, tenantID, cmd.ID, t.Sensor.ID, *t.LateLeaseEpoch)
		if err != nil {
			return nil, err
		}
		if held {
			out = lateApplied
		}
	}
	metrics.IngestLateReportsTotal.WithLabelValues(string(out)).Inc()
	switch out {
	case lateApplied:
		v.logger.Info("late sensor report accepted as observations of the run it held",
			"tenant_id", tenantID.String(), "sensor_id", t.Sensor.ID.String(), "report_id", t.ReportID,
			"command_id", cmd.ID.String(), "stated_lease_epoch", *t.LateLeaseEpoch, "lease_epoch", cmd.LeaseEpoch)
		return &lateRun{cmd: cmd, epoch: *t.LateLeaseEpoch}, nil
	case lateSuperseded:
		// No payload is logged: the ids and epochs say what was refused.
		v.logger.Warn("late sensor report refused: its lease was superseded and this sensor did not hold it",
			"tenant_id", tenantID.String(), "sensor_id", t.Sensor.ID.String(), "report_id", t.ReportID,
			"command_id", cmd.ID.String(), "stated_lease_epoch", *t.LateLeaseEpoch, "lease_epoch", cmd.LeaseEpoch)
		return nil, problem(protov2.ProblemLeaseSuperseded)
	case lateCurrent:
		v.logger.Info("late sensor report taken as unsolicited: its lease is the command's last one",
			"tenant_id", tenantID.String(), "sensor_id", t.Sensor.ID.String(), "report_id", t.ReportID,
			"command_id", cmd.ID.String(), "lease_epoch", cmd.LeaseEpoch)
	}
	return nil, nil
}

// ranLast reports whether an unbound write states a run whose lease, still the
// command's last one, was this sensor's.
func (v *V2Receiver) ranLast(ctx context.Context, tenantID shared.ID, t V2Target) bool {
	id, err := shared.IDFromString(t.LateCommand)
	if err != nil || v.commands == nil {
		return false
	}
	cmd, err := v.commands.GetByTenantAndID(ctx, tenantID, id)
	return err == nil && decideLate(cmd, tenantID, t.Sensor.ID, t.LateLeaseEpoch) == lateCurrent
}

// sameLate reports whether a stored report has the late provenance of this
// request (both none, or the same command and epoch).
func sameLate(rep *ingestreport.Report, late *lateRun) bool {
	switch {
	case rep.LateCommandID == nil && late == nil:
		return true
	case rep.LateCommandID != nil && late != nil:
		return *rep.LateCommandID == late.cmd.ID && rep.LateLeaseEpoch != nil && *rep.LateLeaseEpoch == late.epoch
	default:
		return false
	}
}
