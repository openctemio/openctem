package scan

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/domain/audit"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// An automatic trigger (schedule, retry, automation) that is refused before
// anything is dispatched (scope gate, scan window that never opens,
// unavailable tool or sensor, no target, ...) is recorded as a run with
// status blocked, its refusal code and message: nobody reads the refusal
// itself, and before, a refused scheduled trigger moved last_run_at with no
// run behind it, so the list read "Last run: today" beside "Runs: 0".
//
// A member's own "Run now" (Interactive) is answered with the refusal (4xx)
// and creates nothing: a refused request that still wrote a run read as
// "nothing was started" beside a new blocked run. Its refusal is audited
// (auditInteractiveRefusal), so the attempt is still traceable.
//
// Threat model: the blocked run is written only after the scan was loaded
// for the caller's tenant (GetScan is tenant-scoped) and the route's
// permission check passed, so a caller can add a blocked run only to a scan
// they may trigger. The run stores the refusal and the scan id, never the
// caller's trigger context. The message is one of our own domain messages.

// codeTriggerRefused is the refusal code of a refusal that carried no code.
const codeTriggerRefused = "TRIGGER_REFUSED"

// maxRefusalMessage bounds the stored message.
const maxRefusalMessage = 2000

// runStartError marks a trigger failure that happened after the run row was
// written: that run already records the failure, so no blocked run is added.
type runStartError struct{ err error }

func (e *runStartError) Error() string { return e.err.Error() }
func (e *runStartError) Unwrap() error { return e.err }

// afterRunCreated wraps a failure of a trigger whose run already exists.
func afterRunCreated(err error) error {
	if err == nil {
		return nil
	}
	return &runStartError{err: err}
}

// LeftRun reports whether a failed trigger had already written its run: that
// run stays, failed, so an automatic caller that tried again at once would
// leave one more each time.
func LeftRun(err error) bool {
	var started *runStartError
	return errors.As(err, &started)
}

// refusal returns the code and message of a refused trigger, and false when
// err is not a refusal: an internal failure (logged, not recorded), a failure
// after the run was created, or an outcome the scheduler records itself (an
// occurrence skipped because the previous run is active, D4, or already run).
func refusal(err error) (code, message string, ok bool) {
	if err == nil {
		return "", "", false
	}
	var started *runStartError
	if errors.As(err, &started) ||
		errors.Is(err, ErrScanRunInProgress) ||
		errors.Is(err, scanrun.ErrOccurrenceAlreadyRun) || AsWindowDefer(err) != nil {
		return "", "", false
	}
	var de *shared.DomainError
	if errors.As(err, &de) {
		return de.Code, de.Message, true
	}
	if errors.Is(err, shared.ErrValidation) || errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrConflict) {
		return codeTriggerRefused, err.Error(), true
	}
	return "", "", false
}

// recordBlockedRun records a refused trigger as a blocked run of the scan.
// Best-effort: a failure is logged and the refusal is returned as before.
func (s *Service) recordBlockedRun(ctx context.Context, sc *scan.Scan, input TriggerScanExecInput, triggerType scanworkflow.TriggerType, cause error) {
	code, message, ok := refusal(cause)
	if !ok {
		return
	}
	if message == "" {
		message = "The trigger was refused (" + code + ")."
	}
	if r := []rune(message); len(r) > maxRefusalMessage {
		message = string(r[:maxRefusalMessage])
	}
	run, err := scanrun.NewRun(blockedRunScanWorkflowID(sc, code), sc.TenantID, nil, triggerType, input.TriggeredBy,
		map[string]any{"scan_id": sc.ID.String()})
	if err != nil {
		s.logger.Warn("failed to build blocked run", "scan_id", sc.ID.String(), "error", err)
		return
	}
	run.ScanID = &sc.ID
	run.RetryAttempt = input.RetryAttempt
	run.ScheduledFor = input.ScheduledFor
	run.Block(code, message)
	if err := s.runRepo.Create(ctx, run); err != nil {
		s.logger.Warn("failed to record blocked run", "scan_id", logger.SanitizeValue(sc.ID.String()), "code", logger.SanitizeValue(code), "error", logger.SanitizeError(err))
		return
	}
	s.logger.Info("scan trigger refused; recorded as a blocked run",
		"scan_id", logger.SanitizeValue(sc.ID.String()), "run_id", logger.SanitizeValue(run.ID.String()), "code", logger.SanitizeValue(code))
}

// blockedRunScanWorkflowID is the template a blocked run points at: the
// workflow's own template, unless the refusal is that it is gone.
func blockedRunScanWorkflowID(sc *scan.Scan, code string) shared.ID {
	if sc.ScanType == scan.ScanTypeWorkflow && sc.ScanWorkflowID != nil && code != "PIPELINE_NOT_FOUND" {
		return *sc.ScanWorkflowID
	}
	id, _ := shared.IDFromString(QuickScanTemplateID)
	return id
}

// refreshRunSummary recomputes the scan's last run and counters from its
// runs. Best-effort: the summary is a cache, the next refresh repairs it.
func (s *Service) refreshRunSummary(ctx context.Context, sc *scan.Scan) {
	if err := s.scanRepo.RefreshRunSummary(ctx, sc.TenantID, sc.ID); err != nil {
		s.logger.Warn("failed to refresh scan run summary", "scan_id", sc.ID.String(), "error", err)
	}
}

// auditInteractiveRefusal records a refused "Run now" in the audit log: its
// code and our own refusal message, never the caller's trigger context.
// Internal failures are not refusals and are not audited here.
func (s *Service) auditInteractiveRefusal(ctx context.Context, sc *scan.Scan, input TriggerScanExecInput, trace *selectionTrace, cause error) {
	code, _, ok := refusal(cause)
	if !ok {
		return
	}
	s.logAudit(ctx, AuditContext{TenantID: sc.TenantID.String(), ActorID: input.TriggeredBy},
		trace.auditSelectionRun(NewFailureEvent(audit.ActionScanConfigTriggered, audit.ResourceTypeScanConfig, sc.ID.String(), cause).
			WithResourceName(sc.Name).
			WithMessage("Run now refused: "+code).
			WithMetadata("refusal_code", code), sc, 0))
}

// sentTargets is how many targets a started run sends: its list, or for a
// scanner run without one what was resolved less what no scan zone covers.
func sentTargets(run *scanrun.Run) int {
	if ts := runTargetList(nil, run.Context); ts != nil {
		return len(ts)
	}
	n, _ := run.Context["resolved_target_count"].(int)
	if zones, ok := run.Context[runContextKeyZoneRouting].(map[string]any); ok {
		if u, ok := zones["uncovered_targets"].(int); ok {
			n -= u
		}
	}
	return max(n, 0)
}

// auditSelectionRefusal records a refused automatic run of a scan with a rule:
// what such a scan tried to send is traceable for every run, not only for the
// ones that started.
func (s *Service) auditSelectionRefusal(ctx context.Context, sc *scan.Scan, input TriggerScanExecInput, trace *selectionTrace, cause error) {
	code, _, ok := refusal(cause)
	if !ok || sc.AssetSelection == nil {
		return
	}
	s.logAudit(ctx, AuditContext{TenantID: sc.TenantID.String(), ActorID: input.TriggeredBy},
		trace.auditSelectionRun(NewFailureEvent(audit.ActionScanConfigTriggered, audit.ResourceTypeScanConfig, sc.ID.String(), cause).
			WithResourceName(sc.Name).
			WithMessage("Automatic run refused: "+code).
			WithMetadata("refusal_code", code), sc, 0))
}
