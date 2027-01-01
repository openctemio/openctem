package finding

// Undo of a severity change (docs/specs/ai-acts.md, "Undo"). A call that
// changes a severity changes nothing else, so its record is taken back here
// alone, by the same rules as a severity change on the findings page: what
// lowers the severity again goes through the approval policy.

import (
	"context"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/approvalpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// severityUndo is the way back of one severity change.
type severityUndo struct {
	SeverityPlan
	// restore: no override stood before, so the override ends and the severity
	// the scanners report now applies.
	restore bool
	policy  policyEvaluation
}

// planSeverityUndo decides how the change is taken back. A result other than
// "" says why it is not written now.
func (s *VulnerabilityService) planSeverityUndo(ctx context.Context, in UndoInput, r vulnerability.AIChangeRecord,
	f *vulnerability.Finding, rights UndoRights,
) (severityUndo, string, error) {
	back := severityUndo{SeverityPlan: SeverityPlan{Finding: f, To: r.OldSeverity}, restore: !r.OldOverride}
	if back.restore {
		back.To = f.SourceSeverity()
	}
	if s.severityRequests != nil {
		pending, err := s.severityRequests.Pending(ctx, in.TenantID, f.ID())
		switch {
		case err != nil:
			return back, "", err
		case pending != nil && pending.UndoChangeID != nil && *pending.UndoChangeID == r.ID:
			return back, UndoWaiting, nil
		case pending != nil:
			return back, UndoRequestOpen, nil
		}
	}
	if !vulnerability.IsSeverityDowngrade(f.Severity(), back.To) {
		return back, "", nil
	}
	var err error
	back.policy, err = s.evaluateFindingRequest(ctx, f, approvalpolicy.KindFalsePositive, in.ActorID, false, rights.Approve)
	back.Waits = err == nil && !back.policy.result.SinglePerson()
	return back, "", err
}

// undoSeverity takes the change back, or files the request for it.
func (s *VulnerabilityService) undoSeverity(ctx context.Context, in UndoInput, r vulnerability.AIChangeRecord,
	f *vulnerability.Finding, rights UndoRights,
) (string, error) {
	back, result, err := s.planSeverityUndo(ctx, in, r, f, rights)
	if err != nil || result != "" {
		return result, err
	}
	ctx = vulnerability.WithoutAIChange(ctx)
	actx := audit.AuditContext{TenantID: in.TenantID.String(), ActorID: in.ActorID.String()}
	if back.Waits {
		id := r.ID
		_, err := s.requestSeverityChange(ctx, f, back.To, back.restore, undoReason, in.ActorID, back.policy, &id, actx)
		if errors.Is(err, vulnerability.ErrPendingRequestExists) {
			// Filed by somebody since it was read: look again.
			return "", vulnerability.ErrUndoNotApplied
		}
		return UndoWaiting, err
	}

	w, err := s.severityWriter()
	if err != nil {
		return "", err
	}
	previous := f.Severity()
	if back.restore {
		f.RestoreSourceSeverity()
	} else if err := f.ReinstateSeverityOverride(back.To, undoReason, in.ActorID, time.Now()); err != nil {
		return "", err
	}
	lower := vulnerability.IsSeverityDowngrade(previous, f.Severity())
	s.recomputePriority(ctx, f, lower)
	write := vulnerability.WithAIUndo(ctx, vulnerability.AIUndo{TenantID: in.TenantID, ChangeID: r.ID, FindingID: f.ID(), ActorID: in.ActorID})
	if f.HasRowVersion() {
		// Whoever set or ended an override at the same severity counts too.
		write = vulnerability.WithExpectedRowVersion(write, f.ID(), f.RowVersion())
	}
	err = w.SaveSeverityDecision(write, f, previous, lower)
	var moved *vulnerability.FindingConflictError
	switch {
	case errors.As(err, &moved), errors.Is(err, vulnerability.ErrSeverityChangeConflict):
		return "", vulnerability.ErrUndoNotApplied
	case err != nil:
		return "", err
	}
	s.recordSeverityChanged(ctx, f, previous, undoReason, in.ActorID, nil, actx)
	return UndoDone, nil
}
