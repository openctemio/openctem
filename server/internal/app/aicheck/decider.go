package aicheck

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/finding"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Findings is the part of the findings service that carries out decisions.
type Findings interface {
	PreviewBulkDismiss(ctx context.Context, in finding.BulkDismissInput) (*finding.BulkDismissResult, error)
	BulkDismiss(ctx context.Context, in finding.BulkDismissInput) (*finding.BulkDismissResult, error)
	BulkUpdateFindingsStatus(ctx context.Context, tenantID string, in finding.BulkUpdateStatusInput) (*finding.BulkUpdateResult, error)
}

type findingsDecider struct{ findings Findings }

// NewFindingsDecider decides through the dismissal and the change of status of
// several findings: their rights, limits, approvals, sign-in check and undo.
func NewFindingsDecider(f Findings) Decider { return findingsDecider{f} }

func (d findingsDecider) Try(ctx context.Context, c Caller, o Order) (Came, error) {
	if o.Choice == aicheckdom.ChoiceReal {
		return Came{Done: o.Findings}, nil
	}
	out, err := d.findings.PreviewBulkDismiss(ctx, dismissal(c, o))
	if err != nil {
		return Came{}, err
	}
	came, err := cameOf(out)
	if err != nil {
		return Came{}, err
	}
	// A preview names at most 50 findings, and counts them all.
	came.Done = o.Findings[:min(out.Counts.Decided, len(o.Findings))]
	return came, nil
}

func (d findingsDecider) Carry(ctx context.Context, c Caller, o Order) (Came, error) {
	if o.Choice == aicheckdom.ChoiceReal {
		return d.confirm(ctx, c, o)
	}
	out, err := d.findings.BulkDismiss(ctx, dismissal(c, o))
	if err != nil {
		return Came{}, err
	}
	return cameOf(out)
}

func dismissal(c Caller, o Order) finding.BulkDismissInput {
	return finding.BulkDismissInput{
		TenantID: c.Tenant, UserID: c.Person, FindingIDs: o.Findings,
		Status: string(vulnerability.FindingStatusFalsePositive), ClosureReason: o.ClosureReason, Note: o.Note,
		IdempotencyKey: o.Key, RequestHash: hashText(setHash(o.Findings), o.Note, o.ClosureReason),
		CanApprove: c.CanApprove, ByAutomation: c.ByAutomation, Audit: c.Audit,
		BasedOn: map[string]any{"ai_check_id": o.Check.String(), "ai_model": o.Model}, Origin: "AI check",
	}
}

func cameOf(out *finding.BulkDismissResult) (Came, error) {
	came := Came{Skipped: map[shared.ID]string{}, StepUp: out.StepUpRequired, NoteMin: out.NoteMinLength, Approval: out.Counts.Grouped, Dismissal: out}
	for _, s := range out.Decided {
		id, err := shared.IDFromString(s)
		if err != nil {
			return Came{}, err
		}
		came.Done = append(came.Done, id)
	}
	for _, s := range out.Skipped {
		id, err := shared.IDFromString(s.ID)
		if err != nil {
			return Came{}, err
		}
		came.Skipped[id] = s.Reason
	}
	if out.BulkID != "" {
		id, err := shared.IDFromString(out.BulkID)
		if err != nil {
			return Came{}, err
		}
		came.Bulk = id
	}
	return came, nil
}

func (d findingsDecider) confirm(ctx context.Context, c Caller, o Order) (Came, error) {
	ids := make([]string, len(o.Findings))
	for i, f := range o.Findings {
		ids[i] = f.String()
	}
	out, err := d.findings.BulkUpdateFindingsStatus(ctx, c.Tenant.String(), finding.BulkUpdateStatusInput{
		FindingIDs: ids, Status: string(vulnerability.FindingStatusConfirmed), Resolution: o.Note, ActorID: c.Person.String(),
		HasStatusPermission: c.StatusAllowed, HasVerifyPermission: c.Verifies, HasFixApplyPermission: c.AppliesFixes, HasApprovePermission: c.CanApprove,
		// A decision on the answers of a check is not counted.
		BulkLimit: finding.BulkLimit{CountedElsewhere: true},
	})
	if err != nil {
		return Came{}, err
	}
	came := Came{Skipped: map[shared.ID]string{}}
	for _, r := range out.Rows {
		id, err := shared.IDFromString(r.FindingID)
		if err != nil {
			return Came{}, err
		}
		came.Skipped[id] = r.Outcome
	}
	// The rows name every finding that was not changed.
	for _, f := range o.Findings {
		if _, not := came.Skipped[f]; !not {
			came.Done = append(came.Done, f)
		}
	}
	return came, nil
}
