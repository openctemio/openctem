package aicheck

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/finding"
	aicheckdom "github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeFindings struct {
	in     finding.BulkDismissInput
	status finding.BulkUpdateStatusInput
	out    *finding.BulkDismissResult
	rows   []finding.BulkRowResult
}

func (f *fakeFindings) PreviewBulkDismiss(_ context.Context, in finding.BulkDismissInput) (*finding.BulkDismissResult, error) {
	f.in = in
	return f.out, nil
}

func (f *fakeFindings) BulkDismiss(_ context.Context, in finding.BulkDismissInput) (*finding.BulkDismissResult, error) {
	f.in = in
	return f.out, nil
}

func (f *fakeFindings) BulkUpdateFindingsStatus(_ context.Context, _ string, in finding.BulkUpdateStatusInput) (*finding.BulkUpdateResult, error) {
	f.status = in
	return &finding.BulkUpdateResult{Rows: f.rows}, nil
}

// A dismissal goes the existing way, with what the request itself may do, the
// same key when it is repeated, and the mark that it rests on an AI answer.
func TestFindingsDecider_Dismisses(t *testing.T) {
	a, b, d, check, bulk := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	f := &fakeFindings{out: &finding.BulkDismissResult{BulkID: bulk.String(), Decided: []string{a.String()},
		Skipped: []finding.BulkDismissSkip{{ID: b.String(), Reason: "pending_request"}}, Counts: finding.BulkDismissCounts{Decided: 1, Grouped: 1, Skipped: 1},
		StepUpRequired: true, NoteMinLength: 20}}
	c := Caller{Tenant: shared.NewID(), Person: shared.NewID(), ByAutomation: true}
	o := Order{Choice: aicheckdom.ChoiceFalsePositive, Note: "not there", ClosureReason: "detection_error", Check: check, Findings: []shared.ID{a, b, d}, Key: "ai-check:x", Model: "small-1"}
	came, err := NewFindingsDecider(f).Carry(t.Context(), c, o)
	require.NoError(t, err)
	require.Equal(t, []shared.ID{a}, came.Done)
	require.Equal(t, 1, came.Approval)
	require.Equal(t, map[shared.ID]string{b: "pending_request"}, came.Skipped)
	require.Equal(t, bulk, came.Bulk)
	require.True(t, came.StepUp)
	require.Equal(t, 20, came.NoteMin)
	require.Same(t, f.out, came.Dismissal)
	require.Equal(t, "ai-check:x", f.in.IdempotencyKey)
	require.NotEmpty(t, f.in.RequestHash)
	require.Equal(t, "false_positive", f.in.Status)
	require.True(t, f.in.ByAutomation)
	require.False(t, f.in.CanApprove)
	require.Equal(t, map[string]any{"ai_check_id": check.String(), "ai_model": "small-1"}, f.in.BasedOn)
	// The hash does not depend on the order of the findings, and does on the note.
	was := f.in.RequestHash
	o.Findings = []shared.ID{d, b, a}
	_, _ = NewFindingsDecider(f).Carry(t.Context(), c, o)
	require.Equal(t, was, f.in.RequestHash)
	o.Note = "another"
	_, _ = NewFindingsDecider(f).Carry(t.Context(), c, o)
	require.NotEqual(t, was, f.in.RequestHash)
}

// "Real" is the change of status that exists, with the permissions of the
// request: a finding that may not move is named, not counted as done.
func TestFindingsDecider_Confirms(t *testing.T) {
	a, b := shared.NewID(), shared.NewID()
	f := &fakeFindings{rows: []finding.BulkRowResult{{FindingID: b.String(), Outcome: finding.BulkRowFailed}}}
	c := Caller{Tenant: shared.NewID(), Person: shared.NewID(), StatusAllowed: true}
	came, err := NewFindingsDecider(f).Carry(t.Context(), c, Order{Choice: aicheckdom.ChoiceReal, Findings: []shared.ID{a, b}, Note: "seen"})
	require.NoError(t, err)
	require.Equal(t, []shared.ID{a}, came.Done)
	require.Equal(t, map[shared.ID]string{b: "failed"}, came.Skipped)
	require.Equal(t, "confirmed", f.status.Status)
	require.Equal(t, c.Person.String(), f.status.ActorID)
	require.True(t, f.status.HasStatusPermission)
	require.False(t, f.status.HasVerifyPermission)
	came, err = NewFindingsDecider(f).Try(t.Context(), c, Order{Choice: aicheckdom.ChoiceReal, Findings: []shared.ID{a, b}})
	require.NoError(t, err)
	require.Len(t, came.Done, 2)
}
