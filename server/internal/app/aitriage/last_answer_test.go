package aitriage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// docs/specs/ai-triage-failed-try.md: the last good answer comes with a newer
// run that waits, runs or failed.
func TestLatest_TheLastAnswerStays(t *testing.T) {
	h := newEgressHarness(t)
	person := shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	latest := func() *TriageResultResponse {
		t.Helper()
		r, err := h.svc.GetLatestTriageByFinding(context.Background(), h.tenantID.String(), f.ID().String(), person)
		require.NoError(t, err)
		return r
	}
	first, err := h.press(f, person, false)
	require.NoError(t, err)
	require.Nil(t, latest().LastAnswer, "nothing answered yet")
	h.answer(t, first, f)
	require.Equal(t, first.JobID, latest().ID)
	require.Nil(t, latest().LastAnswer, "the newest run is the answer")

	second, err := h.press(f, person, true)
	require.NoError(t, err)
	got := latest()
	require.Equal(t, second.JobID, got.ID)
	require.NotNil(t, got.LastAnswer, "a newer run waits")
	require.Equal(t, first.JobID, got.LastAnswer.ID)
	require.NotNil(t, got.LastAnswer.CompletedAt)

	row, err := h.triage.GetByID(context.Background(), h.tenantID, shared.MustIDFromString(second.JobID))
	require.NoError(t, err)
	require.NoError(t, row.MarkFailed(FailAuth))
	got = latest()
	require.Equal(t, string(aitriagedom.TriageStatusFailed), got.Status)
	require.Equal(t, FailAuth, got.ErrorCode)
	require.NotNil(t, got.LastAnswer, "a newer run failed")
	require.Equal(t, first.JobID, got.LastAnswer.ID)
}
