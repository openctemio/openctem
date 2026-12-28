package aitriage

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// sentAnswers records what was kept, and how many calls the model had by then.
type sentAnswers struct {
	*fakeAnswers
	h     *egressHarness
	kept  []aitriagedom.Settings
	calls []int
	fails error
}

func (s *sentAnswers) KeepSent(_ context.Context, _, _ shared.ID, with aitriagedom.Settings) error {
	s.kept, s.calls = append(s.kept, with), append(s.calls, s.h.llm.calls)
	return s.fails
}

func sentRig(t *testing.T) (*egressHarness, *sentAnswers) {
	h, a, _, _ := answersRig(t)
	s := &sentAnswers{fakeAnswers: a, h: h}
	h.svc.SetAnswers(s)
	return h, s
}

// What an answer is made with is kept before the question is sent, and holds
// nothing of the finding.
func TestAnswerSettings_StoredBeforeTheCall(t *testing.T) {
	h, s := sentRig(t)
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	r, err := h.press(f, shared.NewID(), false)
	require.NoError(t, err)
	h.answer(t, r, f)
	require.NotEmpty(t, s.kept)
	require.Equal(t, 0, s.calls[0], "kept before the model was called")
	got := s.kept[0]
	require.NotEmpty(t, got.Product)
	require.NotEmpty(t, got.Provider)
	require.NotEmpty(t, got.Model)
	require.NotEmpty(t, got.Ceiling)
	require.Contains(t, got.Masked, "secrets")
	text, err := json.Marshal(got)
	require.NoError(t, err)
	require.NotContains(t, string(text), f.Title())
}

func TestAnswerSettings_NotStoredNothingSent(t *testing.T) {
	h, s := sentRig(t)
	s.fails = errors.New("no database")
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	r, err := h.press(f, shared.NewID(), false)
	require.NoError(t, err)
	_ = h.svc.ProcessTriage(context.Background(), shared.MustIDFromString(r.JobID), h.tenantID, f.ID())
	require.Len(t, s.kept, 1)
	require.Zero(t, h.llm.calls)
}
