package aitriage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type failingEnqueuer struct{ err error }

func (f failingEnqueuer) EnqueueAITriage(context.Context, string, string, string, time.Duration) error {
	return f.err
}

// A triage job that cannot be queued is marked failed, so it does not stay
// pending; when that write fails too, the caller gets both errors instead of
// the queue error alone.
func TestAITriage_EnqueueFailure_MarksJobFailedOrReportsWhyNot(t *testing.T) {
	ctx := context.Background()
	errQueue := errors.New("queue unavailable")

	t.Run("row marked failed", func(t *testing.T) {
		h := newEgressHarness(t)
		h.svc.SetJobEnqueuer(failingEnqueuer{err: errQueue})
		f := h.finding(t, vulnerability.FindingSourceDAST, nil)

		_, err := h.svc.RequestTriage(ctx, TriageRequest{TenantID: h.tenantID.String(), FindingID: f.ID().String(), TriageType: "manual"})
		require.ErrorIs(t, err, errQueue)
		require.Len(t, h.triage.rows, 1)
		for _, r := range h.triage.rows {
			require.Equal(t, aitriagedom.TriageStatusFailed, r.Status())
		}
	})

	t.Run("failed write surfaces with the queue error", func(t *testing.T) {
		h := newEgressHarness(t)
		h.svc.SetJobEnqueuer(failingEnqueuer{err: errQueue})
		errWrite := errors.New("database unavailable")
		h.triage.updateErr = errWrite
		f := h.finding(t, vulnerability.FindingSourceDAST, nil)

		_, err := h.svc.RequestTriage(ctx, TriageRequest{TenantID: h.tenantID.String(), FindingID: f.ID().String(), TriageType: "manual"})
		require.ErrorIs(t, err, errQueue)
		require.ErrorIs(t, err, errWrite, "the failed status write must not be dropped")
	})
}
