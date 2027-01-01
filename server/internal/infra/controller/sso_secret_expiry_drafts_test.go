package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

type sweepCalls struct {
	secrets, drafts int
	secretsFail     error
}

func (s *sweepCalls) SweepSecretExpiry(context.Context, time.Time) (int, error) {
	s.secrets++
	return 1, s.secretsFail
}

func (s *sweepCalls) SweepStaleDrafts(context.Context, time.Time) (int, error) {
	s.drafts++
	return 2, nil
}

// Each run also throws away stale setups, and a failed secret notice does not
// keep them.
func TestDraftSweep_After30Days(t *testing.T) {
	s := &sweepCalls{}
	c := NewSSOSecretExpiryController(s, time.Hour, logger.NewNop())
	c.SweepDraftsWith(s)

	n, err := c.Reconcile(context.Background())
	if err != nil || n != 3 || s.drafts != 1 {
		t.Fatalf("reconciled %d, %v; draft sweeps %d", n, err, s.drafts)
	}
	s.secretsFail = errors.New("boom")
	if _, err := c.Reconcile(context.Background()); err == nil || s.drafts != 2 {
		t.Fatalf("err %v, draft sweeps %d", err, s.drafts)
	}
}
