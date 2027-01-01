package sla

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	sladom "github.com/openctemio/openctem/server/pkg/domain/sla"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type memRegressionStore struct {
	candidates []sladom.RegressionCandidate
	written    []sladom.RegressionRestart
}

func (m *memRegressionStore) LoadRegressionCandidates(context.Context, shared.ID, []shared.ID) ([]sladom.RegressionCandidate, error) {
	return m.candidates, nil
}

func (m *memRegressionStore) RestartSLA(_ context.Context, _ shared.ID, r sladom.RegressionRestart) (bool, error) {
	m.written = append(m.written, r)
	return true, nil
}

// A known exploited finding that comes back is due within the policy's cap,
// like any other new deadline of such a finding.
func TestRegressionAndPentest_ApplyKEVCap(t *testing.T) {
	tid := shared.NewID()
	kev, other := shared.NewID(), shared.NewID()
	store := &memRegressionStore{candidates: []sladom.RegressionCandidate{
		{FindingID: kev, PriorityClass: "P3", Severity: "low", InKEV: true},
		{FindingID: other, PriorityClass: "P3", Severity: "low"},
	}}
	r := NewRegressionRestarter(kevService(t, tid, nil), store, logger.NewNop())
	now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	if _, err := r.RestartForRegression(context.Background(), tid, []shared.ID{kev, other}, "scan"); err != nil {
		t.Fatal(err)
	}
	if len(store.written) != 2 {
		t.Fatalf("written = %d, want 2", len(store.written))
	}
	capped, plain := store.written[0], store.written[1]
	if want := now.Add(sladom.DefaultKEVCapDays * day); !capped.Deadline.Equal(want) || !capped.KEVCapped {
		t.Errorf("known exploited: deadline %v capped %v, want %v capped", capped.Deadline, capped.KEVCapped, want)
	}
	if !plain.Deadline.After(now.Add(sladom.DefaultKEVCapDays*day)) || plain.KEVCapped {
		t.Errorf("not known exploited: deadline %v capped %v, want the class window", plain.Deadline, plain.KEVCapped)
	}
}
