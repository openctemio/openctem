package closuremode

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type idleStore struct {
	vulnerability.ClosureProposalRepository
	pages    [][]vulnerability.IdleToolFinding
	calls    int
	recorded map[shared.ID][]vulnerability.ClosureProposalRecord
}

func (s *idleStore) WithdrawIdleToolProposalsForPlatform(context.Context, time.Time) (int, error) {
	return 0, nil
}

func (s *idleStore) IdleToolFindingsForPlatform(_ context.Context, _ time.Time, _ shared.ID, _ int) ([]vulnerability.IdleToolFinding, shared.ID, error) {
	page := s.pages[s.calls]
	s.calls++
	if s.calls == len(s.pages) {
		return page, shared.ID{}, nil
	}
	return page, shared.NewID(), nil
}

func (s *idleStore) RecordClosureProposals(_ context.Context, tenantID shared.ID, recs []vulnerability.ClosureProposalRecord) (int, error) {
	s.recorded[tenantID] = append(s.recorded[tenantID], recs...)
	return len(recs), nil
}

type modes map[string]tenant.ClosingMode

func (m modes) GetClosureSettings(_ context.Context, id string) (*tenant.ClosureSettings, error) {
	return &tenant.ClosureSettings{Mode: m[id]}, nil
}

// Proposed under auto and review, never closed; nothing with closing off; a
// page without a match does not end the pass.
func TestProposeIdleTools(t *testing.T) {
	auto, review, off := shared.NewID(), shared.NewID(), shared.NewID()
	find := func(tenantID shared.ID) vulnerability.IdleToolFinding {
		return vulnerability.IdleToolFinding{TenantID: tenantID, FindingID: shared.NewID(), Stopped: []string{"grype"},
			Idle: []vulnerability.IdleTool{{Tool: "trivy", LastRun: time.Now().Add(-40 * 24 * time.Hour)}}}
	}
	s := &idleStore{recorded: map[shared.ID][]vulnerability.ClosureProposalRecord{},
		pages: [][]vulnerability.IdleToolFinding{{find(auto), find(off)}, nil, {find(review), find(auto)}}}
	d := Decider{Repo: s, Log: logger.NewNop(), Settings: modes{auto.String(): tenant.ClosingModeAuto,
		review.String(): tenant.ClosingModeReview, off.String(): tenant.ClosingModeOff}}
	n, err := d.ProposeIdleTools(context.Background(), s, time.Now())
	if err != nil || n != 3 || len(s.recorded[auto]) != 2 || len(s.recorded[review]) != 1 || len(s.recorded[off]) != 0 {
		t.Fatalf("proposed %d (err %v): %v", n, err, s.recorded)
	}
	if ev := s.recorded[review][0].Evidence; ev["reason"] != vulnerability.ClosureReasonOtherToolsIdle {
		t.Fatalf("evidence %v", ev)
	}
}
