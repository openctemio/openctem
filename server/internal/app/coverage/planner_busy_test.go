package coverage

import (
	"context"
	"testing"
	"time"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	covdom "github.com/openctemio/openctem/server/pkg/domain/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type blockCalls struct {
	covdom.Planner
	calls   int
	blocked map[shared.ID]string
	recheck time.Duration
}

func (b *blockCalls) MarkBlocked(_ context.Context, _ shared.ID, _ string, pairs map[shared.ID]string, recheck time.Duration) error {
	b.calls++
	b.blocked, b.recheck = pairs, recheck
	return nil
}

type busyStarter struct{ res *scanapp.CoverageResult }

func (b busyStarter) StartCoverage(context.Context, scanapp.CoverageInput) (*scanapp.CoverageResult, error) {
	return b.res, scanapp.ErrCoverageBusy
}

// While the capability's previous run is active, the targets the gate refused
// are still blocked with their code; the others stay due.
func TestStartBatch_BusyKeepsRefusals(t *testing.T) {
	var due []covdom.DueTarget
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"} {
		due = append(due, root(n, false, 0, 0))
	}
	pairs := &blockCalls{}
	s := &Service{logger: logger.NewNop(), planner: pairs, starter: busyStarter{&scanapp.CoverageResult{
		Refused: []scanapp.RefusedTarget{{Target: "b.example.com", Code: "shared_network"}, {Target: "D.example.com"}},
	}}}
	n, err := s.startBatch(context.Background(), shared.NewID(), "resolve.dns", due, scanworkflow.DepthStandard, 24*time.Hour)
	if n != 0 || err != nil {
		t.Fatalf("queued %d, err %v; want nothing queued", n, err)
	}
	want := map[shared.ID]string{due[1].AssetID: "shared_network", due[3].AssetID: "refused"}
	if len(pairs.blocked) != len(want) || pairs.recheck != BlockedRecheck {
		t.Fatalf("blocked %v (recheck %v), want %v after %v", pairs.blocked, pairs.recheck, want, BlockedRecheck)
	}
	for id, code := range want {
		if pairs.blocked[id] != code {
			t.Errorf("pair %s = %q, want %q", id, pairs.blocked[id], code)
		}
	}
}

// Busy with no refusal writes nothing, with or without a result.
func TestStartBatch_BusyWithoutRefusalsWritesNothing(t *testing.T) {
	due := []covdom.DueTarget{root("a.example.com", false, 0, 0)}
	for name, res := range map[string]*scanapp.CoverageResult{"no result": nil, "no refusal": {}} {
		pairs := &blockCalls{}
		s := &Service{logger: logger.NewNop(), planner: pairs, starter: busyStarter{res}}
		n, err := s.startBatch(context.Background(), shared.NewID(), "resolve.dns", due, scanworkflow.DepthStandard, 24*time.Hour)
		if n != 0 || err != nil || pairs.calls != 0 {
			t.Errorf("%s: queued %d, err %v, %d writes; want nothing", name, n, err, pairs.calls)
		}
	}
}
