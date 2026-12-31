package coverage

import (
	"context"
	"fmt"
	"testing"
	"time"

	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/scope"
	covdom "github.com/openctemio/openctem/server/pkg/domain/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type blockedPairs struct {
	covdom.Planner
	n int
}

func (b *blockedPairs) MarkBlocked(_ context.Context, _ shared.ID, _ string, pairs map[shared.ID]string, _ time.Duration) error {
	b.n += len(pairs)
	return nil
}

type failingStarter struct{ err error }

func (f failingStarter) StartCoverage(context.Context, scanapp.CoverageInput) (*scanapp.CoverageResult, error) {
	return nil, f.err
}

// A refusal about the targets blocks the batch's pairs for hours; a scope
// check that could not be made leaves them due for the next pass.
func TestStartBatch_WaitsForTheScopeCheck(t *testing.T) {
	due := []covdom.DueTarget{root("a.example.com", false, 0, 0), root("b.example.com", false, 0, 0)}
	for name, c := range map[string]struct {
		err  error
		want int
	}{
		"refused":     {shared.NewDomainError("SCOPE_NO_ENTRY", "no scope entry", shared.ErrValidation), 2},
		"not checked": {fmt.Errorf("targets not checked: %w", scope.ErrDerivedUnavailable), 0},
	} {
		pairs := &blockedPairs{}
		s := &Service{logger: logger.NewNop(), planner: pairs, starter: failingStarter{c.err}}
		if n, err := s.startBatch(context.Background(), shared.NewID(), "resolve.dns", due, scanworkflow.DepthStandard, 24*time.Hour); n != 0 || err != nil || pairs.n != c.want {
			t.Errorf("%s: %d queued, %d blocked, want %d (%v)", name, n, pairs.n, c.want, err)
		}
	}
}
