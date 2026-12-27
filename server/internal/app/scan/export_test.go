package scan

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/assetgroup"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/tool"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Test hooks for the external scan_test package, whose DB tests import
// infra/postgres (which imports this package, so they cannot be internal).

// NewGroupResolverForTest builds a Service that only resolves scan targets:
// the given exclusions (nil: none), no ownership refusal, an actor who may
// scan everything.
func NewGroupResolverForTest(groups assetgroup.Repository, exclusions ScopeExclusionFilter) *Service {
	return allowAllChecks(&Service{assetGroupRepo: groups, scopeExclusions: exclusions, logger: logger.NewNop()})
}

// ResolvedForTest is what resolveScanTargets and recordResolvedTargets give.
type ResolvedForTest struct {
	Targets       []string
	ExcludedNames []string
	Archived      int
	RunContext    map[string]any
}

// ResolveScanTargetsForTest runs resolveScanTargets and records the result
// in a run context the way a trigger does.
func (s *Service) ResolveScanTargetsForTest(ctx context.Context, sc *scan.Scan) (*ResolvedForTest, error) {
	r, err := s.resolveScanTargets(ctx, sc)
	if err != nil {
		return nil, err
	}
	out := &ResolvedForTest{Targets: r.Targets, ExcludedNames: r.ExcludedNames, Archived: r.Archived, RunContext: map[string]any{}}
	if len(r.Targets) > 0 || r.Incompatible > 0 {
		if err := recordResolvedTargets(sc, r, out.RunContext); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// WithToolRepoForTest sets the tool repository the scanner type gate reads.
func (s *Service) WithToolRepoForTest(repo tool.Repository) *Service {
	s.toolRepo = repo
	return s
}

// StartForTest starts one scheduled run (Service.TriggerScan in production).
type StartForTest func(context.Context, TriggerScanExecInput) (*scanrun.Run, error)

// NewSchedulerForTest builds a scheduler whose starts are done by start. Its
// service only records blocked runs and outcomes.
func NewSchedulerForTest(store scan.ScheduleStore, scans scan.Repository, runs scanrun.RunRepository, workers int, drain time.Duration, start StartForTest) *ScanScheduler {
	svc := &Service{scanRepo: scans, runRepo: runs, logger: logger.NewNop()}
	s := NewScanScheduler(store, svc, ScanSchedulerConfig{Workers: workers}, logger.NewNop())
	s.start, s.drain = start, drain
	return s
}

// PollForTest is one tick: every due occurrence is claimed and settled.
func (s *ScanScheduler) PollForTest() {
	if s.ticker == nil {
		s.ticker = time.NewTicker(time.Hour)
	}
	s.tick()
	s.drainDue()
	s.starts.Wait()
}

// RefuseForTest records a refused scheduled start the way TriggerScan does.
func (s *ScanScheduler) RefuseForTest(ctx context.Context, in TriggerScanExecInput, sc *scan.Scan, cause error) {
	s.scanService.recordBlockedRun(ctx, sc, in, scanworkflow.TriggerTypeSchedule, cause)
}

// NewScanEditorForTest builds a Service that edits stored scans and resolves
// their targets with the given act scope; every other target check allows.
func NewScanEditorForTest(scans scan.Repository, groups assetgroup.Repository, act ActScopeChecker) *Service {
	return allowAllChecks(&Service{scanRepo: scans, assetGroupRepo: groups, actScope: act, logger: logger.NewNop()})
}
