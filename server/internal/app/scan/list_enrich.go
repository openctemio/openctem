package scan

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/scanrun"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The scan list shows each scan's real latest run (state, progress, refusal)
// and what the scan runs (its workflow's name). Both are read in batches for
// a page of scans, scoped to the caller's tenant.

// LastRun is a scan's latest run with its task counts (nil before any task
// was dispatched).
type LastRun struct {
	Run   *scanrun.Run
	Tasks *scanrun.TaskSummary
}

// Progress is how far a live run is, 0-100, in one unit: finished steps of
// the steps the run planned (the same figure the scan page and the run drawer
// show). Tasks are chunks inside a step and only stand in until the run has
// planned its steps.
func (l LastRun) Progress() int {
	if l.Run != nil && l.Run.TotalSteps > 0 {
		return min(100, l.Run.GetProgress())
	}
	if l.Tasks != nil && l.Tasks.Total > 0 {
		done := l.Tasks.Completed + l.Tasks.Failed + l.Tasks.Canceled
		return min(100, done*100/l.Tasks.Total)
	}
	return 0
}

// ProgressKnown says whether Progress has anything to count: a run that has
// planned no step and holds no task is not at 0, its progress is not known.
func (l LastRun) ProgressKnown() bool {
	return (l.Run != nil && l.Run.TotalSteps > 0) || (l.Tasks != nil && l.Tasks.Total > 0)
}

// runBatchReader reads runs by id for one tenant
// (postgres.ScanRunRepository).
type runBatchReader interface {
	ListByTenantAndIDs(ctx context.Context, tenantID shared.ID, ids []shared.ID) ([]*scanrun.Run, error)
}

// recentRunReader reads the latest runs of several scans for one tenant
// (postgres.ScanRunRepository).
type recentRunReader interface {
	RecentByScans(ctx context.Context, tenantID shared.ID, scanIDs []shared.ID, limit int) (map[shared.ID][]scanrun.RecentRun, error)
}

// RecentRunsLimit is how many of a scan's latest runs the list shows (the
// run dots and the success rate read the same window).
const RecentRunsLimit = 10

// RecentRuns returns the latest RecentRunsLimit runs of each scan, newest
// first, keyed by scan id. Only scans of tenantID are asked for, and the
// query is tenant-scoped too. Best-effort like LastRuns.
func (s *Service) RecentRuns(ctx context.Context, tenantID shared.ID, scans []*scan.Scan) map[shared.ID][]scanrun.RecentRun {
	reader, ok := s.runRepo.(recentRunReader)
	if !ok {
		return nil
	}
	ids := make([]shared.ID, 0, len(scans))
	for _, sc := range scans {
		if sc.TenantID == tenantID && sc.LastRunID != nil {
			ids = append(ids, sc.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	out, err := reader.RecentByScans(ctx, tenantID, ids, RecentRunsLimit)
	if err != nil {
		s.logger.Warn("failed to read the scans' recent runs", "error", err)
		return nil
	}
	return out
}

// templateNamer names templates a tenant may use
// (postgres.ScanWorkflowRepository).
type templateNamer interface {
	TemplateNames(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]string, error)
}

// LastRuns returns the latest run of each scan that has one, keyed by scan
// id. Best-effort: a read failure is logged and the list shows no run state
// rather than failing.
func (s *Service) LastRuns(ctx context.Context, tenantID shared.ID, scans []*scan.Scan) map[shared.ID]LastRun {
	reader, ok := s.runRepo.(runBatchReader)
	if !ok {
		return nil
	}
	ids := make([]shared.ID, 0, len(scans))
	byRun := make(map[shared.ID]shared.ID, len(scans))
	for _, sc := range scans {
		if sc.LastRunID != nil && sc.TenantID == tenantID {
			ids = append(ids, *sc.LastRunID)
			byRun[*sc.LastRunID] = sc.ID
		}
	}
	if len(ids) == 0 {
		return nil
	}
	runs, err := reader.ListByTenantAndIDs(ctx, tenantID, ids)
	if err != nil {
		s.logger.Warn("failed to read the scans' last runs", "error", err)
		return nil
	}
	var tasks map[shared.ID]scanrun.TaskSummary
	if tr, ok := s.commandRepo.(scanrun.TaskReader); ok {
		if tasks, err = tr.TaskSummaries(ctx, tenantID, ids); err != nil {
			s.logger.Warn("failed to read the scans' last run tasks", "error", err)
		}
	}
	out := make(map[shared.ID]LastRun, len(runs))
	for _, r := range runs {
		scanID, ok := byRun[r.ID]
		if !ok {
			continue
		}
		lr := LastRun{Run: r}
		if t, ok := tasks[r.ID]; ok {
			lr.Tasks = &t
		}
		out[scanID] = lr
	}
	return out
}

// ScanWorkflowNames returns the name of each workflow scan's template, keyed by
// template id. Best-effort like LastRuns.
func (s *Service) ScanWorkflowNames(ctx context.Context, tenantID shared.ID, scans []*scan.Scan) map[shared.ID]string {
	namer, ok := s.templateRepo.(templateNamer)
	if !ok {
		return nil
	}
	seen := map[shared.ID]bool{}
	var ids []shared.ID
	for _, sc := range scans {
		if sc.ScanWorkflowID != nil && !seen[*sc.ScanWorkflowID] {
			seen[*sc.ScanWorkflowID] = true
			ids = append(ids, *sc.ScanWorkflowID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	names, err := namer.TemplateNames(ctx, tenantID, ids)
	if err != nil {
		s.logger.Warn("failed to name the scans' workflows", "error", err)
		return nil
	}
	return names
}
