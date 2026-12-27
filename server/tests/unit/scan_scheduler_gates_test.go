package unit

import (
	"context"
	"sync"
	"testing"
	"time"

	scanservice "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanworkflow"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// onceClaimStore hands out its claims once and notes the settled ones.
type onceClaimStore struct {
	scan.ScheduleStore
	scans *mockScanRepo

	mu       sync.Mutex
	claims   []scan.ScheduleClaim
	advanced []scan.ScheduleClaim
}

func (s *onceClaimStore) WatchSchedule(context.Context, string, time.Duration) (time.Time, error) {
	return time.Now().Add(-time.Hour), nil
}

func (s *onceClaimStore) CountScheduledWithoutNextRun(context.Context) (int, []string, error) {
	return 0, nil, nil
}

func (s *onceClaimStore) ClaimDueScans(_ context.Context, req scan.ScheduleClaimRequest) ([]scan.ScheduleClaim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := min(req.Limit, len(s.claims))
	out := s.claims[:n]
	s.claims = s.claims[n:]
	return out, nil
}

func (s *onceClaimStore) GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*scan.Scan, error) {
	return s.scans.GetByTenantAndID(ctx, tenantID, id)
}

func (s *onceClaimStore) AdvanceServed(_ context.Context, c scan.ScheduleClaim, _ *time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advanced = append(s.advanced, c)
	return true, nil
}

// A scheduled start goes through the same gates as every trigger, in the
// scan's own organization: a refusal is a blocked run of the occurrence with
// its reason, nothing is dispatched, and the schedule moves on only after
// that. A claim that names another organization starts nothing.
func TestScanScheduler_StartsThroughTheTriggerGates(t *testing.T) {
	svc, deps := newTestScanService(scanservice.WithToolAvailability(noSensorAvailability{}))
	deps.toolRepo.addTool("nuclei", true)
	occurrence := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	due := func(name string) *scan.Scan {
		sc := createTestScanInRepo(deps, shared.NewID(), name, scan.ScanTypeSingle)
		owner := shared.NewID()
		sc.CreatedBy, sc.ScheduleType, sc.NextRunAt = &owner, scan.ScheduleDaily, &occurrence
		return sc
	}
	own, foreign := due("own"), due("foreign")
	store := &onceClaimStore{scans: deps.scanRepo, claims: []scan.ScheduleClaim{
		{ScanID: foreign.ID, TenantID: own.TenantID, Occurrence: occurrence, Attempt: 1},
		{ScanID: own.ID, TenantID: own.TenantID, Occurrence: occurrence, Attempt: 1},
	}}

	s := scanservice.NewScanScheduler(store, svc, scanservice.ScanSchedulerConfig{Workers: 1}, logger.NewNop())
	s.Start()
	settled := func() int {
		store.mu.Lock()
		defer store.mu.Unlock()
		return len(store.advanced)
	}
	for deadline := time.Now().Add(10 * time.Second); settled() == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	s.Stop()

	b := blockedRuns(deps, own.ID)
	if len(b) != 1 || b[0].RefusalCode != scanservice.CodeNoSensorForTool || b[0].TenantID != own.TenantID ||
		b[0].TriggerType != scanworkflow.TriggerTypeSchedule || b[0].ScheduledFor == nil || !b[0].ScheduledFor.Equal(occurrence) {
		t.Fatalf("blocked runs = %+v, want one %s for %s", b, scanservice.CodeNoSensorForTool, occurrence)
	}
	if dispatchedRuns(deps) != 0 || len(deps.commandRepo.commands) != 0 {
		t.Fatal("a refused scheduled start dispatched work")
	}
	if len(store.advanced) != 1 || store.advanced[0].ScanID != own.ID {
		t.Fatalf("settled = %+v, want only the scan's own occurrence", store.advanced)
	}
	if len(deps.runRepo.runs) != 1 {
		t.Fatalf("%d runs, want only the blocked one: the foreign claim must start nothing", len(deps.runRepo.runs))
	}
}

// A scheduled start whose scan has no owner, or whose owner left, is refused
// as a manual start of the same scan would be: nothing is dispatched and the
// occurrence becomes a blocked run that names the reason.
func TestScanScheduler_RefusesOwnerlessScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		owner bool
		want  string
	}{
		{"no owner", false, "SCAN_HAS_NO_OWNER"},
		{"owner left", true, "SCAN_OWNER_INACTIVE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, deps := newTestScanService()
			svc.SetOwnerActivity(fakeOwnerActivity{active: false})
			deps.toolRepo.addTool("nuclei", true)
			occurrence := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
			sc := createTestScanInRepo(deps, shared.NewID(), "ownerless", scan.ScanTypeSingle)
			sc.ScheduleType, sc.NextRunAt = scan.ScheduleDaily, &occurrence
			if tc.owner {
				sc.SetCreatedBy(shared.NewID())
			}
			store := &onceClaimStore{scans: deps.scanRepo, claims: []scan.ScheduleClaim{
				{ScanID: sc.ID, TenantID: sc.TenantID, Occurrence: occurrence, Attempt: 1},
			}}

			s := scanservice.NewScanScheduler(store, svc, scanservice.ScanSchedulerConfig{Workers: 1}, logger.NewNop())
			s.Start()
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
				store.mu.Lock()
				n := len(store.advanced)
				store.mu.Unlock()
				if n > 0 {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			s.Stop()

			b := blockedRuns(deps, sc.ID)
			if len(b) != 1 || b[0].RefusalCode != tc.want || b[0].ScheduledFor == nil || !b[0].ScheduledFor.Equal(occurrence) {
				t.Fatalf("blocked runs = %+v, want one %s for %s", b, tc.want, occurrence)
			}
			if dispatchedRuns(deps) != 0 || len(deps.commandRepo.commands) != 0 {
				t.Fatal("a refused scheduled start dispatched work")
			}
		})
	}
}
