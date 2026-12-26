package unit

// A failed dashboard read is named, never shown as zeros
// (docs/specs/dashboard-read-errors.md).

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func unavailableOf(t *testing.T, repo *mockDashboardRepo, svc *module.DashboardService) []string {
	t.Helper()
	stats, err := svc.GetStats(context.Background(), shared.NewID())
	if err != nil {
		t.Fatalf("a failed read must not fail the call: %v", err)
	}
	got := append([]string{}, stats.Unavailable...)
	sort.Strings(got)
	return got
}

func TestDashboardService_GetStats_FailedReadsAreNamed(t *testing.T) {
	t.Parallel()

	t.Run("the batched read fails", func(t *testing.T) {
		repo := newMockDashboardRepo()
		repo.getAllStatsErr = errors.New("db down: password=hunter2")
		repo.findingTrend = sampleTrend()
		got := unavailableOf(t, repo, newTestDashboardService(repo))
		want := "assets,findings,recent_activity,repositories"
		if strings.Join(got, ",") != want {
			t.Errorf("unavailable = %v, want %s (the trend was still read)", got, want)
		}
	})

	t.Run("the trend read fails alone", func(t *testing.T) {
		repo := newMockDashboardRepo()
		repo.allStats = sampleAllStats()
		repo.getFindingTrendErr = errors.New("trend failure")
		svc := newTestDashboardService(repo)
		stats, err := svc.GetStats(context.Background(), shared.NewID())
		if err != nil {
			t.Fatal(err)
		}
		if len(stats.Unavailable) != 1 || stats.Unavailable[0] != "finding_trend" {
			t.Errorf("unavailable = %v, want [finding_trend]", stats.Unavailable)
		}
		if stats.AssetCount != sampleAssetStats().Total || stats.FindingCount != sampleFindingStats().Total {
			t.Errorf("the other figures must be the real ones, got assets %d findings %d", stats.AssetCount, stats.FindingCount)
		}
	})

	t.Run("a scoped activity read fails alone", func(t *testing.T) {
		repo := newMockDashboardRepo()
		repo.allStats = sampleAllStats()
		repo.findingTrend = sampleTrend()
		repo.getRecentActivityErr = errors.New("activity failure")
		svc := module.NewDashboardService(repo, logger.NewNop())
		svc.SetDataScope(datascope.New(scopeRowsFromMock{ac: &mockAccessControlRepo{}},
			func(context.Context) datascope.Caller {
				return datascope.Caller{UserID: "00000000-0000-0000-0000-0000000000bb"}
			}, logger.NewNop()))
		got := unavailableOf(t, repo, svc)
		if strings.Join(got, ",") != "recent_activity" {
			t.Errorf("unavailable = %v, want [recent_activity]", got)
		}
	})

	t.Run("everything read leaves an empty list, not nil", func(t *testing.T) {
		repo := newMockDashboardRepo()
		repo.allStats = sampleAllStats()
		repo.findingTrend = sampleTrend()
		stats, err := newTestDashboardService(repo).GetStats(context.Background(), shared.NewID())
		if err != nil {
			t.Fatal(err)
		}
		if stats.Unavailable == nil || len(stats.Unavailable) != 0 {
			t.Errorf("unavailable = %#v, want an empty non-nil list", stats.Unavailable)
		}
	})
}
