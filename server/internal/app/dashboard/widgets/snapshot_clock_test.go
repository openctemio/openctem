package widgets

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A snapshot stamped while the server clock briefly ran hours ahead (a
// virtual machine's clock stepped forward and back) carries a computed time
// in the future. Served as is, the page reads "Updated in 3h" until real
// time passes that stamp, and the refresher leaves it alone just as long.
// Opening the dashboard computes it again; a stamp within the clock
// tolerance is still served.
func TestRead_SnapshotFromTheFutureIsRecomputed(t *testing.T) {
	tenant, user := shared.NewID(), shared.NewID()
	d, err := dashboard.NewOrgDashboard(tenant, "CTEM", "", 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := dashboardapp.Caller{TenantID: tenant, UserID: user}
	now := time.Date(2026, 12, 3, 11, 39, 0, 0, time.UTC)
	built := now.Add(-time.Hour)
	stored := func(at time.Time) *dashboard.Snapshot {
		raw, err := json.Marshal(DashboardData{DashboardID: d.ID().String(), Scope: "organization", FactsBuiltAt: &built, ComputedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return &dashboard.Snapshot{
			TenantID: tenant, DashboardID: d.ID(), Kind: d.Kind(), OwnerID: d.UserID(),
			ScopeKey: orgScopeKey, LayoutHash: layoutHash(d.Widgets()), Data: raw, ComputedAt: at,
		}
	}
	read := func(snaps *storedSnapshots) *DashboardData {
		t.Helper()
		s := &Service{facts: &builtFacts{builtAt: &built}, limiter: newLimiter(1, 1, 1), logger: logger.NewNop(), now: func() time.Time { return now }}
		s.snapshots = snaps
		out, err := s.read(context.Background(), c, d, orgScope(tenant), false)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Stamped 2h17m ahead (the live case): computed again with the real time.
	snaps := &storedSnapshots{snap: stored(now.Add(2*time.Hour + 17*time.Minute))}
	out := read(snaps)
	if out.ComputedAt.After(now) {
		t.Errorf("computed_at = %v, after now %v: the future snapshot was served", out.ComputedAt, now)
	}
	if snaps.puts != 1 || snaps.snap.ComputedAt.After(now) {
		t.Errorf("stored %d times with computed_at %v, want 1 store at or before %v", snaps.puts, snaps.snap.ComputedAt, now)
	}

	// A small skew between replicas is not a reason to recompute.
	near := now.Add(30 * time.Second)
	snaps = &storedSnapshots{snap: stored(near)}
	out = read(snaps)
	if snaps.puts != 0 || !out.ComputedAt.Equal(near) {
		t.Errorf("snapshot within the clock tolerance: puts = %d, computed_at = %v, want 0 and %v", snaps.puts, out.ComputedAt, near)
	}
}

func (f *builtFacts) OutOfScopeOpen(context.Context, dashboard.ReadScope) (dashboard.OutOfScopeCounts, error) {
	return dashboard.OutOfScopeCounts{}, nil
}
