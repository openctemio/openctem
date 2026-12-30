package integration

// The coverage batch rule (research/331 D3, RFC-093): a due batch starts
// when it fills one task of the capability's tool, when it holds a pair never
// tried before, or when its oldest pair has waited a tenth of the cadence (at
// most 6 h). Until then it stays due and collects the pairs that fall due
// meanwhile.

import (
	"context"
	"fmt"
	"testing"
	"time"

	coverageapp "github.com/openctemio/openctem/server/internal/app/coverage"
	scanapp "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func newBatchingRig(t *testing.T) (*covRig, v2Tenant, *fakeStarter) {
	t.Helper()
	g := newCovRig(t)
	a := g.r.newTenant()
	g.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern) VALUES ($1, 'domain', '*.batch.test')`, a.tenant)
	f := &fakeStarter{t: t, calls: map[string][]string{}, runs: map[string]shared.ID{}}
	f.execRun = func(id shared.ID) {
		g.exec(`INSERT INTO scan_runs (id, tenant_id, trigger_type, status, kind) VALUES ($1, $2, 'manual', 'running', 'system')`, id, a.tenant)
	}
	g.svc.EnablePlanning(g.repo, f, coverageapp.GovernanceSwitch{Modes: fixedMode{m: scangov.ModeOff}},
		coverageapp.Config{FillBatches: true})
	return g, a, f
}

func TestAssetCoverage_SmallBatchWaitsForTheBound(t *testing.T) {
	g, a, f := newBatchingRig(t)
	ctx := context.Background()
	for i := range 3 {
		g.asset(a, fmt.Sprintf("n%d.batch.test", i), "subdomain", "", "")
	}
	f.busy = map[string]bool{"resolve.dns": true}
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	// Tried before, and due again.
	g.exec(`UPDATE asset_coverage SET last_attempt_at = now() - interval '1 day', next_due_at = now()
		WHERE tenant_id = $1 AND capability = 'resolve.dns'`, a.tenant)
	f.busy = nil
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	if n := len(f.calls["resolve.dns"]); n != 0 {
		t.Fatalf("3 pairs due again started a run of %d targets; want the batch to wait", n)
	}
	var due int
	if err := g.r.db.QueryRow(`SELECT count(*) FROM asset_coverage WHERE tenant_id = $1 AND capability = 'resolve.dns' AND state = 'due'`,
		a.tenant.String()).Scan(&due); err != nil {
		t.Fatal(err)
	}
	if due != 3 {
		t.Fatalf("held pairs: %d due, want 3 (held, not blocked or paused)", due)
	}

	// Daily DNS: the bound is a tenth of a day. Once the oldest pair has
	// waited that long, the batch goes with every pair it has.
	g.exec(`UPDATE asset_coverage SET next_due_at = now() - interval '2 hours 30 minutes'
		WHERE tenant_id = $1 AND capability = 'resolve.dns' AND asset_id = (
			SELECT asset_id FROM asset_coverage WHERE tenant_id = $1 AND capability = 'resolve.dns' ORDER BY asset_id LIMIT 1)`, a.tenant)
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	if n := len(f.calls["resolve.dns"]); n != 3 {
		t.Fatalf("after the bound the run carried %d targets, want 3", n)
	}
}

// A pair never tried before starts on the next pass and takes the due pairs
// with it. One the gate refused before it ever ran waits like the others: its
// recheck must not start a run of its own each time.
func TestAssetCoverage_NewPairStartsAtOnce(t *testing.T) {
	g, a, f := newBatchingRig(t)
	ctx := context.Background()
	again := g.asset(a, "again.batch.test", "subdomain", "", "")
	f.busy = map[string]bool{"resolve.dns": true}
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	g.exec(`UPDATE asset_coverage SET state = 'blocked', reason = 'out_of_scope', next_due_at = now()
		WHERE tenant_id = $1 AND capability = 'resolve.dns' AND asset_id = $2`, a.tenant, again)
	f.busy = nil
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	if n := len(f.calls["resolve.dns"]); n != 0 {
		t.Fatalf("the recheck of a refused pair started a run of %d targets; want it to wait for a batch", n)
	}
	g.asset(a, "new.batch.test", "subdomain", "", "")
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	if got := f.calls["resolve.dns"]; len(got) != 2 {
		t.Fatalf("the run of a new asset carried %v, want it and the pair already due", got)
	}
}

// 10,000 assets added at once: full batches, never more than the daily
// budget, no target twice, one run per capability at a time.
func TestAssetCoverage_TenThousandNewAssetsStayInTheBudget(t *testing.T) {
	g, a, f := newBatchingRig(t)
	ctx := context.Background()
	g.exec(`INSERT INTO assets (tenant_id, name, asset_type)
		SELECT $1, 'h' || i || '.batch.test', 'subdomain' FROM generate_series(1, 10000) i`, a.tenant)
	seen := map[string]int{}
	runs, passes, started := 0, 0, 0
	var slowest time.Duration
	for ; passes < 200; passes++ {
		t0 := time.Now()
		if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
			t.Fatal(err)
		}
		slowest = max(slowest, time.Since(t0))
		n := 0
		for capability, targets := range f.calls {
			if len(targets) > coverageapp.DefaultBatch {
				t.Fatalf("%s: a run of %d targets, want at most %d", capability, len(targets), coverageapp.DefaultBatch)
			}
			if len(targets) > 0 {
				runs++
			}
			for _, target := range targets {
				seen[capability+" "+target]++
			}
			n += len(targets)
		}
		if n == 0 {
			break
		}
		started += n
		f.calls = map[string][]string{}
	}
	var attempts int
	if err := g.r.db.QueryRowContext(ctx, `SELECT count(*) FROM asset_coverage WHERE tenant_id = $1 AND last_attempt_at IS NOT NULL`,
		a.tenant.String()).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d passes, %d runs, %d targets started, slowest pass %s", passes, runs, started, slowest.Round(time.Millisecond))
	if started != coverageapp.DefaultDailyBudget || attempts != started {
		t.Errorf("%d targets started, %d attempts recorded, want the daily budget of %d", started, attempts, coverageapp.DefaultDailyBudget)
	}
	if runs > coverageapp.DefaultDailyBudget/coverageapp.DefaultBatch+len(f.runs) {
		t.Errorf("%d runs for %d targets", runs, started)
	}
	for k, n := range seen {
		if n > 1 {
			t.Fatalf("%s was started %d times", k, n)
		}
	}
}

func TestAssetCoverage_BatchThatFillsATaskStartsAtOnce(t *testing.T) {
	g, a, f := newBatchingRig(t)
	ctx := context.Background()
	chunk := scanapp.CoverageChunkSize("resolve.dns")
	if chunk < 2 {
		t.Fatalf("resolve.dns chunk size %d; the test needs a list tool", chunk)
	}
	for i := range chunk {
		g.asset(a, fmt.Sprintf("f%d.batch.test", i), "subdomain", "", "")
	}
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	if n := len(f.calls["resolve.dns"]); n != chunk {
		t.Fatalf("a batch of %d (one full task) started %d targets, want all at once", chunk, n)
	}
}

// Without FillBatches (the default of the planner's Config) a single due
// pair starts at once, as before.
func TestAssetCoverage_WithoutFillBatchesStartsAtOnce(t *testing.T) {
	g := newCovRig(t)
	ctx := context.Background()
	a := g.r.newTenant()
	g.exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern) VALUES ($1, 'domain', '*.batch.test')`, a.tenant)
	f := &fakeStarter{t: t, calls: map[string][]string{}, runs: map[string]shared.ID{}}
	f.execRun = func(id shared.ID) {
		g.exec(`INSERT INTO scan_runs (id, tenant_id, trigger_type, status, kind) VALUES ($1, $2, 'manual', 'running', 'system')`, id, a.tenant)
	}
	g.svc.EnablePlanning(g.repo, f, coverageapp.GovernanceSwitch{Modes: fixedMode{m: scangov.ModeOff}}, coverageapp.Config{})
	g.asset(a, "one.batch.test", "subdomain", "", "")
	if _, err := g.svc.RunTenant(ctx, a.tenant); err != nil {
		t.Fatal(err)
	}
	if n := len(f.calls["resolve.dns"]); n != 1 {
		t.Fatalf("started %d targets, want 1", n)
	}
}
