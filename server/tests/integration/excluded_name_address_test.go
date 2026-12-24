package integration

// The addresses of an excluded name, and the names on an excluded address, on
// every path that builds a job: the real scan service, scope service and
// repositories, reading the targets of the stored job.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	scopesvc "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	scandom "github.com/openctemio/openctem/server/pkg/domain/scan"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/scope/ipset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ownedWithValues is ownership that allows everything, and the real reader of
// the values an asset is matched against (*easm.ActiveGate in production).
type ownedWithValues struct {
	ownedNoLimits
	gate *easmapp.ActiveGate
}

func (o ownedWithValues) AssetTargets(ctx context.Context, tenant shared.ID, ids []shared.ID) (map[shared.ID][]string, error) {
	return o.gate.AssetTargets(ctx, tenant, ids)
}

// watchedAddresses runs during(ctx) inside each read of the addresses.
type watchedAddresses struct {
	*postgres.AttributionRepository
	mu     sync.Mutex
	reads  int
	during func(context.Context) error
}

func (w *watchedAddresses) RecordedAddresses(ctx context.Context, tenant shared.ID, names, parents []string) ([]scopedom.RecordedAddress, error) {
	w.mu.Lock()
	w.reads++
	w.mu.Unlock()
	if w.during != nil {
		if err := w.during(ctx); err != nil {
			return nil, err
		}
	}
	return w.AttributionRepository.RecordedAddresses(ctx, tenant, names, parents)
}

// Many sensors claim at the same moment: one read serves them, no row of the
// queue is locked while it runs, and a read that fails leaves the jobs queued
// for the next claim.
func TestExcludedName_ClaimsShareOneRead(t *testing.T) {
	db := openLifecycleDB(t)
	tenant := seedLifecycleTenant(context.Background(), t, db)
	pg := &postgres.DB{DB: db}
	seedApprovedExclusion(t, db, tenant, "domain", "vpn.example.com")
	scopeSvc := scopeService(db)
	watch := &watchedAddresses{AttributionRepository: postgres.NewAttributionRepository(pg)}
	scopeSvc.SetRecordedAddresses(watch)
	p := newExclusionPaths(t, db, tenant, scopeSvc)
	vpn := p.asset(t, "vpn.example.com", "subdomain", `{}`)

	const jobs = 12
	// Each job has its own excluded address: two jobs never run on one host at
	// the same time. A sensor claims no more jobs than it has free slots.
	excluded := make([]string, jobs+1)
	for i := range excluded {
		excluded[i] = fmt.Sprintf("203.0.113.%d", 10+i)
		p.resolves(t, vpn, p.asset(t, excluded[i], "ip_address", `{}`))
	}
	if _, err := db.ExecContext(context.Background(), `UPDATE sensors SET max_concurrent_jobs = $2 WHERE id = $1`, p.sensor.String(), jobs+1); err != nil {
		t.Fatal(err)
	}
	ids := make([]shared.ID, jobs)
	for i := range ids {
		ids[i] = p.queue(t, fmt.Sprintf("203.0.113.%d", 100+i), excluded[i])
	}
	polled := p.queue(t, "203.0.113.150", excluded[jobs])
	claimAll := func() (targets [][]string, errs []error) {
		targets, errs = make([][]string, jobs), make([]error, jobs)
		var wg sync.WaitGroup
		for i, id := range ids {
			wg.Go(func() { targets[i], errs[i] = p.claim(id) })
		}
		wg.Wait()
		return targets, errs
	}

	watch.during = func(context.Context) error { return errors.New("the read ran out of time") }
	if targets, errs := claimAll(); slices.Contains(errs, nil) {
		t.Fatalf("handed out without the check: %v %v", targets, errs)
	}
	if watch.reads == 0 {
		t.Fatal("withheld for another reason: the addresses were never read")
	}
	// A poll hands out nothing either, and offers the jobs again once the
	// check can be made.
	poll := func() []*commanddom.Command {
		t.Helper()
		got, err := p.cmds.Poll(context.Background(), commandapp.PollInput{TenantID: tenant.String(), SensorID: p.sensor.String(), Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := poll(); len(got) != 0 {
		t.Fatalf("a poll hands out %d jobs without the check", len(got))
	}
	var waiting int
	if err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM commands WHERE tenant_id = $1 AND status = 'pending'`, tenant.String()).Scan(&waiting); err != nil || waiting != jobs+1 {
		t.Fatalf("%d jobs still queued, want %d (%v)", waiting, jobs+1, err)
	}

	watch.reads = 0
	watch.during = func(context.Context) error {
		time.Sleep(300 * time.Millisecond) // the other claims arrive
		tx, err := db.BeginTx(context.Background(), nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		rows, err := tx.QueryContext(context.Background(), `SELECT id FROM commands WHERE tenant_id = $1 FOR UPDATE NOWAIT`, tenant.String())
		if err != nil {
			t.Errorf("a queue row is locked during the read: %v", err)
			return nil
		}
		defer func() { _ = rows.Close() }()
		n := 0
		for rows.Next() {
			n++
		}
		if rows.Err() != nil || n != jobs+1 {
			t.Errorf("locked %d of %d queue rows during the read: %v", n, jobs+1, rows.Err())
		}
		return nil
	}
	targets, errs := claimAll()
	for i := range ids {
		if want := []string{fmt.Sprintf("203.0.113.%d", 100+i)}; errs[i] != nil || !slices.Equal(targets[i], want) {
			t.Errorf("job %d: %v (%v), want %v", i, targets[i], errs[i], want)
		}
	}
	if watch.reads != 1 {
		t.Errorf("%d reads for %d claims, want 1", watch.reads, jobs)
	}
	got := poll()
	for _, c := range got {
		t.Logf("a polled job: %s", c.Payload)
	}
	if len(got) != 1 || got[0].ID != polled {
		t.Errorf("the next poll: %d jobs", len(got))
	} else if targets, err := targetsOf(got[0]); err != nil || !slices.Equal(targets, []string{"203.0.113.150"}) {
		t.Errorf("the next poll hands out %s (%v)", got[0].Payload, err)
	}
}

// A read that takes longer than the work waits for it: nothing goes out
// unchecked, the work says why, and it goes out once the read is done, without
// a second one.
func TestExcludedName_SlowReadHoldsWorkBackOnce(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	seedApprovedExclusion(t, db, tenant, "domain", "vpn.example.com")
	excl := scopeService(db)
	watch := &watchedAddresses{AttributionRepository: postgres.NewAttributionRepository(&postgres.DB{DB: db})}
	watch.during = func(ctx context.Context) error {
		select {
		case <-time.After(14 * time.Second):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	excl.SetRecordedAddresses(watch)
	p := newExclusionPaths(t, db, tenant, excl)
	p.resolves(t, p.asset(t, "vpn.example.com", "subdomain", `{}`), p.asset(t, "203.0.113.10", "ip_address", `{}`))
	job := p.queue(t, "203.0.113.10", "203.0.113.100")

	started := time.Now()
	out, err := p.typed(t, "203.0.113.10", "203.0.113.200")
	if !errors.Is(err, scopesvc.ErrDerivedUnavailable) || !strings.Contains(fmt.Sprint(err), "could not be read in time") {
		t.Errorf("a scan during the read: %v, want the reason", err)
	}
	if len(out) != 0 {
		t.Fatalf("jobs created without the check: %v", out)
	}
	if waited := time.Since(started); waited > 13*time.Second {
		t.Errorf("the scan waited %s for its answer", waited)
	}
	// The read is late already: a claim does not wait again, for any page.
	asked := time.Now()
	got, err := p.cmds.Claim(ctx, commandapp.ClaimInput{TenantID: tenant.String(), SensorID: p.sensor.String(), Limit: 50, MaxJobs: 5})
	if err != nil || len(got) != 0 {
		t.Fatalf("a claim during the read: %d jobs (%v)", len(got), err)
	}
	if waited := time.Since(asked); waited > 3*time.Second {
		t.Errorf("the claim waited %s", waited)
	}
	var status string
	var why sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT status, withheld_reason FROM commands WHERE id = $1`, job.String()).Scan(&status, &why); err != nil ||
		status != "pending" || why.String != commanddom.PlacementScopeHeld {
		t.Errorf("the job is %q, held for %q (%v)", status, why.String, err)
	}

	var targets []string
	for end := started.Add(40 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if targets, err = p.claim(job); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the job is still held after the read: %v", err)
		}
	}
	if !slices.Equal(targets, []string{"203.0.113.100"}) {
		t.Errorf("the claim hands out %v", targets)
	}
	if out, err := p.typed(t, "203.0.113.10", "203.0.113.201"); err != nil || !slices.Equal(out, []string{"203.0.113.201"}) {
		t.Errorf("the scan started again: %v (%v)", out, err)
	}
	if watch.reads != 1 {
		t.Errorf("%d reads, want the one that was slow", watch.reads)
	}

	// The slow read is still kept; an exclusion added now counts at the next
	// claim all the same.
	p.resolves(t, p.asset(t, "mail.example.com", "subdomain", `{}`), p.asset(t, "203.0.113.20", "ip_address", `{}`))
	before, after := p.queue(t, "203.0.113.20", "203.0.113.110"), p.queue(t, "203.0.113.20", "203.0.113.111")
	if targets, err := p.claim(before); err != nil || !slices.Contains(targets, "203.0.113.20") || watch.reads != 1 {
		t.Fatalf("before the exclusion: %v after %d reads (%v)", targets, watch.reads, err)
	}
	if err := p.finish(ctx, before); err != nil {
		t.Fatal(err)
	}
	watch.during = nil
	seedApprovedExclusion(t, db, tenant, "domain", "mail.example.com")
	if targets, err := p.claim(after); err != nil || !slices.Equal(targets, []string{"203.0.113.111"}) {
		t.Errorf("the claim after the new exclusion hands out %v (%v)", targets, err)
	}
	if watch.reads != 2 {
		t.Errorf("%d reads after the new exclusion, want 2", watch.reads)
	}
}

// Creating a run's jobs reads the addresses once in 30 seconds, however many
// jobs it makes, and the claims that follow use the same read.
func TestExcludedName_PlanningReadsOnce(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	seedApprovedExclusion(t, db, tenant, "domain", "vpn.example.com")
	excl := scopeService(db)
	watch := &watchedAddresses{AttributionRepository: postgres.NewAttributionRepository(&postgres.DB{DB: db})}
	excl.SetRecordedAddresses(watch)
	p := newExclusionPaths(t, db, tenant, excl)
	p.resolves(t, p.asset(t, "vpn.example.com", "subdomain", `{}`), p.asset(t, "203.0.113.10", "ip_address", `{}`))
	const allowed = 999 // and the excluded address: the 1,000 targets a scan may name
	targets := []string{"203.0.113.10"}
	for i := range allowed {
		targets = append(targets, fmt.Sprintf("198.51.100.%d:%d", 1+i%250, 8000+i/250))
	}
	started := time.Now()
	out, err := p.stored(t, func() error {
		sc, err := p.svc.CreateScan(ctx, scansvc.CreateScanInput{TenantID: tenant.String(), Name: "many jobs", Targets: targets,
			ScanType: "single", ScannerName: "nuclei", ScheduleType: "manual", TargetsPerJob: 2})
		if err != nil {
			return err
		}
		_, err = p.svc.TriggerScan(ctx, scansvc.TriggerScanExecInput{TenantID: tenant.String(), ScanID: sc.ID.String()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	jobs := len(commandPayloads(t, db, tenant, "scan"))
	slices.Sort(out)
	slices.Sort(targets[1:])
	if !slices.Equal(out, targets[1:]) {
		t.Fatalf("%d jobs with %d targets, want the %d allowed ones and not the excluded address", jobs, len(out), allowed)
	}
	if _, err := p.cmds.Poll(ctx, commandapp.PollInput{TenantID: tenant.String(), SensorID: p.sensor.String(), Limit: 5}); err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	if most := 1 + int(took/(30*time.Second)); watch.reads < 1 || watch.reads > most {
		t.Errorf("%d reads for %d jobs and a poll in %s, want at most %d", watch.reads, jobs, took, most)
	}
	t.Logf("%d reads for %d jobs and a poll in %s", watch.reads, jobs, took)
}

// dueNow is a scan store that hands out one scan only: due scans of other
// tests in the same database are not started.
type dueNow struct {
	*postgres.ScanRepository
	id shared.ID
}

func (d dueNow) ClaimDueScans(ctx context.Context, req scandom.ScheduleClaimRequest) ([]scandom.ScheduleClaim, error) {
	req.Limit = 100000
	claims, err := d.ScanRepository.ClaimDueScans(ctx, req)
	return slices.DeleteFunc(claims, func(c scandom.ScheduleClaim) bool { return c.ScanID != d.id }), err
}

// A scheduled scan whose exclusions cannot be read sends nothing, says why,
// and runs a few minutes later.
func TestExcludedName_ScheduledScanIsTriedAgain(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	pg := &postgres.DB{DB: db}
	seedApprovedExclusion(t, db, tenant, "domain", "vpn.example.com")
	excl := scopeService(db)
	watch := &watchedAddresses{AttributionRepository: postgres.NewAttributionRepository(pg)}
	excl.SetRecordedAddresses(watch)
	p := newExclusionPaths(t, db, tenant, excl)
	p.resolves(t, p.asset(t, "vpn.example.com", "subdomain", `{}`), p.asset(t, "203.0.113.10", "ip_address", `{}`))
	at := time.Now().Add(12 * time.Hour)
	owner := shared.NewID()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Owner')`, owner.String(), owner.String()+"@example.com"); err != nil {
		t.Fatal(err)
	}
	sc, err := p.svc.CreateScan(ctx, scansvc.CreateScanInput{TenantID: tenant.String(), Name: "nightly", ScanType: "single",
		ScannerName: "nuclei", ScheduleType: "daily", ScheduleTime: &at, Targets: []string{"203.0.113.10", "203.0.113.200"}, TargetsPerJob: 10,
		CreatedBy: owner.String()})
	if err != nil {
		t.Fatal(err)
	}
	// tick makes the scan due, runs one pass and returns the next run.
	tick := func() time.Time {
		t.Helper()
		due := time.Now().Add(-time.Second).Truncate(time.Microsecond)
		if _, err := db.ExecContext(context.Background(), `UPDATE scans SET next_run_at = $2 WHERE id = $1`, sc.ID.String(), due); err != nil {
			t.Fatal(err)
		}
		runs := func() (n int) {
			if err := db.QueryRowContext(context.Background(), `SELECT count(*) FROM scan_runs WHERE scan_id = $1`, sc.ID.String()).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := runs()
		s := scansvc.NewScanScheduler(dueNow{postgres.NewScanRepository(pg), sc.ID}, p.svc,
			scansvc.ScanSchedulerConfig{CheckInterval: time.Hour}, logger.NewNop())
		s.Start()
		defer s.Stop()
		var next sql.NullTime
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if runs() == before {
				continue
			}
			time.Sleep(300 * time.Millisecond) // the pass writes the next run after its run
			if err := db.QueryRowContext(context.Background(), `SELECT next_run_at FROM scans WHERE id = $1`, sc.ID.String()).Scan(&next); err != nil {
				t.Fatal(err)
			}
			return next.Time
		}
		t.Fatal("the scan did not run")
		return time.Time{}
	}

	watch.during = func(context.Context) error { return errors.New("the read ran out of time") }
	next := tick()
	if in := time.Until(next); in < 3*time.Minute || in > 6*time.Minute {
		t.Errorf("next run in %s, want about five minutes", in)
	}
	var code sql.NullString
	if err := db.QueryRowContext(context.Background(), `SELECT refusal_code FROM scan_runs WHERE scan_id = $1`, sc.ID.String()).Scan(&code); err != nil || code.String != scopesvc.CodeScopeCheckUnavailable {
		t.Errorf("run code %q (%v), want %s", code.String, err, scopesvc.CodeScopeCheckUnavailable)
	}
	if jobs := commandPayloads(t, db, tenant, "scan"); len(jobs) != 0 {
		t.Fatalf("jobs created without the check: %v", jobs)
	}
	watch.during = nil
	tick()
	jobs := commandPayloads(t, db, tenant, "scan")
	if len(jobs) != 1 || !slices.Equal(payloadTargets(jobs[0]), []string{"203.0.113.200"}) {
		t.Fatalf("after the check works again: %v", jobs)
	}
}

type exclusionPaths struct {
	db     *sql.DB
	tenant shared.ID
	svc    *scansvc.Service
	cmds   *commandapp.Service
	sensor shared.ID
	n      int
}

func newExclusionPaths(t *testing.T, db *sql.DB, tenant shared.ID, exclusions ...*scopesvc.Service) *exclusionPaths {
	t.Helper()
	excl := scopeService(db)
	if len(exclusions) > 0 {
		excl = exclusions[0]
	}
	pg := &postgres.DB{DB: db}
	log := logger.New(logger.Config{Level: "error"})
	svc := scansvc.NewService(
		postgres.NewScanRepository(pg), postgres.NewScanWorkflowRepository(pg), postgres.NewAssetGroupRepository(pg),
		postgres.NewScanRunRepository(pg), postgres.NewScanWorkflowStepRepository(pg), postgres.NewStepRunRepository(pg),
		guardedCommands(db, scopeService(db)), nil, postgres.NewToolRepository(pg), tenantSensors{}, nil, log,
		allowAllTargetChecks(scansvc.WithScopeExclusionFilter(excl),
			scansvc.WithNameAddresses(postgres.NewAttributionRepository(pg)),
			scansvc.WithAttributionGate(ownedWithValues{gate: ownershipGate(db)}))...,
	)
	return &exclusionPaths{db: db, tenant: tenant, svc: svc, sensor: seedPlainSensor(t, db, tenant),
		cmds: commandapp.NewService(postgres.NewCommandRepository(pg), log, commandapp.WithScopeRecheck(svc))}
}

func (p *exclusionPaths) asset(t *testing.T, name, typ, props string) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := p.db.ExecContext(context.Background(), `INSERT INTO assets (id, tenant_id, name, asset_type, status, properties) VALUES ($1,$2,$3,$4,'active',$5::jsonb)`,
		id.String(), p.tenant.String(), name, typ, props); err != nil {
		t.Fatalf("seed asset %s: %v", name, err)
	}
	return id
}

func (p *exclusionPaths) resolves(t *testing.T, name, addr shared.ID) {
	t.Helper()
	if _, err := p.db.ExecContext(context.Background(), `INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
		VALUES ($1,$2,$3,'resolves_to')`, p.tenant.String(), name.String(), addr.String()); err != nil {
		t.Fatal(err)
	}
}

// stored returns the targets of the scan jobs do created: the jobs are read
// oldest first, and those that were there before are left out.
func (p *exclusionPaths) stored(t *testing.T, do func() error) ([]string, error) {
	t.Helper()
	before := len(commandPayloads(t, p.db, p.tenant, "scan"))
	err := do()
	var out []string
	for _, c := range commandPayloads(t, p.db, p.tenant, "scan")[before:] {
		out = append(out, payloadTargets(c)...)
		if one, ok := c["target"].(string); ok && one != "" && !slices.Contains(out, one) {
			out = append(out, one)
		}
	}
	return out, err
}

func (p *exclusionPaths) typed(t *testing.T, targets ...string) ([]string, error) {
	return p.stored(t, func() error {
		_, err := p.svc.QuickScan(context.Background(), scansvc.QuickScanInput{TenantID: p.tenant.String(), ScannerName: "nuclei", Targets: targets})
		return err
	})
}

func (p *exclusionPaths) byAsset(t *testing.T, ids ...shared.ID) ([]string, error) {
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	return p.stored(t, func() error {
		_, err := p.svc.QuickScan(context.Background(), scansvc.QuickScanInput{TenantID: p.tenant.String(), ScannerName: "nuclei", AssetIDs: raw})
		return err
	})
}

func (p *exclusionPaths) byGroup(t *testing.T, ids ...shared.ID) ([]string, error) {
	t.Helper()
	group := shared.NewID()
	p.n++
	if _, err := p.db.ExecContext(context.Background(), `INSERT INTO asset_groups (id, tenant_id, name) VALUES ($1,$2,$3)`, group.String(), p.tenant.String(), fmt.Sprintf("g%d", p.n)); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := p.db.ExecContext(context.Background(), `INSERT INTO asset_group_members (asset_group_id, asset_id) VALUES ($1,$2)`, group.String(), id.String()); err != nil {
			t.Fatal(err)
		}
	}
	return p.stored(t, func() error {
		sc, err := p.svc.CreateScan(context.Background(), scansvc.CreateScanInput{TenantID: p.tenant.String(), Name: fmt.Sprintf("group scan %d", p.n),
			AssetGroupIDs: []string{group.String()}, ScanType: "single", ScannerName: "nuclei", ScheduleType: "manual", TargetsPerJob: 10})
		if err != nil {
			return fmt.Errorf("create: %w", err)
		}
		if _, err = p.svc.TriggerScan(context.Background(), scansvc.TriggerScanExecInput{TenantID: p.tenant.String(), ScanID: sc.ID.String()}); err != nil {
			return fmt.Errorf("trigger: %w", err)
		}
		return nil
	})
}

// queue stores a job as coverage does.
func (p *exclusionPaths) queue(t *testing.T, targets ...string) shared.ID {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"scanner": "nuclei", "targets": targets})
	cmd, err := commanddom.NewCommand(p.tenant, commanddom.CommandTypeScan, commanddom.CommandPriorityNormal, payload)
	if err != nil {
		t.Fatal(err)
	}
	cmd.DispatchGate = &commanddom.DispatchGate{Tier: 1, ActScope: true, SystemPolicy: "coverage", Intensity: "active"}
	if err := postgres.NewCommandRepository(&postgres.DB{DB: p.db}).Create(context.Background(), cmd); err != nil {
		t.Fatal(err)
	}
	return cmd.ID
}

// finish ends a claimed job, which frees its hosts for the next one.
func (p *exclusionPaths) finish(ctx context.Context, id shared.ID) error {
	_, err := p.db.ExecContext(ctx, `UPDATE commands SET status = 'completed', completed_at = NOW() WHERE id = $1`, id.String())
	return err
}

func (p *exclusionPaths) claim(id shared.ID) ([]string, error) {
	got, err := p.cmds.Acknowledge(context.Background(), p.tenant.String(), p.sensor.String(), id.String())
	if err != nil || got == nil {
		return nil, err
	}
	return targetsOf(got)
}

func targetsOf(c *commanddom.Command) ([]string, error) {
	var x struct {
		Targets []string `json:"targets"`
	}
	err := json.Unmarshal(c.Payload, &x)
	return x.Targets, err
}

func wantCase(t *testing.T, name string, ok bool, detail string) {
	t.Helper()
	if !ok {
		t.Errorf("%s: %s", name, detail)
	}
}

func reaches(targets []string, addr string) bool {
	a, _ := ipset.Parse(addr)
	for _, t := range targets {
		if r, ok := ipset.Parse(t); ok && ipset.Of(r).Overlaps(ipset.Of(a)) {
			return true
		}
	}
	return false
}

// vpn.example.com is excluded and resolves to a dedicated address.
// The address must not be in any job, whichever way it was chosen.
func TestExcludedName_ItsAddressIsInNoJob(t *testing.T) {
	db := openLifecycleDB(t)
	tenant := seedLifecycleTenant(context.Background(), t, db)
	p := newExclusionPaths(t, db, tenant)
	const name, addr, free = "vpn.example.com", "203.0.113.10", "203.0.113.200"
	ip := p.asset(t, addr, "ip_address", `{}`)
	freeIP := p.asset(t, free, "ip_address", `{}`)
	vpn := p.asset(t, name, "subdomain", `{"ip_addresses":["203.0.113.10"]}`)
	p.resolves(t, vpn, ip)
	seedApprovedExclusion(t, db, tenant, "domain", name)

	// Controls: the exclusion holds for the name itself, and jobs are built.
	if got, err := p.typed(t, name); len(got) != 0 {
		t.Fatalf("control: typed excluded name: %v %v", got, err)
	}
	if got, err := p.typed(t, free); err != nil || !slices.Equal(got, []string{free}) {
		t.Fatalf("control: a free address builds a job: %v %v", got, err)
	}
	if got, err := p.byGroup(t, vpn, freeIP); err != nil || !slices.Equal(got, []string{free}) {
		t.Fatalf("control: group with the excluded name: %v %v, want only %s", got, err, free)
	}
	if got, err := p.claim(p.queue(t, name)); !errors.Is(err, commandapp.ErrScopeChanged) {
		t.Fatalf("control: claim of a job on the excluded name: %v %v", got, err)
	}

	check := func(path string, got []string, err error) {
		t.Helper()
		wantCase(t, "address, "+path, !reaches(got, addr), fmt.Sprintf("job targets %v, error %v", got, err))
	}
	got, err := p.typed(t, addr)
	check("typed", got, err)
	got, err = p.typed(t, "https://"+addr+":8443/")
	wantCase(t, "address, typed-url", len(got) == 0, fmt.Sprintf("job targets %v, error %v", got, err))
	got, err = p.byAsset(t, ip)
	check("asset", got, err)
	got, err = p.byGroup(t, ip, freeIP)
	check("group", got, err)
	// nuclei takes no ranges: a port scan does.
	got, err = p.stored(t, func() error {
		_, err := p.svc.QuickScan(context.Background(), scansvc.QuickScanInput{TenantID: tenant.String(), ScannerName: "naabu", Targets: []string{"203.0.113.8/29"}})
		return err
	})
	check("range", got, err)
	if want := []string{"203.0.113.8/31", "203.0.113.11", "203.0.113.12/30"}; !slices.Equal(got, want) {
		t.Errorf("range: job targets %v, error %v, want %v", got, err, want)
	}
	jobs := commandPayloads(t, db, tenant, "scan")
	if excl, _ := jobs[len(jobs)-1][scansvc.PayloadKeyExclusions].([]any); len(excl) != 1 || excl[0] != addr+"/32" {
		t.Errorf("range: the job carries the exclusions %v, want %s/32", excl, addr)
	}
	got, err = p.claim(p.queue(t, addr, free))
	check("claim", got, err)

	// Another name on the same address stays in scope.
	www := p.asset(t, "www.example.com", "subdomain", `{"ip_addresses":["203.0.113.10"]}`)
	p.resolves(t, www, ip)
	if got, err := p.typed(t, "www.example.com"); err != nil || !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("another name on the address: job targets %v, error %v", got, err)
	}
	if got, err := p.byGroup(t, www); err != nil || !slices.Equal(got, []string{"www.example.com"}) {
		t.Errorf("another name on the address, in a group: job targets %v, error %v", got, err)
	}
	// Another organization is not affected.
	other := newExclusionPaths(t, db, seedLifecycleTenant(context.Background(), t, db))
	if got, err := other.typed(t, addr); err != nil || !slices.Equal(got, []string{addr}) {
		t.Errorf("another organization: job targets %v, error %v", got, err)
	}

	_, rerr := validation.CheckTarget(context.Background(), p.svc, tenant, validation.Target{AssetID: ip, Type: "host", Address: addr, AssetName: addr})
	wantCase(t, "address, retest", errors.Is(rerr, validation.ErrTargetRefused), fmt.Sprintf("retest of the address: %v", rerr))
	_, rerr = validation.CheckTarget(context.Background(), p.svc, tenant, validation.Target{AssetID: vpn, Type: "host", Address: name, AssetName: name})
	if !errors.Is(rerr, validation.ErrTargetRefused) {
		t.Fatalf("control: retest of the excluded name: %v", rerr)
	}
	res, cerr := p.svc.StartCoverage(context.Background(), scansvc.CoverageInput{TenantID: tenant, Capability: "probe.http", Targets: []string{addr}})
	if cerr != nil {
		t.Logf("coverage not tested: %v", cerr)
	} else {
		wantCase(t, "address, coverage", !slices.Contains(res.Kept, addr), fmt.Sprintf("coverage kept %v refused %v", res.Kept, res.Refused))
	}
}

// An address is excluded and a name reaches it: by a link, or by an address
// recorded on the asset, whatever its type.
func TestExcludedAddress_NamesOnItAreInNoJob(t *testing.T) {
	db := openLifecycleDB(t)
	tenant := seedLifecycleTenant(context.Background(), t, db)
	p := newExclusionPaths(t, db, tenant)
	const addr = "203.0.113.10"
	ip := p.asset(t, addr, "ip_address", `{}`)
	seedApprovedExclusion(t, db, tenant, "ip_address", addr)
	linked := p.asset(t, "linked.example.com", "subdomain", `{}`)
	p.resolves(t, linked, ip)
	if got, _ := p.typed(t, "linked.example.com"); len(got) != 0 {
		t.Fatalf("control: a name with the edge is scanned: %v", got)
	}
	propID := p.asset(t, "prop.example.com", "subdomain", `{"ip_addresses":["203.0.113.10"]}`)
	hostID := p.asset(t, "host.example.com", "host", `{"ip_addresses":["203.0.113.10"]}`)
	webID := p.asset(t, "https://linked.example.com", "application", `{}`)
	for _, c := range []struct {
		id  string
		run func() ([]string, error)
	}{
		{"name, recorded-address-typed", func() ([]string, error) { return p.typed(t, "prop.example.com") }},
		{"name, recorded-address-asset", func() ([]string, error) { return p.byAsset(t, propID) }},
		{"name, recorded-address-group", func() ([]string, error) { return p.byGroup(t, propID) }},
		{"name, host-typed", func() ([]string, error) { return p.typed(t, "host.example.com") }},
		{"name, host-asset", func() ([]string, error) { return p.byAsset(t, hostID) }},
		{"name, host-group", func() ([]string, error) { return p.byGroup(t, hostID) }},
		{"name, url-typed", func() ([]string, error) { return p.typed(t, "https://linked.example.com/a") }},
		{"name, website-asset", func() ([]string, error) { return p.byAsset(t, webID) }},
		{"name, trailing-dot", func() ([]string, error) { return p.typed(t, "linked.example.com.") }},
	} {
		got, err := c.run()
		wantCase(t, c.id, len(got) == 0, fmt.Sprintf("job targets %v, error %v", got, err))
	}
}
