package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	livenessapp "github.com/openctemio/openctem/server/internal/app/liveness"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/liveness"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

type livenessSettings struct{ close bool }

func (s livenessSettings) GetAssetLifecycleSettings(context.Context, string) (*tenantdom.AssetLifecycleSettings, error) {
	return &tenantdom.AssetLifecycleSettings{Liveness: &tenantdom.AssetLivenessSettings{CloseFindingsWhenGone: s.close}}, nil
}

// Asset liveness on the real schema: NXDOMAIN evidence from two observers
// over four days makes a name gone once the dangling check ran clean; its
// service follows it; their open findings close as resolved / obsolete_asset
// with timeline entries and audit rows; a dangling name, a pinned asset,
// another tenant's asset and a name seen by one observer stay. When the name
// resolves again the findings reopen to their old status, not as a
// regression, with the SLA deadline kept; a finding a person closed after
// the liveness close is not reopened. Requires DATABASE_URL.
func TestAssetLiveness(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLivenessRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)

	asset := func(tid shared.ID, name, typ, sub string) shared.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, status) VALUES ($1, $2, $3, $4, NULLIF($5, ''), 'active')`,
			id.String(), tid.String(), name, typ, sub)
		return id
	}
	finding := func(tid, assetID shared.ID, status, severity string) string {
		t.Helper()
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, sla_deadline)
			VALUES ($1, $2, $3, 'dast', 'tool', 'msg', $4, $5, $6, '2026-12-01T00:00:00Z')`,
			id, tid.String(), assetID.String(), severity, status, "fp-liveness-"+id)
		return id
	}
	danglingChecked := func(tid, assetID shared.ID) {
		t.Helper()
		mustExec(t, db, `INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_outcome, last_attempt_at, last_success_at)
			VALUES ($1, $2, 'dns.dangling', 'covered', 'ok', now(), now())`, tid.String(), assetID.String())
	}
	status := func(id string) (st string, reason sql.NullString, regression bool, sla time.Time) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT status, closure_reason, COALESCE(is_regression, false), sla_deadline FROM findings WHERE id = $1`, id).
			Scan(&st, &reason, &regression, &sla); err != nil {
			t.Fatal(err)
		}
		return
	}
	state := func(tid, id shared.ID) string {
		t.Helper()
		var s string
		if err := db.QueryRowContext(ctx, `SELECT state FROM asset_liveness WHERE tenant_id = $1 AND asset_id = $2`, tid.String(), id.String()).Scan(&s); err != nil {
			if err == sql.ErrNoRows {
				return ""
			}
			t.Fatal(err)
		}
		return s
	}
	nx := func(tid shared.ID, ids []shared.ID, observers []string) {
		t.Helper()
		base := time.Now().Add(-5 * 24 * time.Hour)
		for i, d := range []int{0, 1, 4} {
			obs := make([]liveness.AssetObservation, 0, len(ids))
			for _, id := range ids {
				obs = append(obs, liveness.AssetObservation{AssetID: id, Observation: liveness.Observation{
					Kind: liveness.KindNXDomain, Observer: observers[i%len(observers)], Capability: "resolve.dns", Outcome: "no_answer"}})
			}
			if _, err := repo.Observe(ctx, tid, obs, liveness.DefaultThresholds(), base.Add(time.Duration(d)*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}

	name := asset(tenant, "gone.example.com", "subdomain", "")
	svc := asset(tenant, "https://gone.example.com", "service", "http")
	dangling := asset(tenant, "dangle.example.com", "subdomain", "")
	pinned := asset(tenant, "pinned.example.com", "subdomain", "")
	lonely := asset(tenant, "lonely.example.com", "subdomain", "")
	theirs := asset(other, "gone.example.com", "subdomain", "")
	mustExec(t, db, `UPDATE assets SET manual_status_override = true WHERE id = $1`, pinned.String())
	mustExec(t, db, `INSERT INTO exposure_events (tenant_id, asset_id, event_type, severity, state, title, fingerprint, source)
		VALUES ($1, $2, 'dangling_cname', 'medium', 'active', 'dangling', 'fp-dangle', 'dns')`, tenant.String(), dangling.String())
	for _, id := range []shared.ID{name, dangling, pinned, lonely} {
		danglingChecked(tenant, id)
	}
	danglingChecked(other, theirs)

	fSvc := finding(tenant, svc, "confirmed", "critical")
	fSvc2 := finding(tenant, svc, "in_progress", "medium")
	fAccepted := finding(tenant, svc, "accepted", "high")
	fName := finding(tenant, name, "new", "low")
	fDangling := finding(tenant, dangling, "confirmed", "high")
	fPinned := finding(tenant, pinned, "confirmed", "high")
	fLonely := finding(tenant, lonely, "confirmed", "high")
	fTheirs := finding(other, theirs, "confirmed", "high")

	nx(tenant, []shared.ID{name, dangling, pinned}, []string{"sensor:a", "zone:b"})
	nx(tenant, []shared.ID{lonely}, []string{"sensor:a"})
	nx(other, []shared.ID{theirs}, []string{"sensor:a", "zone:b"})
	if st := state(tenant, name); st != "unresolvable" {
		t.Fatalf("after the settle path: %s, want unresolvable (gone needs the guards)", st)
	}

	// Closing off: gone is a label, nothing closes.
	off := livenessapp.NewService(repo, livenessSettings{close: false}, nil, logger.NewNop())
	if _, err := off.ReconcileTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if st := state(tenant, name); st != "gone" {
		t.Fatalf("name: %s, want gone", st)
	}
	if st := state(tenant, svc); st != "gone" {
		t.Fatalf("service: %s, want gone (its host name is gone)", st)
	}
	if st, _, _, _ := status(fSvc); st != "confirmed" {
		t.Fatalf("closing off closed a finding: %s", st)
	}
	for id, want := range map[shared.ID]string{dangling: "unresolvable", pinned: "unresolvable", lonely: "unresolvable"} {
		if st := state(tenant, id); st != want {
			t.Fatalf("asset %s: %s, want %s", id, st, want)
		}
	}

	// Dry run counts what would close.
	dry, err := off.Preview(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if dry.WouldCloseFindings != 3 || dry.WouldCloseCritical != 1 || dry.States["gone"] != 2 {
		t.Fatalf("dry run: %+v, want 3 to close (1 critical), 2 gone", dry)
	}

	on := livenessapp.NewService(repo, livenessSettings{close: true}, nil, logger.NewNop())
	res, err := on.ReconcileTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Closed) != 3 || res.ClosedCritical != 1 {
		t.Fatalf("closed %d (%d critical), want 3 (1 critical)", len(res.Closed), res.ClosedCritical)
	}
	for _, id := range []string{fSvc, fSvc2, fName} {
		st, reason, _, _ := status(id)
		if st != "resolved" || reason.String != "obsolete_asset" {
			t.Fatalf("finding %s: %s/%s, want resolved/obsolete_asset", id, st, reason.String)
		}
	}
	for id, want := range map[string]string{fAccepted: "accepted", fDangling: "confirmed", fPinned: "confirmed", fLonely: "confirmed"} {
		if st, _, _, _ := status(id); st != want {
			t.Fatalf("finding %s: %s, want %s", id, st, want)
		}
	}
	if st, _, _, _ := status(fTheirs); st != "confirmed" {
		t.Fatalf("another tenant's finding moved: %s", st)
	}
	if st := state(other, theirs); st != "unresolvable" {
		t.Fatalf("another tenant's asset decided by this tenant's pass: %s", st)
	}
	var audits int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND action = 'finding.status_changed'
		AND metadata->>'source' = 'asset_liveness' AND metadata->>'closure_reason' = 'obsolete_asset'`, tenant.String()).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 3 {
		t.Fatalf("audit rows %d, want 3", audits)
	}
	var history int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_state_history WHERE tenant_id = $1 AND field = 'liveness' AND new_value = 'gone'`,
		tenant.String()).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if history != 2 {
		t.Fatalf("gone history rows %d, want 2", history)
	}

	// A person reopens and closes one finding again: no longer the pass's.
	mustExec(t, db, `UPDATE findings SET status = 'confirmed' WHERE id = $1`, fName)
	mustExec(t, db, `UPDATE findings SET status = 'resolved', closure_reason = 'fixed', resolution = 'fixed', resolved_at = now() WHERE id = $1`, fName)

	// The name resolves again: the service follows, its findings reopen.
	if _, err := repo.Observe(ctx, tenant, []liveness.AssetObservation{{AssetID: name, Observation: liveness.Observation{
		Kind: liveness.KindResolved, Observer: "sensor:a", Capability: "resolve.dns", Outcome: "ok"}}},
		liveness.DefaultThresholds(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if st := state(tenant, name); st != "alive" {
		t.Fatalf("name after resolving: %s, want alive", st)
	}
	res, err = on.ReconcileTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if st := state(tenant, svc); st == "gone" {
		t.Fatal("service still gone after its host came back")
	}
	if len(res.Reopened) != 2 {
		t.Fatalf("reopened %d, want 2", len(res.Reopened))
	}
	for id, want := range map[string]string{fSvc: "confirmed", fSvc2: "in_progress"} {
		st, _, regression, sla := status(id)
		if st != want || regression {
			t.Fatalf("finding %s: %s (regression %v), want %s, not a regression", id, st, regression, want)
		}
		if !sla.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("finding %s: SLA deadline %v changed", id, sla)
		}
	}
	if st, reason, _, _ := status(fName); st != "resolved" || reason.String != "fixed" {
		t.Fatalf("a person's close was reopened: %s/%s", st, reason.String)
	}

	// No evidence is not "back": a gone-closed finding whose asset lost its
	// liveness row, or whose asset was deleted, stays closed.
	ghost := asset(tenant, "ghost.example.com", "subdomain", "")
	deleted := asset(tenant, "deleted.example.com", "subdomain", "")
	fGhost := finding(tenant, ghost, "confirmed", "high")
	fDeleted := finding(tenant, deleted, "confirmed", "high")
	for _, id := range []shared.ID{ghost, deleted} {
		danglingChecked(tenant, id)
	}
	nx(tenant, []shared.ID{ghost, deleted}, []string{"sensor:a", "zone:b"})
	if _, err := on.ReconcileTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{fGhost, fDeleted} {
		if st, reason, _, _ := status(id); st != "resolved" || reason.String != "obsolete_asset" {
			t.Fatalf("finding %s: %s/%s, want resolved/obsolete_asset before the check", id, st, reason.String)
		}
	}
	mustExec(t, db, `DELETE FROM asset_liveness WHERE tenant_id = $1 AND asset_id = $2`, tenant.String(), ghost.String())
	mustExec(t, db, `UPDATE asset_liveness SET state = 'alive' WHERE tenant_id = $1 AND asset_id = $2`, tenant.String(), deleted.String())
	mustExec(t, db, `UPDATE assets SET deleted_at = now() WHERE id = $1`, deleted.String())
	if _, err := on.ReconcileTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{fGhost, fDeleted} {
		if st, _, _, _ := status(id); st != "resolved" {
			t.Fatalf("finding %s reopened without evidence its asset is back: %s", id, st)
		}
	}

	// The inventory filter selects by liveness, unknown for no row.
	assets := NewAssetRepository(&DB{DB: db})
	tid := tenant.String()
	for st, want := range map[string]int{"unresolvable": 3, "alive": 1, "gone": 0} {
		f := assetdom.Filter{LivenessStates: []string{st}}
		f.TenantID = &tid
		res, err := assets.List(ctx, f, assetdom.NewListOptions(), pagination.New(1, 50))
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Data) != want {
			t.Errorf("liveness filter %s: %d assets, want %d", st, len(res.Data), want)
		}
	}

	// The API view names the tenant's last check only.
	views, err := repo.ForAssets(ctx, tenant, []shared.ID{name, theirs})
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := views[theirs]; leaked || views[name].State != "alive" {
		t.Fatalf("views: %+v", views)
	}
}

// The daily bound holds the promotions over it: a resolver that suddenly
// answers NXDOMAIN for everything cannot close the inventory at once.
func TestAssetLivenessDailyBound(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLivenessRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	mustExec(t, db, `UPDATE tenants SET settings = '{}'::jsonb WHERE id = $1`, tenant.String())
	ids := make([]shared.ID, 0, 4)
	// d has no finding: it does not count against the bound.
	quiet := shared.NewID()
	mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'd.example.com', 'subdomain', 'active')`,
		quiet.String(), tenant.String())
	mustExec(t, db, `INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_outcome, last_attempt_at, last_success_at)
		VALUES ($1, $2, 'dns.dangling', 'covered', 'ok', now(), now())`, tenant.String(), quiet.String())
	ids = append(ids, quiet)
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, 'subdomain', 'active')`,
			id.String(), tenant.String(), n)
		mustExec(t, db, `INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_outcome, last_attempt_at, last_success_at)
			VALUES ($1, $2, 'dns.dangling', 'covered', 'ok', now(), now())`, tenant.String(), id.String())
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
			VALUES ($1, $2, $3, 'dast', 'tool', 'msg', 'high', 'confirmed', $4)`, shared.NewID().String(), tenant.String(), id.String(), "fp-bound-"+n)
		ids = append(ids, id)
	}
	base := time.Now().Add(-5 * 24 * time.Hour)
	for i, d := range []int{0, 1, 4} {
		obs := make([]liveness.AssetObservation, 0, len(ids))
		for _, id := range ids {
			obs = append(obs, liveness.AssetObservation{AssetID: id, Observation: liveness.Observation{
				Kind: liveness.KindNXDomain, Observer: []string{"sensor:a", "zone:b"}[i%2]}})
		}
		if _, err := repo.Observe(ctx, tenant, obs, liveness.DefaultThresholds(), base.Add(time.Duration(d)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	svc := livenessapp.NewService(repo, boundSettings{max: 2}, nil, logger.NewNop())
	res, err := svc.ReconcileTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if res.Transitions[liveness.StateGone] != 3 || res.GoneHeld != 1 {
		t.Fatalf("gone %d, held %d, want 3 (2 with findings, 1 without) and 1", res.Transitions[liveness.StateGone], res.GoneHeld)
	}
	if res, _ = svc.ReconcileTenant(ctx, tenant); res.GoneHeld != 1 {
		t.Fatalf("second pass the same day: held %d, want 1", res.GoneHeld)
	}
}

type boundSettings struct{ max int }

func (s boundSettings) GetAssetLifecycleSettings(context.Context, string) (*tenantdom.AssetLifecycleSettings, error) {
	return &tenantdom.AssetLifecycleSettings{Liveness: &tenantdom.AssetLivenessSettings{MaxGonePerDay: s.max}}, nil
}

// livenessPageAssets adds n subdomains of the tenant, each with a name that
// did not resolve once (so a pass reads it again and again), in the order the
// pass reads them. The ones at the positions in gone also meet the gone rule
// and have an open finding.
func livenessPageAssets(ctx context.Context, t *testing.T, db *sql.DB, repo *AssetLivenessRepository, tenant shared.ID, n int, gone ...int) []shared.ID {
	t.Helper()
	ids := make([]shared.ID, n)
	text := make([]string, n)
	for i := range ids {
		ids[i] = shared.NewID() // time-sortable: later is read later
		text[i] = ids[i].String()
	}
	mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, status)
		SELECT u.id, $1, 'page-' || u.n || '.example.com', 'subdomain', 'active'
		FROM unnest($2::uuid[]) WITH ORDINALITY AS u(id, n)`, tenant.String(), pq.Array(text))
	now := time.Now()
	observe := func(ids []shared.ID, at time.Time, observer string) {
		t.Helper()
		obs := make([]liveness.AssetObservation, 0, len(ids))
		for _, id := range ids {
			obs = append(obs, liveness.AssetObservation{AssetID: id, Observation: liveness.Observation{
				Kind: liveness.KindNXDomain, Observer: observer}})
		}
		if _, err := repo.Observe(ctx, tenant, obs, liveness.DefaultThresholds(), at); err != nil {
			t.Fatal(err)
		}
	}
	var due []shared.ID
	isDue := map[int]bool{}
	for _, i := range gone {
		due, isDue[i] = append(due, ids[i]), true
	}
	var rest []shared.ID
	for i, id := range ids {
		if !isDue[i] {
			rest = append(rest, id)
		}
	}
	observe(rest, now, "sensor:a")
	for i, d := range []int{-5, -4, -1} {
		observe(due, now.Add(time.Duration(d)*24*time.Hour), []string{"sensor:a", "zone:b"}[i%2])
	}
	for _, id := range due {
		mustExec(t, db, `INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_outcome, last_attempt_at, last_success_at)
			VALUES ($1, $2, 'dns.dangling', 'covered', 'ok', now(), now())`, tenant.String(), id.String())
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
			VALUES ($1, $2, $3, 'dast', 'tool', 'msg', 'high', 'confirmed', $4)`,
			shared.NewID().String(), tenant.String(), id.String(), "fp-page-"+id.String())
	}
	var read int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM asset_liveness WHERE tenant_id = $1
		AND (state <> 'alive' OR reach_fails > 0 OR dns_fails > 0)`, tenant.String()).Scan(&read); err != nil {
		t.Fatal(err)
	}
	if read != n {
		t.Fatalf("setup: %d rows for the pass, want %d", read, n)
	}
	return ids
}

// A pass decides every row, not only the first page: the last of more than a
// page of names that stay not alive can still become gone.
func TestAssetLivenessReadsPastTheFirstPage(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLivenessRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	n := livenessapp.Batch + 1
	ids := livenessPageAssets(ctx, t, db, repo, tenant, n, n-1)

	svc := livenessapp.NewService(repo, livenessSettings{close: false}, nil, logger.NewNop())
	dry, err := svc.Preview(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if dry.States["gone"] != 1 || dry.WouldCloseFindings != 1 {
		t.Fatalf("dry run: %+v, want the last name gone and its finding counted", dry)
	}
	if _, err := svc.ReconcileTenant(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := db.QueryRowContext(ctx, `SELECT state FROM asset_liveness WHERE tenant_id = $1 AND asset_id = $2`,
		tenant.String(), ids[n-1].String()).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "gone" {
		t.Fatalf("the name past the first page is %s, want gone", state)
	}
}

// The daily bound counts across the pages of one pass.
func TestAssetLivenessDailyBoundAcrossPages(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLivenessRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	n := 2*livenessapp.Batch + 1 // three pages, one name due on each
	livenessPageAssets(ctx, t, db, repo, tenant, n, 0, livenessapp.Batch, n-1)

	svc := livenessapp.NewService(repo, boundSettings{max: 2}, nil, logger.NewNop())
	res, err := svc.ReconcileTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if res.Transitions[liveness.StateGone] != 2 || res.GoneHeld != 1 {
		t.Fatalf("gone %d, held %d, want 2 and 1", res.Transitions[liveness.StateGone], res.GoneHeld)
	}
}

// The host of an asset is found through the index on the lower-cased name: it
// stands alone on an empty copy of the table, so neither the other indexes nor
// what the shared tables hold decide the plan.
func TestAssetLivenessHostNameIndexFits_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	const index = "idx_assets_host_lower_name"
	var def string
	if err := tx.QueryRowContext(ctx, `SELECT pg_get_indexdef($1::regclass)`, "public."+index).Scan(&def); err != nil {
		t.Fatal(err)
	}
	onCopy := strings.Replace(def, " ON public.assets ", " ON pg_temp.assets ", 1)
	if onCopy == def {
		t.Fatalf("%s is not on public.assets: %s", index, def)
	}
	for _, q := range []string{`CREATE TEMP TABLE assets (LIKE public.assets) ON COMMIT DROP`, onCopy, `SET LOCAL enable_seqscan = off`} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	plan := planOf(ctx, t, tx, `SELECT l.asset_id, h.id `+livenessFromSQL+` WHERE l.tenant_id = '`+shared.NewID().String()+`'`)
	used := false
	for _, line := range strings.Split(plan, "\n") {
		if strings.Contains(line, "Index Cond:") && strings.Contains(line, "lower(") {
			used = true
		}
	}
	if !strings.Contains(plan, index) || !used {
		t.Errorf("the host is not looked up by %s:\n%s", index, plan)
	}
}

// A host name of another organization is never the host of an asset.
func TestAssetLivenessHostNameOfAnotherOrganization(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetLivenessRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	add := func(tid shared.ID, name, typ, sub string) shared.ID {
		t.Helper()
		id := shared.NewID()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, status) VALUES ($1, $2, $3, $4, NULLIF($5, ''), 'active')`,
			id.String(), tid.String(), name, typ, sub)
		return id
	}
	theirs := add(other, "shared.example.com", "subdomain", "")
	mustExec(t, db, `INSERT INTO asset_liveness (tenant_id, asset_id, state) VALUES ($1, $2, 'gone')`, other.String(), theirs.String())
	service := add(tenant, "https://shared.example.com", "service", "http")

	if n, err := repo.AddServicesOfGoneHosts(ctx, tenant); err != nil || n != 0 {
		t.Fatalf("services of gone hosts: %d, %v, want none", n, err)
	}
	mustExec(t, db, `INSERT INTO asset_liveness (tenant_id, asset_id, state) VALUES ($1, $2, 'unreachable')`, tenant.String(), service.String())
	rows, err := repo.Rows(ctx, tenant, true, shared.ID{}, livenessapp.Batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !rows[0].HostID.IsZero() || rows[0].Guards.HostGone {
		t.Fatalf("rows %+v, want the service without a host", rows)
	}
}
