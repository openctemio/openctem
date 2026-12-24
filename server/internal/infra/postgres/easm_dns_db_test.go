package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/easmdns"
	"github.com/openctemio/openctem/server/pkg/domain/coverage"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func seedNamedAsset(ctx context.Context, t *testing.T, r *EASMDNSRepository, tenant shared.ID, name, typ, status string) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := r.db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, $4, $5)`,
		id.String(), tenant.String(), name, typ, status); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	return id
}

// The DNS checks against the real schema (migration 000325): which names are
// due, rotation, tenant isolation, and resolve/reopen that only ever touch
// this source's own active or self-resolved exposures. Requires DATABASE_URL.
func TestEASMDNSRepository(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	r := NewEASMDNSRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)

	sub := seedNamedAsset(ctx, t, r, tenant, "shop.acme.example.com", "subdomain", "active")
	root := seedNamedAsset(ctx, t, r, tenant, "acme.example.com", "domain", "active")
	rejected := seedNamedAsset(ctx, t, r, tenant, "notours.example.com", "subdomain", "active")
	seedNamedAsset(ctx, t, r, tenant, "old.acme.example.com", "subdomain", "inactive")
	seedNamedAsset(ctx, t, r, tenant, "10.0.0.1", "ip_address", "active")
	seedNamedAsset(ctx, t, r, other, "theirs.example.com", "domain", "active")
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, 'rejected', 0)`,
		rejected.String(), tenant.String()); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	due, err := r.DueTargets(ctx, tenant, easmdns.KindDangling, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 2 {
		t.Fatalf("dangling targets = %+v, want the active domain and subdomain only", due)
	}
	email, _ := r.DueTargets(ctx, tenant, easmdns.KindEmail, now, 10)
	if len(email) != 1 || email[0].AssetID != root {
		t.Fatalf("email targets = %+v, want the domain only", email)
	}

	// Rotation: a checked name is not due again until checkedBefore passes it.
	if err := r.SaveState(ctx, tenant, sub, easmdns.KindDangling, easmdns.OutcomeOK, "", now); err != nil {
		t.Fatal(err)
	}
	due, _ = r.DueTargets(ctx, tenant, easmdns.KindDangling, now.Add(-time.Hour), 10)
	if len(due) != 1 || due[0].AssetID != root {
		t.Fatalf("after a check: %+v", due)
	}
	due, _ = r.DueTargets(ctx, tenant, easmdns.KindDangling, now.Add(time.Hour), 1)
	if len(due) != 1 || due[0].AssetID != root {
		t.Fatalf("never-checked must come first: %+v", due)
	}
	// SaveState on another tenant's asset writes nothing.
	theirs, _ := r.DueTargets(ctx, other, easmdns.KindDangling, now, 10)
	if err := r.SaveState(ctx, tenant, theirs[0].AssetID, easmdns.KindDangling, "ok", "", now); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM asset_coverage WHERE asset_id = $1 AND capability LIKE 'dns.%'`, theirs[0].AssetID.String()).Scan(&n)
	if n != 0 {
		t.Fatal("state written for another tenant's asset")
	}

	// Exposures: ours (active), another source's (active), ours accepted.
	exp := NewExposureRepository(db)
	mk := func(title, source string) *exposure.ExposureEvent {
		ev, err := exposure.NewExposureEvent(tenant, exposure.EventTypeDanglingCNAME, exposure.SeverityMedium, title, source, map[string]any{"domain": title})
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	ours, foreign, accepted := mk("Dangling CNAME: a", easmdns.Source), mk("Dangling CNAME: b", "other_tool"), mk("Dangling CNAME: c", easmdns.Source)
	if err := exp.BulkUpsert(ctx, []*exposure.ExposureEvent{ours, foreign, accepted}); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE exposure_events SET state = 'accepted' WHERE tenant_id = $1 AND fingerprint = $2`, tenant.String(), accepted.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	fps := []string{ours.Fingerprint(), foreign.Fingerprint(), accepted.Fingerprint()}
	if n, err := r.ResolveAuto(ctx, other, easmdns.Source, fps, easmdns.AutoResolveNote); err != nil || n != 0 {
		t.Fatalf("another tenant resolved %d (%v)", n, err)
	}
	if n, err := r.ResolveAuto(ctx, tenant, easmdns.Source, fps, easmdns.AutoResolveNote); err != nil || n != 1 {
		t.Fatalf("resolve: %d %v, want only our active one", n, err)
	}
	state := func(fp string) string {
		var s string
		_ = sqlDB.QueryRowContext(ctx, `SELECT state FROM exposure_events WHERE tenant_id = $1 AND fingerprint = $2`, tenant.String(), fp).Scan(&s)
		return s
	}
	if state(ours.Fingerprint()) != "resolved" || state(foreign.Fingerprint()) != "active" || state(accepted.Fingerprint()) != "accepted" {
		t.Fatal("resolve touched the wrong exposures")
	}
	var hist int
	_ = sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM exposure_state_history h JOIN exposure_events e ON e.id = h.exposure_event_id
		WHERE e.fingerprint = $1 AND h.new_state = 'resolved'`, ours.Fingerprint()).Scan(&hist)
	if hist != 1 {
		t.Fatalf("resolution history rows = %d", hist)
	}
	// A person's resolution (other note) is never reopened; ours is.
	if _, err := sqlDB.ExecContext(ctx, `UPDATE exposure_events SET state = 'resolved', resolution_notes = 'fixed by hand' WHERE fingerprint = $1`, foreign.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if n, err := r.ReopenAuto(ctx, tenant, easmdns.Source, fps, easmdns.AutoResolveNote); err != nil || n != 1 || state(ours.Fingerprint()) != "active" {
		t.Fatalf("reopen: %d %v state=%s", n, err, state(ours.Fingerprint()))
	}
	if state(foreign.Fingerprint()) != "resolved" {
		t.Fatal("a resolution by a person was reopened")
	}

	// Lock: one holder per tenant and kind.
	rel, ok, err := r.TryLockTenant(ctx, tenant, easmdns.KindDangling)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, _ := NewEASMDNSRepository(db).TryLockTenant(ctx, tenant, easmdns.KindDangling); ok {
		t.Fatal("second holder took the lock")
	}
	if rel2, ok, _ := r.TryLockTenant(ctx, tenant, easmdns.KindEmail); !ok {
		t.Fatal("email lock blocked by the dangling lock")
	} else {
		rel2()
	}
	rel()
}

// Every exposure type the domain knows is accepted by the database CHECK
// constraint, so a new type cannot ship without its migration.
func TestExposureEventTypes_MatchTheCheckConstraint(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	exp := NewExposureRepository(&DB{DB: sqlDB})
	tenant := seedTestTenant(ctx, t, sqlDB)
	for _, typ := range exposure.AllEventTypes() {
		ev, err := exposure.NewExposureEvent(tenant, typ, exposure.SeverityLow, "type check "+string(typ), "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := exp.BulkUpsert(ctx, []*exposure.ExposureEvent{ev}); err != nil {
			t.Errorf("event type %q rejected by the database: %v", typ, err)
		}
	}
}

// 22c B3: the email check takes root-domain seeds and verified domains with
// no domain asset by name, never another tenant's, never a rejected
// (tombstoned) name, and drops the name once a domain asset covers it.
func TestEASMDNSRepository_EmailNameTargets(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	r := NewEASMDNSRepository(&DB{DB: sqlDB})
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Discovery roots are permanent domain entries with discovery on
	// (research/53 SC1; seeds folded into entries).
	seed := func(tn shared.ID, v string, on bool) {
		exec(`INSERT INTO scope_targets (tenant_id, target_type, pattern, status, discovery) VALUES ($1, 'domain', $2, 'active', $3)`,
			tn.String(), "*."+v, on)
	}
	seed(tenant, "seeded.example", true)
	seed(tenant, "paused.example", false)
	seed(tenant, "covered.example", true)
	seed(tenant, "rejected.example", true)
	seed(other, "theirs.example", true)
	exec(`INSERT INTO verified_domains (id, tenant_id, domain, verification_token, status) VALUES ($1, $2, 'verified.example', 'x', 'verified')`,
		shared.NewID().String(), tenant.String())
	exec(`INSERT INTO verified_domains (id, tenant_id, domain, verification_token, status) VALUES ($1, $2, 'pending.example', 'x', 'pending')`,
		shared.NewID().String(), tenant.String())
	exec(`INSERT INTO easm_tombstones (tenant_id, name) VALUES ($1, 'rejected.example')`, tenant.String())
	covered := seedNamedAsset(ctx, t, r, tenant, "covered.example", "domain", "active")

	now := time.Now().UTC()
	names := func() map[string]shared.ID {
		t.Helper()
		due, err := r.DueTargets(ctx, tenant, easmdns.KindEmail, now, 50)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]shared.ID{}
		for _, d := range due {
			out[d.Name] = d.AssetID
		}
		return out
	}
	got := names()
	want := map[string]bool{"seeded.example": true, "verified.example": true, "covered.example": true}
	if len(got) != len(want) {
		t.Fatalf("email targets = %v", got)
	}
	for n := range want {
		if _, ok := got[n]; !ok {
			t.Fatalf("missing %s in %v", n, got)
		}
	}
	if got["covered.example"] != covered || !got["seeded.example"].IsZero() {
		t.Fatalf("asset/name targets mixed up: %v", got)
	}

	// A checked name is not due again until the window passes.
	if err := r.SaveNameState(ctx, tenant, "seeded.example", easmdns.KindEmail, easmdns.OutcomeOK, "", now); err != nil {
		t.Fatal(err)
	}
	if err := r.SaveState(ctx, tenant, shared.ID{}, easmdns.KindEmail, easmdns.OutcomeOK, "", now); err == nil {
		t.Fatal("SaveState without an asset must refuse")
	}
	due, _ := r.DueTargets(ctx, tenant, easmdns.KindEmail, now.Add(-time.Hour), 50)
	for _, d := range due {
		if d.Name == "seeded.example" {
			t.Fatal("checked name is due again")
		}
	}
	// The dangling check never takes name targets; another tenant sees only its own.
	if dang, _ := r.DueTargets(ctx, tenant, easmdns.KindDangling, now, 50); len(dang) != 1 {
		t.Fatalf("dangling targets = %+v", dang)
	}
	theirs, _ := r.DueTargets(ctx, other, easmdns.KindEmail, now, 50)
	if len(theirs) != 1 || theirs[0].Name != "theirs.example" {
		t.Fatalf("tenant B email targets = %+v", theirs)
	}
}

// A name still in review (what a sensor report creates) is looked up by the
// platform resolver only while the tenant scope covers it; a name in the
// inventory always is (research/84 F9). Requires DATABASE_URL.
func TestEASMDNSRepository_UnconfirmedNamesOnlyInScope(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	r := NewEASMDNSRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)

	attribute := func(id shared.ID, state string) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, $3, 50)`,
			id.String(), tenant.String(), state); err != nil {
			t.Fatal(err)
		}
	}
	scope := func(tenantID shared.ID, kind, pattern, status string) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO scope_targets (tenant_id, target_type, pattern, status) VALUES ($1, $2, $3, $4)`,
			tenantID.String(), kind, pattern, status); err != nil {
			t.Fatal(err)
		}
	}
	asset := func(name, state string) shared.ID {
		t.Helper()
		id := seedNamedAsset(ctx, t, r, tenant, name, "subdomain", "active")
		if state != "" {
			attribute(id, state)
		}
		return id
	}

	confirmed := asset("www.acme.example", "confirmed")
	legacy := asset("legacy.acme.example", "") // no record: in the inventory
	dependency := asset("cdn.vendor.example", "dependency")
	inScope := asset("dev.acme.example", "needs_review")
	apex := asset("acme.example", "candidate")
	exact := asset("api.partner.example", "candidate")
	outside := asset("victim.third-party.example", "candidate")
	excluded := asset("lab.acme.example", "needs_review")
	belowExact := asset("x.api.partner.example", "candidate")
	inactiveScope := asset("old.gone.example", "needs_review")
	expiredScope := asset("tmp.expired.example", "needs_review")
	rejected := asset("no.acme.example", "rejected")
	otherScoped := asset("a.theirs.example", "needs_review")

	scope(tenant, "domain", "*.acme.example", "active")
	scope(tenant, "subdomain", "api.partner.example", "active")
	scope(tenant, "domain", "*.gone.example", "inactive")
	scope(tenant, "domain", "*.expired.example", "active")
	if _, err := sqlDB.ExecContext(ctx, `UPDATE scope_targets SET expires_at = now() - interval '1 hour' WHERE tenant_id = $1 AND pattern = '*.expired.example'`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	scope(other, "domain", "*.theirs.example", "active") // another tenant's scope covers nothing here
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at)
		VALUES ($1, 'subdomain', 'lab.acme.example', 'lab', 'active', now())`, tenant.String()); err != nil {
		t.Fatal(err)
	}

	due, err := r.DueTargets(ctx, tenant, easmdns.KindDangling, time.Now().UTC(), 50)
	if err != nil {
		t.Fatal(err)
	}
	got := map[shared.ID]bool{}
	for _, d := range due {
		got[d.AssetID] = true
	}
	want := []shared.ID{confirmed, legacy, dependency, inScope, apex, exact}
	for _, id := range want {
		if !got[id] {
			t.Errorf("asset %s must be checked; got %+v", id, due)
		}
	}
	for _, id := range []shared.ID{outside, excluded, belowExact, inactiveScope, expiredScope, rejected, otherScoped} {
		if got[id] {
			t.Errorf("asset %s must not be checked; got %+v", id, due)
		}
	}
	if len(due) != len(want) {
		t.Fatalf("due = %+v, want exactly the %d eligible names", due, len(want))
	}
}

// A check that could not ask a private name server is not covered, and the
// asset's coverage says why until a check succeeds.
func TestEASMDNSRepository_PrivateNameServerReason_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	r := NewEASMDNSRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	asset := seedNamedAsset(ctx, t, r, tenant, "dev.example.com", "subdomain", "active")
	read := func() (state, reason, outcome, lastErr string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT state, reason, last_outcome, last_error FROM asset_coverage
			WHERE tenant_id = $1 AND asset_id = $2 AND capability = 'dns.dangling'`, tenant.String(), asset.String()).Scan(&state, &reason, &outcome, &lastErr); err != nil {
			t.Fatal(err)
		}
		return state, reason, outcome, lastErr
	}
	now := time.Now().UTC()
	if err := r.SaveState(ctx, tenant, asset, easmdns.KindDangling, easmdns.OutcomePrivateServer, "ns1.example.com", now); err != nil {
		t.Fatal(err)
	}
	if state, reason, outcome, lastErr := read(); state != "failed" || reason != "private_name_server" || !coverage.IsPlatformSide(outcome) || lastErr != "ns1.example.com" {
		t.Fatalf("%s %s %s %s", state, reason, outcome, lastErr)
	}
	if err := r.SaveState(ctx, tenant, asset, easmdns.KindDangling, easmdns.OutcomeOK, "", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if state, reason, _, lastErr := read(); state != "covered" || reason != "" || lastErr != "" {
		t.Fatalf("after a good check: %s %q %q", state, reason, lastErr)
	}
	// A delegation left out because of a scope exclusion is not covered either.
	if err := r.SaveState(ctx, tenant, asset, easmdns.KindDangling, easmdns.OutcomeExcluded, "", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if state, reason, outcome, _ := read(); state != "failed" || reason != "excluded" || !coverage.IsPlatformSide(outcome) {
		t.Fatalf("excluded: %s %q %q", state, reason, outcome)
	}
}

// A check that was not made says nothing about the asset: however often that
// happens, no failure is counted, no alert is raised and nothing is paused.
func TestEASMDNSRepository_UncheckedIsNoFailure_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	r := NewEASMDNSRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	now := time.Now().UTC().Add(-30 * 24 * time.Hour)
	for _, outcome := range []string{easmdns.OutcomePrivateServer, easmdns.OutcomeInternalDomain, easmdns.OutcomeExcluded, easmdns.OutcomeUnknown} {
		asset := seedNamedAsset(ctx, t, r, tenant, outcome[:3]+".example.com", "subdomain", "active")
		for i := range 12 {
			if err := r.SaveState(ctx, tenant, asset, easmdns.KindDangling, outcome, "", now.Add(time.Duration(i)*24*time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		var streak, platform int
		var state, reason string
		if err := db.QueryRowContext(ctx, `SELECT fail_streak, platform_fail_streak, state, reason FROM asset_coverage
			WHERE tenant_id = $1 AND asset_id = $2 AND capability = 'dns.dangling'`, tenant.String(), asset.String()).Scan(&streak, &platform, &state, &reason); err != nil {
			t.Fatal(err)
		}
		if streak != 0 || platform != 0 || state != "failed" {
			t.Errorf("%s: streak %d, platform streak %d, state %s", outcome, streak, platform, state)
		}
		if want := map[string]string{easmdns.OutcomeUnknown: ""}; reason != outcome && reason != want[outcome] {
			t.Errorf("%s: reason %q", outcome, reason)
		}
		if h := coverage.Conditions([]coverage.CapabilityHealth{{Capability: "dns.dangling", Failing: 1}}); len(h) != 0 {
			t.Errorf("%s: alert %v", outcome, h)
		}
	}
}
