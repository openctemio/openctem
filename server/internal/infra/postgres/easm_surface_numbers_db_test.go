package postgres

import (
	"context"
	"database/sql"
	"net/url"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/easmchange"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The figures of the attack surface pages agree: one list of exposure types,
// attributed assets everywhere, and what waits for review counted apart.
// Requires DATABASE_URL.

func seedAttribution(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID, assetID, state string, createdAt time.Time) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence, created_at)
		VALUES ($1, $2, $3, 50, $4)`, assetID, tenant.String(), state, createdAt); err != nil {
		t.Fatal(err)
	}
}

// The seeded user goes with the tenant's cleanup (the test database is fresh).
func seedScopedUser(ctx context.Context, t *testing.T, db *sql.DB, tenant shared.ID, assets ...string) shared.ID {
	t.Helper()
	user := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'scoped')`, user.String(), user.String()+"@easm.test"); err != nil {
		t.Fatal(err)
	}
	for _, a := range assets {
		if _, err := db.ExecContext(ctx, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`,
			user.String(), tenant.String(), a); err != nil {
			t.Fatal(err)
		}
	}
	return user
}

// surfaceStats is the exposure list's own count of the attack surface set, as
// the overview's link asks for it.
func surfaceStats(ctx context.Context, t *testing.T, db *DB, tenant shared.ID, scope *shared.DataScope) int64 {
	t.Helper()
	spec, err := filterspec.ParseValues(url.Values{"on_surface": {"true"}, "state": {"active,in_progress"}},
		exposure.ItemFields, filterspec.Options{Unknown: filterspec.UnknownStrict})
	if err != nil {
		t.Errorf("the list must filter by the overview's set: %v", err)
		return -1
	}
	in := filterspec.UserActorInput{TenantID: tenant, UserID: shared.NewID(), IsAdmin: scope == nil, Scope: scope}
	if scope != nil {
		in.UserID = scope.UserID
	}
	actor, err := filterspec.UserActor(in)
	if err != nil {
		t.Fatal(err)
	}
	where, err := filterspec.CompileFrom(spec, exposure.ItemFields, actor, exposure.ItemFilterFirstArg)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewExposureRepository(db).ItemStats(ctx, where, false)
	if err != nil {
		t.Fatal(err)
	}
	return st.Total
}

func sumCounts(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// Every exposure type something writes is counted on the overview, and the
// list behind the count holds the same number.
func TestEASMSurfaceNumbers_EveryProducedTypeCounts_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	now := time.Now().UTC()
	www := seedSurfaceAsset(ctx, t, sqlDB, tenant, "www.example.com", "subdomain", now)
	foreign := seedSurfaceAsset(ctx, t, sqlDB, other, "www.example.org", "subdomain", now)

	produced := []string{
		"port_open", "service_detected", "subdomain_discovered", "certificate_expiring", "certificate_expired",
		"credential_leaked", "sensitive_data_exposed", "misconfiguration", "ssl_issue", "header_missing",
		"api_exposed", "web_interface_exposed", "custom", "risky_service_exposed", "dangling_cname",
		"dangling_ns", "email_security_weak", "subdomain_takeover", "lookalike_domain",
		"third_party_script_added", "domain_expiring", "domain_expired",
	}
	for _, typ := range produced {
		seedExposure(ctx, t, sqlDB, tenant, www, typ, "high", "active")
		seedExposure(ctx, t, sqlDB, other, foreign, typ, "high", "active")
	}

	d, err := NewEASMSummaryRepository(db).Summary(ctx, tenant, nil, now, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range produced {
		if d.OpenByType[typ] != 1 {
			t.Errorf("open %s = %d, want 1", typ, d.OpenByType[typ])
		}
	}
	if got := surfaceStats(ctx, t, db, tenant, nil); got != int64(sumCounts(d.OpenBySeverity)) || got != int64(len(produced)) {
		t.Errorf("list holds %d, overview counts %d, want %d", got, sumCounts(d.OpenBySeverity), len(produced))
	}
}

// An exposure on an asset waiting for a decision is not in the overview's
// figures or "Fix first"; it is counted apart, narrowed to the caller's
// assets, and the list behind the figure agrees.
func TestEASMSurfaceNumbers_AttributedAndWaiting_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	repo := NewEASMSummaryRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	other := seedTestTenant(ctx, t, sqlDB)
	now := time.Now().UTC()
	asset := func(tn shared.ID, name, state string, created time.Time) string {
		id := seedSurfaceAsset(ctx, t, sqlDB, tn, name, "subdomain", now)
		if state != "" {
			seedAttribution(ctx, t, sqlDB, tn, id, state, created)
		}
		return id
	}
	ours := asset(tenant, "www.example.com", "", now)
	review := asset(tenant, "maybe.example.net", "needs_review", now.Add(-24*time.Hour))
	candidate := asset(tenant, "guess.example.net", "candidate", now.Add(-10*24*time.Hour))
	seen := asset(tenant, "seen.example.net", "discovered", now)
	gone := asset(tenant, "gone.example.net", "needs_review", now)
	foreign := asset(other, "maybe.example.org", "needs_review", now.Add(-40*24*time.Hour))

	seedExposure(ctx, t, sqlDB, tenant, ours, "certificate_expiring", "high", "active")
	seedExposure(ctx, t, sqlDB, tenant, nil, "lookalike_domain", "medium", "active")
	seedExposure(ctx, t, sqlDB, tenant, review, "dangling_cname", "critical", "active")
	seedExposure(ctx, t, sqlDB, tenant, candidate, "port_open", "critical", "in_progress")
	seedExposure(ctx, t, sqlDB, tenant, candidate, "ssl_issue", "low", "resolved")
	seedExposure(ctx, t, sqlDB, tenant, seen, "ssl_issue", "critical", "active")
	seedExposure(ctx, t, sqlDB, tenant, gone, "ssl_issue", "critical", "active")
	seedExposure(ctx, t, sqlDB, other, foreign, "dangling_cname", "critical", "active")
	if _, err := sqlDB.ExecContext(ctx, `UPDATE assets SET deleted_at = now() WHERE id = $1`, gone); err != nil {
		t.Fatal(err)
	}

	d, err := repo.Summary(ctx, tenant, nil, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if sumCounts(d.OpenBySeverity) != 2 || d.OpenBySeverity["critical"] != 0 {
		t.Errorf("open = %v, want only the attributed and the asset-less rows", d.OpenBySeverity)
	}
	for _, r := range d.TopRisks {
		if r.Severity == "critical" {
			t.Errorf("Fix first lists an exposure of an unattributed asset: %+v", r)
		}
	}
	if d.WaitingReview != 2 {
		t.Errorf("waiting review = %d, want 2", d.WaitingReview)
	}
	if d.OldestReviewSince == nil || now.Sub(*d.OldestReviewSince) < 9*24*time.Hour || now.Sub(*d.OldestReviewSince) > 30*24*time.Hour {
		t.Errorf("oldest waiting = %v, want the candidate of 10 days ago", d.OldestReviewSince)
	}
	if got := surfaceStats(ctx, t, db, tenant, nil); got != 2 {
		t.Errorf("list holds %d, want 2", got)
	}

	scope := &shared.DataScope{TenantID: tenant, UserID: seedScopedUser(ctx, t, sqlDB, tenant, ours, review)}
	s, err := repo.Summary(ctx, tenant, scope, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if sumCounts(s.OpenBySeverity) != 1 || s.WaitingReview != 1 {
		t.Errorf("scoped: open %v waiting %d, want 1 and 1", s.OpenBySeverity, s.WaitingReview)
	}
	if got := surfaceStats(ctx, t, db, tenant, scope); got != 1 {
		t.Errorf("scoped list holds %d, want 1", got)
	}
}

// A host that came back says so, and the change feed leaves out exposures of
// assets waiting for a decision, as it does their other changes.
func TestEASMSurfaceNumbers_ChangeFeed_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	dnsRepo := NewEASMDNSRepository(db)
	tenant := seedTestTenant(ctx, t, sqlDB)
	now := time.Now().UTC()
	at := now.Add(-24 * time.Hour)

	back := seedNamedAsset(ctx, t, dnsRepo, tenant, "back.example.com", "subdomain", "active")
	fresh := seedNamedAsset(ctx, t, dnsRepo, tenant, "new.example.com", "subdomain", "active")
	pending := seedNamedAsset(ctx, t, dnsRepo, tenant, "maybe.example.net", "subdomain", "active")
	seedAttribution(ctx, t, sqlDB, tenant, pending.String(), "needs_review", now)
	for asset, change := range map[shared.ID]string{back: "recovered", fresh: "appeared"} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO asset_state_history (tenant_id, asset_id, change_type, source, changed_at)
			VALUES ($1, $2, $3, 'scan', $4)`, tenant.String(), asset.String(), change, at); err != nil {
			t.Fatal(err)
		}
	}
	seedExposure(ctx, t, sqlDB, tenant, pending.String(), "dangling_cname", "high", "active")

	page, err := NewEASMChangeRepository(db).ListChanges(ctx, tenant, nil,
		easmchange.Query{From: now.Add(-7 * 24 * time.Hour), To: now.Add(time.Hour), Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, c := range page.Items {
		kinds[c.AssetName] = string(c.Kind)
	}
	if kinds["back.example.com"] != "host_returned" || kinds["new.example.com"] != "host_added" {
		t.Errorf("kinds = %v", kinds)
	}
	if k, ok := kinds["maybe.example.net"]; ok {
		t.Errorf("the feed lists %s of an asset waiting for review", k)
	}
	if _, err := easmchange.ParseKinds([]string{"host_returned"}); err != nil {
		t.Errorf("host_returned must be a filter value: %v", err)
	}
}
