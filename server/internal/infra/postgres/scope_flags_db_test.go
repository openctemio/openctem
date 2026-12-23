package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type scopeFlagFixture struct {
	t  *testing.T
	db *sql.DB
}

func (x scopeFlagFixture) asset(tid shared.ID, name, typ, status string) string {
	x.t.Helper()
	id := shared.NewID().String()
	mustExec(x.t, x.db, `INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, $4, $5)`,
		id, tid.String(), name, typ, status)
	return id
}

func (x scopeFlagFixture) finding(tid shared.ID, assetID, severity string) string {
	x.t.Helper()
	id := shared.NewID().String()
	mustExec(x.t, x.db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
		VALUES ($1, $2, $3, 'dast', 'tool', 'msg', $4, 'new', $5)`, id, tid.String(), assetID, severity, "fp-flag-"+id)
	return id
}

func (x scopeFlagFixture) exposure(tid shared.ID, assetID string) string {
	x.t.Helper()
	id := shared.NewID().String()
	mustExec(x.t, x.db, `INSERT INTO exposure_events (id, tenant_id, asset_id, event_type, title, fingerprint, source)
		VALUES ($1, $2, $3, 'port_open', 't', $4, 'test')`, id, tid.String(), assetID, "fp-flag-"+id)
	return id
}

func (x scopeFlagFixture) exclusion(tid shared.ID, typ, pattern, kind string) string {
	x.t.Helper()
	var id string
	if err := x.db.QueryRowContext(context.Background(), `
		INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, kind)
		VALUES ($1, $2, $3, 'test', 'active', 'a', now(), 'r', $4) RETURNING id::text`,
		tid.String(), typ, pattern, kind).Scan(&id); err != nil {
		x.t.Fatal(err)
	}
	return id
}

func (x scopeFlagFixture) kind(assetID string) string {
	x.t.Helper()
	var k sql.NullString
	if err := x.db.QueryRowContext(context.Background(), `SELECT out_of_scope_kind FROM assets WHERE id = $1`, assetID).Scan(&k); err != nil {
		x.t.Fatal(err)
	}
	return k.String
}

func (x scopeFlagFixture) hidden(table, id string) bool {
	x.t.Helper()
	var h bool
	if err := x.db.QueryRowContext(context.Background(), `SELECT asset_out_of_scope FROM `+table+` WHERE id = $1`, id).Scan(&h); err != nil {
		x.t.Fatal(err)
	}
	return h
}

func (x scopeFlagFixture) sync(repo *ScopeEffectsRepository, tid shared.ID) {
	x.t.Helper()
	if _, err := repo.SyncAssetFlags(context.Background(), tid, 1000, true); err != nil {
		x.t.Fatal(err)
	}
	if _, _, err := repo.SyncFlagCopies(context.Background(), tid, 1000, 1); err != nil {
		x.t.Fatal(err)
	}
}

// Every kind of out of scope is stored on the asset; not ours, retired and
// archived hide its findings and exposures, do not scan does not. Partial,
// pending, ended and other tenants' exclusions do nothing;
// taking the reason away brings everything back unchanged.
// Requires DATABASE_URL.
func TestScopeFlags(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)

	want := map[string]string{} // asset id -> kind
	add := func(name, typ, status, kind string) string {
		id := x.asset(tenant, name, typ, status)
		want[id] = kind
		return id
	}
	dns := add("closed.example.com", "subdomain", "active", "retired")
	fragile := add("fragile.example.com", "subdomain", "active", "do_not_scan")
	add("a.sold.example.com", "subdomain", "active", "not_ours")
	add("203.0.113.7", "ip_address", "active", "retired")
	add("maint.example.com", "subdomain", "active", "do_not_scan") // temporary
	add("typo.example.net", "domain", "active", "not_ours")        // decision
	archived := add("old.example.org", "domain", "archived", "archived")
	add("both.example.org", "domain", "archived", "retired") // the exclusion says more
	// Of several reasons one that hides wins, whatever its order in time.
	add("archived-fragile.example.org", "domain", "archived", "archived")
	add("both.fragile.example.com", "subdomain", "active", "not_ours")
	for _, n := range []string{"app.example.com", "pending.example.com", "ended.example.com", "partial.example.com", "off.example.com"} {
		add(n, "subdomain", "active", "")
	}
	theirs := x.asset(other, "fragile.example.com", "subdomain", "active")
	theirFinding := x.finding(other, theirs, "critical")

	closed := x.exclusion(tenant, "domain", "closed.example.com", "retired")
	x.exclusion(tenant, "domain", "fragile.example.com", "do_not_scan")
	x.exclusion(tenant, "domain", "archived-fragile.example.org", "do_not_scan")
	x.exclusion(tenant, "domain", "both.fragile.example.com", "do_not_scan")
	x.exclusion(tenant, "domain", "both.fragile.example.com", "not_ours")
	x.exclusion(tenant, "domain", "*.sold.example.com", "not_ours")
	x.exclusion(tenant, "cidr", "203.0.113.0/28", "retired")
	x.exclusion(tenant, "domain", "both.example.org", "retired")
	mustExec(t, db, `UPDATE scope_exclusions SET expires_at = now() + interval '1 day' WHERE id = $1`,
		x.exclusion(tenant, "domain", "maint.example.com", "do_not_scan"))
	mustExec(t, db, `UPDATE scope_exclusions SET approved_at = NULL WHERE id = $1`,
		x.exclusion(tenant, "domain", "pending.example.com", "not_ours"))
	mustExec(t, db, `UPDATE scope_exclusions SET expires_at = now() - interval '1 minute' WHERE id = $1`,
		x.exclusion(tenant, "domain", "ended.example.com", "do_not_scan"))
	mustExec(t, db, `UPDATE scope_exclusions SET status = 'inactive' WHERE id = $1`,
		x.exclusion(tenant, "domain", "off.example.com", "do_not_scan"))
	x.exclusion(tenant, "scanner", "partial.example.com", "do_not_scan")
	for id := range want {
		var name string
		if err := db.QueryRowContext(ctx, `SELECT name FROM assets WHERE id = $1`, id).Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name == "typo.example.net" {
			mustExec(t, db, `INSERT INTO asset_attributions (tenant_id, asset_id, state, confidence, decided_at) VALUES ($1, $2, 'rejected', 0, now())`,
				tenant.String(), id)
		}
	}

	findings, exposures := map[string]string{}, map[string]string{}
	for id := range want {
		findings[id], exposures[id] = x.finding(tenant, id, "critical"), x.exposure(tenant, id)
	}
	x.sync(repo, tenant)
	x.sync(repo, other)

	for id, kind := range want {
		if got := x.kind(id); got != kind {
			t.Errorf("asset %s: kind %q, want %q", id, got, kind)
		}
		hides := kind != "" && kind != "do_not_scan"
		if x.hidden("findings", findings[id]) != hides || x.hidden("exposure_events", exposures[id]) != hides {
			t.Errorf("asset %s (%q): finding or exposure hidden is not %v", id, kind, hides)
		}
	}
	if x.kind(theirs) != "" || x.hidden("findings", theirFinding) {
		t.Error("another tenant's exclusion flagged this tenant's asset")
	}

	// The inventory's own answer is the same for every live, unarchived asset.
	var differ int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM assets a WHERE a.tenant_id = $1 AND a.status <> 'archived'
		AND (a.out_of_scope_kind IS NOT NULL) <> (`+assetlist.ScopeStatusSQL("a")+` = 'excluded')`, tenant.String()).Scan(&differ); err != nil {
		t.Fatal(err)
	}
	if differ != 0 {
		t.Errorf("%d assets where the flag and the inventory scope status disagree", differ)
	}

	// Nothing about the finding itself changed, and an open editor still saves.
	var status string
	var version int64
	if err := db.QueryRowContext(ctx, `SELECT status, row_version FROM findings WHERE id = $1`, findings[dns]).Scan(&status, &version); err != nil {
		t.Fatal(err)
	}
	if status != "new" || version != 0 {
		t.Errorf("status %s, row_version %d: hiding changed the finding", status, version)
	}

	// New rows on a hidden asset are hidden from the start, those of one that
	// must not be scanned are not; moving a finding to an asset in scope shows it.
	if x.hidden("findings", x.finding(tenant, fragile, "critical")) || x.hidden("exposure_events", x.exposure(tenant, fragile)) {
		t.Error("a row created on a do-not-scan asset is hidden")
	}
	late := x.finding(tenant, dns, "low")
	if !x.hidden("findings", late) || !x.hidden("exposure_events", x.exposure(tenant, dns)) {
		t.Error("a row created on an out-of-scope asset is visible")
	}
	for id, kind := range want {
		if kind == "" {
			mustExec(t, db, `UPDATE findings SET asset_id = $2 WHERE id = $1`, late, id)
			break
		}
	}
	if x.hidden("findings", late) {
		t.Error("a finding moved to an asset in scope stayed hidden")
	}

	// A second pass has nothing to do.
	if m, err := repo.SyncAssetFlags(ctx, tenant, 1000, true); err != nil || m.Total() != 0 {
		t.Errorf("second pass moved %+v (%v)", m, err)
	}
	if n, more, err := repo.SyncFlagCopies(ctx, tenant, 1000, 1); err != nil || n != 0 || more {
		t.Errorf("second pass moved %d copies (%v)", n, err)
	}

	// The reasons go away: everything comes back.
	mustExec(t, db, `UPDATE scope_exclusions SET status = 'inactive' WHERE id = $1`, closed)
	mustExec(t, db, `UPDATE assets SET status = 'active' WHERE id = $1`, archived)
	x.sync(repo, tenant)
	for _, id := range []string{dns, archived} {
		if x.kind(id) != "" || x.hidden("findings", findings[id]) || x.hidden("exposure_events", exposures[id]) {
			t.Errorf("asset %s did not come back", id)
		}
	}
}

// Hiding an asset, or bringing it back, is not an edit: "recently updated"
// lists and periods read from updated_at must not show it as one. An update
// that also changes something else, and any ordinary one, still counts.
// Requires DATABASE_URL.
func TestScopeFlagsKeepUpdatedAt(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	const old = "2020-01-02"
	type row struct{ table, id string }
	// moved reports whether the row's updated_at left its old value.
	moved := func(r row) bool {
		t.Helper()
		var m bool
		if err := db.QueryRowContext(ctx, `SELECT updated_at <> $2::timestamptz FROM `+r.table+` WHERE id = $1`, r.id, old).Scan(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	add := func(name string) []row {
		a, f, e := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, status, updated_at) VALUES ($1, $2, $3, 'subdomain', 'active', $4)`,
			a, tenant.String(), name, old)
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, updated_at)
			VALUES ($1, $2, $3, 'dast', 'tool', 'msg', 'high', 'new', $4, $5)`, f, tenant.String(), a, "fp-upd-"+f, old)
		mustExec(t, db, `INSERT INTO exposure_events (id, tenant_id, asset_id, event_type, title, fingerprint, source, updated_at)
			VALUES ($1, $2, $3, 'port_open', 't', $4, 'test', $5)`, e, tenant.String(), a, "fp-upd-"+e, old)
		return []row{{"assets", a}, {"findings", f}, {"exposure_events", e}}
	}
	unmoved := func(step string, rows []row) {
		t.Helper()
		for _, r := range rows {
			if moved(r) {
				t.Errorf("%s moved updated_at of %s", step, r.table)
			}
		}
	}

	rows := add("quiet.example.com")
	unmoved("an insert", rows)
	excl := x.exclusion(tenant, "domain", "quiet.example.com", "retired")
	x.sync(repo, tenant)
	if x.kind(rows[0].id) == "" || !x.hidden("findings", rows[1].id) || !x.hidden("exposure_events", rows[2].id) {
		t.Fatal("the asset is not hidden")
	}
	unmoved("hiding", rows)

	// New rows of a hidden asset: the insert trigger writes them a second time.
	late, lateExp := shared.NewID().String(), shared.NewID().String()
	mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, updated_at)
		VALUES ($1, $2, $3, 'dast', 'tool', 'msg', 'high', 'new', $4, $5)`, late, tenant.String(), rows[0].id, "fp-upd-"+late, old)
	mustExec(t, db, `INSERT INTO exposure_events (id, tenant_id, asset_id, event_type, title, fingerprint, source, updated_at)
		VALUES ($1, $2, $3, 'port_open', 't', $4, 'test', $5)`, lateExp, tenant.String(), rows[0].id, "fp-upd-"+lateExp, old)
	rows = append(rows, row{"findings", late}, row{"exposure_events", lateExp})
	if !x.hidden("findings", late) || !x.hidden("exposure_events", lateExp) {
		t.Fatal("a new row of a hidden asset is visible")
	}
	unmoved("an insert on a hidden asset", rows)

	mustExec(t, db, `UPDATE scope_exclusions SET status = 'inactive' WHERE id = $1`, excl)
	x.sync(repo, tenant)
	if x.kind(rows[0].id) != "" || x.hidden("findings", late) || x.hidden("exposure_events", lateExp) {
		t.Fatal("the asset did not come back")
	}
	unmoved("bringing back", rows)

	// Everything else still counts, also after flags changed in the same transaction.
	other := map[string]string{"assets": "name = name || 'x'", "findings": "message = 'edited'", "exposure_events": "title = 'edited'"}
	flag := map[string]string{"assets": "out_of_scope_kind = 'retired', out_of_scope_since = now()",
		"findings": "asset_out_of_scope = true", "exposure_events": "asset_out_of_scope = true"}
	for i, r := range add("both.example.com") {
		mustExec(t, db, `UPDATE `+r.table+` SET `+flag[r.table]+`, `+other[r.table]+` WHERE id = $1`, r.id)
		if !moved(r) {
			t.Errorf("an update of the flag and another column of %s kept updated_at", r.table)
		}
		plain := add("plain" + string(rune('a'+i)) + ".example.com")[i]
		mustExec(t, db, `UPDATE `+r.table+` SET `+other[r.table]+` WHERE id = $1`, plain.id)
		if !moved(plain) {
			t.Errorf("an ordinary update of %s kept updated_at", r.table)
		}
	}
	hiddenAsset := add("hidden.example.com")
	mustExec(t, db, `UPDATE assets SET out_of_scope_kind = 'retired', out_of_scope_since = now() WHERE id = $1`, hiddenAsset[0].id)
	target := add("moves.example.com")
	mustExec(t, db, `UPDATE findings SET asset_id = $2 WHERE id = $1`, target[1].id, hiddenAsset[0].id)
	if !x.hidden("findings", target[1].id) || !moved(target[1]) {
		t.Error("a finding moved to a hidden asset must take its flag and count as updated")
	}

	// The insert trigger's marker ends with its own update.
	if err := (&DB{DB: db}).Transaction(ctx, func(tx *sql.Tx) error {
		id := shared.NewID().String()
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint, updated_at)
			VALUES ($1, $2, $3, 'dast', 'tool', 'msg', 'high', 'new', $4, $5)`, id, tenant.String(), hiddenAsset[0].id, "fp-upd-"+id, old); err != nil {
			return err
		}
		var m bool
		if err := tx.QueryRowContext(ctx, `UPDATE findings SET message = 'edited', asset_out_of_scope = false WHERE id = $1
			RETURNING updated_at <> $2::timestamptz`, id, old).Scan(&m); err != nil {
			return err
		}
		if !m {
			t.Error("an edit after an insert on a hidden asset, in one transaction, kept updated_at")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Every move writes one audit row naming its cause and what it hides;
// hiding a critical finding is high. "Since" survives a change of reason.
// Requires DATABASE_URL.
func TestScopeFlagsAudit(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	crit, low := x.asset(tenant, "crit.example.com", "subdomain", "active"), x.asset(tenant, "low.example.com", "subdomain", "active")
	x.finding(tenant, crit, "critical")
	x.finding(tenant, crit, "low")
	x.finding(tenant, low, "low")
	exCrit := x.exclusion(tenant, "domain", "crit.example.com", "not_ours")
	x.exclusion(tenant, "domain", "low.example.com", "not_ours")
	x.sync(repo, tenant)

	type row struct {
		action, severity string
		meta             struct {
			From, To   string
			Hidden     bool
			Exclusions []struct{ ID, Kind string }
			Open       int `json:"open_findings"`
			Critical   int `json:"critical_findings"`
		}
	}
	last := func(assetID string) (r row, n int) {
		t.Helper()
		rows, err := db.QueryContext(ctx, `SELECT action, severity, metadata FROM audit_logs
			WHERE tenant_id = $1 AND resource_type = 'asset' AND resource_id = $2 ORDER BY logged_at`, tenant.String(), assetID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			r = row{}
			if err := rows.Scan(&r.action, &r.severity, &raw); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &r.meta); err != nil {
				t.Fatal(err)
			}
			n++
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return r, n
	}
	r, n := last(crit)
	if n != 1 || r.action != "asset.out_of_scope" || r.severity != "high" || r.meta.To != "not_ours" || !r.meta.Hidden ||
		r.meta.Open != 2 || r.meta.Critical != 1 || len(r.meta.Exclusions) != 1 || r.meta.Exclusions[0].ID != exCrit {
		t.Fatalf("critical asset: %d rows, last %+v", n, r)
	}
	if r, n = last(low); n != 1 || r.severity != "medium" {
		t.Fatalf("low asset: %d rows, last %+v", n, r)
	}

	var since, after string
	get := func(dst *string) {
		if err := db.QueryRowContext(ctx, `SELECT out_of_scope_since::text FROM assets WHERE id = $1`, crit).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	get(&since)
	mustExec(t, db, `UPDATE scope_exclusions SET kind = 'retired' WHERE id = $1`, exCrit)
	x.sync(repo, tenant)
	get(&after)
	if r, n = last(crit); n != 2 || r.meta.From != "not_ours" || r.meta.To != "retired" || since != after {
		t.Fatalf("change of reason: %d rows, last %+v, since %s then %s", n, r, since, after)
	}
	// Still out of scope, but nothing is hidden any more: no alarm.
	mustExec(t, db, `UPDATE scope_exclusions SET kind = 'do_not_scan' WHERE id = $1`, exCrit)
	x.sync(repo, tenant)
	if r, n = last(crit); n != 3 || r.meta.To != "do_not_scan" || r.meta.Hidden || r.severity != "medium" || r.meta.Critical != 1 {
		t.Fatalf("do not scan: %d rows, last %+v", n, r)
	}
	mustExec(t, db, `DELETE FROM scope_exclusions WHERE id = $1`, exCrit)
	x.sync(repo, tenant)
	if r, n = last(crit); n != 4 || r.action != "asset.back_in_scope" || r.meta.From != "do_not_scan" {
		t.Fatalf("back in scope: %d rows, last %+v", n, r)
	}
}

// A batch moves no more than its limit, and the next one goes on.
// Requires DATABASE_URL.
func TestScopeFlagsBatches(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	var assets []string
	for _, n := range []string{"a", "b", "c"} {
		assets = append(assets, x.asset(tenant, n+".example.com", "subdomain", "active"))
		x.finding(tenant, assets[len(assets)-1], "low")
	}
	x.exclusion(tenant, "domain", "*.example.com", "retired")
	for i, want := range []int{2, 1, 0} {
		if m, err := repo.SyncAssetFlags(ctx, tenant, 2, true); err != nil || m.Out != want {
			t.Fatalf("asset batch %d: %+v (%v), want %d", i, m, err, want)
		}
	}
	// Two findings on one asset may fall in two batches.
	x.finding(tenant, assets[0], "low")
	mustExec(t, db, `UPDATE findings SET asset_out_of_scope = false WHERE tenant_id = $1`, tenant.String())
	for i, want := range []struct {
		batch, max, moved int
		more              bool
	}{{1, 2, 2, true}, {1, 9, 2, false}, {1, 9, 0, false}} {
		if n, more, err := repo.SyncFlagCopies(ctx, tenant, want.batch, want.max); err != nil || n != want.moved || more != want.more {
			t.Fatalf("copies %d: %d, more %v (%v), want %+v", i, n, more, err, want)
		}
	}
	mustExec(t, db, `UPDATE assets SET out_of_scope_kind = NULL, out_of_scope_since = NULL WHERE tenant_id = $1`, tenant.String())
	if n, more, err := repo.SyncFlagCopies(ctx, tenant, 1, 9); err != nil || n != 4 || more {
		t.Fatalf("copies back: %d, more %v (%v), want 4", n, more, err)
	}
	tenants, err := repo.TenantsWithScopeEffects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range tenants {
		if id == tenant {
			return
		}
	}
	t.Fatal("a tenant with only an exclusion is not reconciled")
}

// New rows take their asset's flag, many in one statement: only those of a
// hidden asset, only in their own organization, and without counting as an
// edit. A row that moves takes the flag of its new asset. Requires
// DATABASE_URL.
func TestScopeFlagOnNewRows(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	hidden, shown := x.asset(tenant, "hidden.example.com", "subdomain", "active"), x.asset(tenant, "shown.example.com", "subdomain", "active")
	mustExec(t, db, `UPDATE assets SET out_of_scope_kind = 'archived', out_of_scope_since = now() WHERE id = $1`, hidden)
	mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
		SELECT gen_random_uuid(), $1::uuid, CASE WHEN g % 2 = 0 THEN $2::uuid ELSE $3::uuid END, 'dast', 'tool', 'msg', 'low', 'new',
			'fp-new-' || $2::text || g FROM generate_series(1, 10) g`, tenant.String(), hidden, shown)
	count := func(assetID string, flag bool) (n, edited int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE row_version <> 0) FROM findings
			WHERE asset_id = $1 AND asset_out_of_scope = $2`, assetID, flag).Scan(&n, &edited); err != nil {
			t.Fatal(err)
		}
		return n, edited
	}
	if n, edited := count(hidden, true); n != 5 || edited != 0 {
		t.Errorf("new findings of the hidden asset: %d flagged, %d counted as edited; want 5 and 0", n, edited)
	}
	if n, _ := count(shown, false); n != 5 {
		t.Errorf("new findings of the visible asset: %d not flagged, want 5", n)
	}
	if !x.hidden("exposure_events", x.exposure(tenant, hidden)) || x.hidden("exposure_events", x.exposure(tenant, shown)) {
		t.Error("a new exposure does not take its asset's flag")
	}
	mustExec(t, db, `UPDATE findings SET asset_id = $2 WHERE asset_id = $1`, shown, hidden)
	if n, _ := count(hidden, true); n != 10 {
		t.Errorf("after moving five findings to the hidden asset %d are flagged, want 10", n)
	}
	mustExec(t, db, `UPDATE findings SET asset_id = $2 WHERE asset_id = $1`, hidden, shown)
	if n, _ := count(shown, false); n != 10 {
		t.Errorf("after moving all to the visible asset %d are shown, want 10", n)
	}
}

// A batch costs what its rows cost, whatever the connection did before. The
// triggers of findings match old and new rows, and the database keeps that
// plan per connection, made for the size of the first batch it saw: after a
// batch of one row, 3,000 rows were compared with each other, nine million
// times in each of three triggers. Requires DATABASE_URL.
func TestScopeFlagCopiesAfterASmallBatch(t *testing.T) {
	db := openSensorDB(t)
	db.SetMaxOpenConns(1) // one connection, as one worker keeps using
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	small, large := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	x.finding(small, x.asset(small, "one.example.com", "subdomain", "active"), "low")
	mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, fingerprint)
		SELECT gen_random_uuid(), $1::uuid, $2::uuid, 'dast', 'tool', 'msg', 'low', 'new', 'fp-flag-' || $2::text || g FROM generate_series(1, 3000) g`,
		large.String(), x.asset(large, "many.example.com", "subdomain", "active"))
	move := func(tenant shared.ID, hide bool, want int) time.Duration {
		t.Helper()
		mustExec(t, db, `UPDATE assets SET out_of_scope_kind = CASE WHEN $2 THEN 'archived' END,
			out_of_scope_since = CASE WHEN $2 THEN now() END WHERE tenant_id = $1`, tenant.String(), hide)
		start := time.Now()
		if n, _, err := repo.SyncFlagCopies(ctx, tenant, 3000, 9); err != nil || n != want {
			t.Fatalf("copies: %d (%v), want %d", n, err, want)
		}
		return time.Since(start)
	}
	mustExec(t, db, `DISCARD PLANS`)
	fresh := move(large, true, 3000)
	mustExec(t, db, `DISCARD PLANS`)
	move(small, true, 1)
	after := move(large, false, 3000)
	if after > 3*fresh+time.Second {
		t.Errorf("3,000 rows took %v after a batch of one row, %v on a fresh connection", after, fresh)
	}
}

// The flag's match gives the inventory's answer for every shape of name and
// pattern: apex, deep names, look-alikes, ports, URLs, addresses in ranges.
// Requires DATABASE_URL.
func TestScopeFlagMatchesInventory(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	for name, typ := range map[string]string{
		"wild.example.com": "domain", "a.wild.example.com": "subdomain", "a.b.c.wild.example.com": "subdomain",
		"notwild.example.com": "subdomain", "wild.example.com.evil.example.net": "subdomain",
		"exact.example.org": "domain", "sub.exact.example.org": "subdomain", "EXACT2.Example.org": "domain", "com": "domain",
		"https://user@app.wild.example.com:8443/x": "application", "a.wild.example.com:443": "service",
		"https://shop.example.net/admin/login": "application", "https://shop.example.net/public": "application",
		"198.51.100.4": "ip_address", "198.51.100.200": "ip_address", "192.0.2.10": "ip_address", "192.0.2.99": "ip_address",
		"192.0.2.10:22/tcp": "service", "2001:db8::5": "ip_address", "github.com/example/api": "repository", "github.com/example/web": "repository",
	} {
		x.asset(tenant, name, typ, "active")
	}
	for pattern, typ := range map[string]string{
		"*.wild.example.com": "domain", "exact.example.org": "domain", "Exact2.example.org.": "domain",
		"198.51.100.0/25": "cidr", "192.0.2.5-192.0.2.20": "ip_range", "2001:db8::/64": "cidr",
		"https://shop.example.net/admin/*": "url", "github.com/example/a*": "repository",
	} {
		x.exclusion(tenant, typ, pattern, "do_not_scan")
	}
	x.sync(repo, tenant)
	rows, err := db.QueryContext(ctx, `SELECT a.name, a.out_of_scope_kind IS NOT NULL, `+assetlist.ScopeStatusSQL("a")+` = 'excluded'
		FROM assets a WHERE a.tenant_id = $1`, tenant.String())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	hidden := 0
	for rows.Next() {
		var name string
		var flag, inventory bool
		if err := rows.Scan(&name, &flag, &inventory); err != nil {
			t.Fatal(err)
		}
		if flag != inventory {
			t.Errorf("%s: flag %v, inventory %v", name, flag, inventory)
		}
		if flag {
			hidden++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if hidden < 10 {
		t.Errorf("only %d names matched: the patterns of this test do not test much", hidden)
	}
}

// The installation's switch brings everything back, whatever the exclusions
// say, and turning it on again hides it again. What hides nothing stays: the
// label of an asset that must not be scanned. Requires DATABASE_URL.
func TestScopeFlagsSwitchOff(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	excluded, archived := x.asset(tenant, "a.example.com", "subdomain", "active"), x.asset(tenant, "b.example.org", "domain", "archived")
	f1, f2 := x.finding(tenant, excluded, "critical"), x.finding(tenant, archived, "low")
	x.exclusion(tenant, "domain", "a.example.com", "retired")
	fragile := x.asset(tenant, "fragile.example.net", "domain", "active")
	x.exclusion(tenant, "domain", "fragile.example.net", "do_not_scan")
	for _, hide := range []bool{true, false, true} {
		if _, err := repo.SyncAssetFlags(ctx, tenant, 100, hide); err != nil {
			t.Fatal(err)
		}
		if _, _, err := repo.SyncFlagCopies(ctx, tenant, 100, 1); err != nil {
			t.Fatal(err)
		}
		if x.hidden("findings", f1) != hide || x.hidden("findings", f2) != hide || (x.kind(excluded) != "") != hide {
			t.Errorf("switch %v: findings hidden %v, %v", hide, x.hidden("findings", f1), x.hidden("findings", f2))
		}
		if x.kind(fragile) != "do_not_scan" {
			t.Errorf("switch %v: the do-not-scan asset carries %q", hide, x.kind(fragile))
		}
	}
}

// A change reads as being applied until a pass that started after it is done;
// a failure shows until a good pass. Another tenant sees nothing of it.
// Requires DATABASE_URL.
func TestScopeEffectState(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	want := func(step string, applying, failing bool) {
		t.Helper()
		st, err := repo.ScopeEffectState(ctx, tenant)
		if err != nil || st.Applying != applying || st.Failing != failing {
			t.Fatalf("%s: %+v (%v), want applying %v, failing %v", step, st, err, applying, failing)
		}
	}
	start := func() time.Time {
		at, err := repo.ScopePassStart(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	finish := func(at time.Time, done, failed bool) {
		if err := repo.FinishScopePass(ctx, tenant, at, done, failed); err != nil {
			t.Fatal(err)
		}
	}
	want("nothing asked", false, false)
	early := start()
	if err := repo.MarkScopeChange(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	want("asked", true, false)
	finish(early, true, false)
	want("a pass from before the change", true, false)
	finish(start(), false, false)
	want("a pass that left work", true, false)
	finish(start(), false, true)
	want("failed", true, true)
	finish(start(), true, false)
	want("applied", false, false)
	if st, err := repo.ScopeEffectState(ctx, other); err != nil || st.Applying || st.Failing {
		t.Fatalf("other tenant: %+v (%v)", st, err)
	}
}

// A scheduled pass that nobody asked for is recorded too, whether it moved
// something, found nothing to do or left work: an administrator who reads the
// state sees that it ran. Requires DATABASE_URL.
func TestScopeEffectState_ScheduledPassIsRecorded(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	excluded := x.asset(tenant, "a.example.com", "subdomain", "active")
	x.exclusion(tenant, "domain", "a.example.com", "do_not_scan") // stored with nobody asking for a pass
	effects := scopeapp.NewEffects(repo, nil, logger.NewNop())
	applying := func(tid shared.ID, step string, want bool) {
		t.Helper()
		if st, err := repo.ScopeEffectState(ctx, tid); err != nil || st.Applying != want || st.Failing {
			t.Errorf("%s: %+v (%v), want applying %v", step, st, err, want)
		}
	}
	applying(tenant, "before the first pass", true)
	applying(seedTestTenant(ctx, t, db), "an organization with nothing to apply", false)
	var before time.Time
	for _, pass := range []string{"the first pass", "a pass with nothing to do"} {
		if _, err := effects.ReconcileTenant(ctx, tenant); err != nil {
			t.Fatal(err)
		}
		var applied sql.NullTime
		if err := db.QueryRowContext(ctx, `SELECT max(applied_at) FROM scope_effect_state WHERE tenant_id = $1`, tenant.String()).Scan(&applied); err != nil {
			t.Fatal(err)
		}
		if x.kind(excluded) == "" || !applied.Valid || !applied.Time.After(before) {
			t.Errorf("%s: finished at %v, want a time after %v", pass, applied, before)
		}
		before = applied.Time
		applying(tenant, pass, false)
	}

	// After an upgrade with more to do than one pass takes: being applied until
	// the pass that finishes it.
	large := seedTestTenant(ctx, t, db)
	for _, n := range []string{"a", "b", "c"} {
		x.finding(large, x.asset(large, n+".example.com", "subdomain", "archived"), "low")
	}
	for i, step := range []struct {
		assets int
		done   bool
	}{{2, false}, {1, true}} {
		at, err := repo.ScopePassStart(ctx)
		if err != nil {
			t.Fatal(err)
		}
		m, err := repo.SyncAssetFlags(ctx, large, 2, true)
		if err != nil || m.Out != step.assets {
			t.Fatalf("pass %d: %+v (%v), want %d assets", i, m, err, step.assets)
		}
		if _, _, err := repo.SyncFlagCopies(ctx, large, 100, 1); err != nil {
			t.Fatal(err)
		}
		if err := repo.FinishScopePass(ctx, large, at, m.Total() < 2, false); err != nil {
			t.Fatal(err)
		}
		applying(large, fmt.Sprintf("pass %d", i), !step.done)
	}
}
