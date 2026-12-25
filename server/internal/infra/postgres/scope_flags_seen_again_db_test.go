package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A hidden asset that a source reports again is alive: it and its findings
// come back into view, labeled, while the person's archive or exclusion stays
// as it is until a person answers. Requires DATABASE_URL.
func TestScopeFlags_SeenAgain(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)

	type row struct {
		id, finding, after string
		visible            bool
	}
	rows := map[string]*row{}
	add := func(tid shared.ID, name, status, after string, visible bool) *row {
		id := x.asset(tid, name, "subdomain", status)
		r := &row{id: id, finding: x.finding(tid, id, "critical"), after: after, visible: visible}
		rows[name] = r
		return r
	}
	back := add(tenant, "back.example.org", "archived", "archived_seen", true)
	gone := add(tenant, "gone.example.org", "archived", "archived", false)
	sameDay := add(tenant, "sameday.example.org", "archived", "archived", false)
	retired := add(tenant, "retired.example.org", "active", "retired_seen", true)
	notOurs := add(tenant, "notours.example.org", "active", "not_ours", false)
	noScan := add(tenant, "noscan.example.org", "active", "do_not_scan", true)
	moved := add(tenant, "moved.example.org", "archived", "archived", false)
	theirs := add(other, "back.example.org.", "archived", "archived", false)
	x.exclusion(tenant, "domain", "retired.example.org", "retired")
	x.exclusion(tenant, "domain", "notours.example.org", "not_ours")
	x.exclusion(tenant, "domain", "noscan.example.org", "do_not_scan")
	// The platform archived this one itself, as a provider's shared address:
	// that has its own way back.
	var move string
	if err := db.QueryRowContext(ctx, `INSERT INTO provider_address_moves (tenant_id, job_version, dataset_version, mode, state, finished_at)
		VALUES ($1, 1, 't', 'apply', 'done', now()) RETURNING id::text`, tenant.String()).Scan(&move); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, `INSERT INTO provider_address_move_items (tenant_id, move_id, asset_id, address, bucket, action, outcome, prior_status)
		VALUES ($1, $2, $3, '192.0.2.7', 'shared', 'archive', 'applied', 'active')`, tenant.String(), move, moved.id)

	pass := func() {
		t.Helper()
		x.sync(repo, tenant)
		x.sync(repo, other)
		if _, err := repo.CloseOutOfScope(ctx, tenant, 100); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.ReopenBackInScope(ctx, tenant, 100); err != nil {
			t.Fatal(err)
		}
	}
	// Everything was last seen long before it was hidden, ten days ago.
	mustExec(t, db, `UPDATE assets SET first_seen = now() - interval '60 days', last_seen = now() - interval '30 days' WHERE tenant_id IN ($1, $2)`, tenant.String(), other.String())
	pass()
	mustExec(t, db, `UPDATE assets SET out_of_scope_since = now() - interval '10 days', hidden_since = hidden_since - interval '10 days'
		WHERE tenant_id IN ($1, $2) AND out_of_scope_kind IS NOT NULL`, tenant.String(), other.String())
	pass()
	for name, r := range rows {
		if got := x.kind(r.id); got == "archived_seen" || got == "retired_seen" {
			t.Fatalf("%s: %q before anything saw it", name, got)
		}
	}

	// Listed is not seen: last_seen moves with every source that names it.
	mustExec(t, db, `UPDATE assets SET last_seen = now() WHERE tenant_id IN ($1, $2)`, tenant.String(), other.String())
	pass()
	for name, r := range rows {
		if got := x.kind(r.id); got == "archived_seen" || got == "retired_seen" {
			t.Fatalf("%s: %q although it was only listed", name, got)
		}
	}
	// A scan reports its finding.
	seen := func(id string, ago time.Duration) {
		t.Helper()
		x.reported(id, "scan", "nuclei", ago)
	}
	for _, r := range []*row{back, retired, notOurs, noScan, moved} {
		seen(r.id, time.Hour)
	}
	seen(sameDay.id, 10*24*time.Hour-2*time.Hour) // the last scan before the machine went
	_, _ = gone, theirs
	pass()
	check := func(when string) {
		t.Helper()
		for name, r := range rows {
			if got := x.kind(r.id); got != r.after {
				t.Errorf("%s, %s: %q, want %q", when, name, got, r.after)
			}
			if x.hidden("findings", r.finding) == r.visible {
				t.Errorf("%s, %s: finding visible = %v, want %v", when, name, !r.visible, r.visible)
			}
		}
	}
	check("seen again")
	pass()
	check("next pass")

	status := func(table, id string) (s string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT status FROM `+table+` WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got := status("assets", back.id); got != "archived" {
		t.Errorf("a person's archive was undone: status %q", got)
	}
	if got := status("findings", retired.finding); got != "new" {
		t.Errorf("finding of the retired asset seen again is %q, want new", got)
	}

	// A person says: keep them hidden. Later sightings do not ask again.
	ids := []shared.ID{shared.MustIDFromString(back.id), shared.MustIDFromString(retired.id), shared.MustIDFromString(theirs.id), shared.MustIDFromString(gone.id)}
	kept, err := repo.KeepHidden(ctx, tenant, ids)
	if err != nil || len(kept) != 2 {
		t.Fatalf("kept %v (%v), want the two that were seen again", kept, err)
	}
	seen(back.id, time.Minute)
	seen(retired.id, time.Minute)
	back.after, back.visible, retired.after, retired.visible = "archived", false, "retired", false
	pass()
	check("kept hidden")

	// Brought back and archived again later: a new decision, so sightings
	// from before it do not count and one after it asks again.
	mustExec(t, db, `UPDATE assets SET status = 'active' WHERE id = $1`, back.id)
	back.after, back.visible = "", true
	pass()
	check("brought back")
	mustExec(t, db, `UPDATE assets SET status = 'archived' WHERE id = $1`, back.id)
	back.after, back.visible = "archived", false
	pass()
	check("archived again")
	mustExec(t, db, `UPDATE assets SET hidden_since = now() - interval '3 days', out_of_scope_since = now() - interval '3 days' WHERE id = $1`, back.id)
	back.after, back.visible = "archived_seen", true
	pass()
	check("seen after the second archive")
}

// reported records that a source reported the asset's findings.
func (x scopeFlagFixture) reported(assetID, channel, tool string, ago time.Duration) {
	x.t.Helper()
	at := time.Now().Add(-ago)
	mustExec(x.t, x.db, `INSERT INTO finding_source_records (tenant_id, finding_id, channel, sender, tool, first_seen_at, last_seen_at, backfilled)
		SELECT tenant_id, id, $2::text, 's', $3::text, $4, $4, $2::text = 'unknown' FROM findings WHERE asset_id = $1
		ON CONFLICT ON CONSTRAINT ux_finding_source_records_source DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at`,
		assetID, channel, tool, at)
}

// What counts as evidence that an archived asset is in use, one source at a
// time, each long after the asset was hidden. Requires DATABASE_URL.
func TestScopeFlags_SeenAgainEvidence(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	record := func(channel, tool string) func(string) {
		return func(id string) { x.reported(id, channel, tool, time.Hour) }
	}
	fresh := func(class string) func(string) {
		return func(id string) {
			mustExec(t, db, `INSERT INTO asset_attribute_freshness (tenant_id, asset_id, class, observed_at, source)
				VALUES ($1, $2, $3, now(), 't')`, tenant.String(), id, class)
		}
	}
	alive := func(col string) func(string) {
		return func(id string) {
			mustExec(t, db, `INSERT INTO asset_liveness (tenant_id, asset_id, `+col+`) VALUES ($1, $2, now())`, tenant.String(), id)
		}
	}
	// Listed today, last seen by the scanner itself so long ago.
	connected := func(ago time.Duration) func(string) {
		return func(id string) {
			x.reported(id, "task", "tenable_sc", 0)
			mustExec(t, db, `INSERT INTO va_finding_keys (tenant_id, tool_name, fingerprint, source_last_seen)
				SELECT tenant_id, 'tenable_sc', fingerprint, $2 FROM findings WHERE asset_id = $1`, id, time.Now().Add(-ago))
		}
	}
	for _, tc := range []struct {
		name string
		do   func(string)
		back bool
	}{
		{"scan", record("scan", "nuclei"), true},
		{"task", record("task", "nuclei"), true},
		{"sensor", record("sensor", "trivy"), true},
		{"upload", func(id string) {
			mustExec(t, db, `UPDATE assets SET last_seen = now() WHERE id = $1`, id)
			x.reported(id, "upload", "Nessus", time.Hour)
		}, true},
		{"old-upload", func(id string) {
			mustExec(t, db, `UPDATE assets SET last_seen = now() - interval '30 days' WHERE id = $1`, id)
			x.reported(id, "upload", "Nessus", 0)
		}, false},
		{"connected", connected(time.Hour), true},
		{"connected-listing", connected(30 * 24 * time.Hour), false},
		{"connected-undated", record("task", "tenable_sc"), false},
		{"ci", record("ci", "semgrep"), true},
		{"connector", record("connector", "defectdojo"), false},
		{"platform", record("platform", "version-match"), false},
		{"unknown", record("unknown", "nuclei"), false},
		{"passive-tool", record("scan", "SubFinder"), false},
		{"http", fresh("http"), true},
		{"tls", fresh("tls"), true},
		{"ports", fresh("ports"), true},
		{"dns", fresh("dns"), false},
		{"registration", fresh("registration"), false},
		{"answered", alive("last_alive_at"), true},
		{"resolved", alive("last_resolved_at"), false},
	} {
		id := x.asset(tenant, tc.name+".example.org", "subdomain", "archived")
		x.finding(tenant, id, "high")
		x.sync(repo, tenant)
		mustExec(t, db, `UPDATE assets SET hidden_since = now() - interval '9 days' WHERE id = $1`, id)
		tc.do(id)
		x.sync(repo, tenant)
		if got := x.kind(id) == "archived_seen"; got != tc.back {
			t.Errorf("%s: back = %v, want %v", tc.name, got, tc.back)
		}
	}
}

// Retiring an asset that was archived and seen again is a new decision: it
// hides, and the two reasons do not take turns. Requires DATABASE_URL.
func TestScopeFlags_SeenAgainNewReason(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	id := x.asset(tenant, "twice.example.org", "subdomain", "archived")
	x.finding(tenant, id, "high")
	x.sync(repo, tenant)
	mustExec(t, db, `UPDATE assets SET hidden_since = now() - interval '9 days' WHERE id = $1`, id)
	x.reported(id, "scan", "nuclei", 0)
	x.sync(repo, tenant)
	if got := x.kind(id); got != "archived_seen" {
		t.Fatalf("kind %q, want archived_seen", got)
	}
	x.exclusion(tenant, "domain", "twice.example.org", "retired")
	for range 3 {
		x.sync(repo, tenant)
		if got := x.kind(id); got != "retired" {
			t.Fatalf("kind %q, want retired", got)
		}
	}
	mustExec(t, db, `UPDATE assets SET hidden_since = now() - interval '9 days' WHERE id = $1`, id)
	for range 3 {
		x.sync(repo, tenant)
		if got := x.kind(id); got != "retired_seen" {
			t.Fatalf("kind %q, want retired_seen", got)
		}
	}
}

// The first pass after the upgrade shows what is in use again without touching
// a finding: what was closed before the upgrade is reopened when a person
// brings the asset back, and nothing goes out until then. Requires DATABASE_URL.
func TestScopeFlags_SeenAgainFirstPassIsQuiet(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeEffectsRepository(&DB{DB: db})
	x := scopeFlagFixture{t, db}
	tenant := seedTestTenant(ctx, t, db)
	id := x.asset(tenant, "before.example.org", "subdomain", "active")
	before := x.finding(tenant, id, "critical")
	mustExec(t, db, `UPDATE findings SET work_item_uris = '{https://tracker.example.com/browse/EX-1}', sla_deadline = now() - interval '5 days' WHERE id = $1`, before)
	x.exclusion(tenant, "domain", "before.example.org", "retired")
	jobs := func() int {
		return countRows(ctx, t, db, `SELECT count(*) FROM durable_jobs WHERE tenant_id = $1`, tenant.String())
	}
	status := func(f string) (s string) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT status FROM findings WHERE id = $1`, f).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	pass := func() (reopened int) {
		t.Helper()
		x.sync(repo, tenant)
		if _, err := repo.CloseOutOfScope(ctx, tenant, 100); err != nil {
			t.Fatal(err)
		}
		back, err := repo.ReopenBackInScope(ctx, tenant, 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(back)
	}
	pass()
	if got := status(before); got != "resolved" {
		t.Fatalf("finding of a retired asset is %q, want resolved", got)
	}
	// Retired and closed long before the upgrade, reported since.
	mustExec(t, db, `UPDATE assets SET hidden_since = now() - interval '200 days', out_of_scope_since = now() - interval '200 days' WHERE id = $1`, id)
	mustExec(t, db, `UPDATE findings SET resolved_at = (SELECT seen_again_from FROM scope_effects_cutover) - interval '1 hour' WHERE id = $1`, before)
	x.reported(id, "scan", "nuclei", time.Hour)
	// The close queued its ticket jobs, and a waiting job is not queued twice.
	mustExec(t, db, `DELETE FROM durable_jobs WHERE tenant_id = $1`, tenant.String())
	for range 2 {
		if n := pass(); n != 0 {
			t.Errorf("the first passes reopened %d findings, want none", n)
		}
	}
	if x.kind(id) != "retired_seen" || status(before) != "resolved" || jobs() != 0 {
		t.Errorf("kind %q, finding %q, %d new jobs; want retired_seen, resolved and none", x.kind(id), status(before), jobs())
	}
	// New work on it is open work.
	after := x.finding(tenant, id, "high")
	pass()
	if got := status(after); got != "new" {
		t.Errorf("a new finding is %q, want new", got)
	}
	// A person brings the asset back: now the old one opens too.
	mustExec(t, db, `UPDATE scope_exclusions SET status = 'inactive' WHERE tenant_id = $1`, tenant.String())
	if n := pass(); n != 1 || status(before) != "new" || jobs() == 0 {
		t.Errorf("brought back: %d reopened, finding %q, %d jobs; want 1, new and its ticket jobs", n, status(before), jobs())
	}
}
