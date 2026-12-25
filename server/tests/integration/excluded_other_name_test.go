package integration

// An exclusion of a name also counts for the assets that had the name, were
// merged with an asset that had it, or record it as their host name: on every
// path that builds a job, with the real scan service, scope service and
// repositories.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// inNoJob checks that the asset, whose name is target, is in no job.
func (p *exclusionPaths) inNoJob(t *testing.T, target string, id shared.ID) {
	t.Helper()
	const free = "203.0.113.250"
	for _, c := range []struct {
		path string
		run  func() ([]string, error)
	}{
		{"typed", func() ([]string, error) { return p.typed(t, target) }},
		{"typed URL", func() ([]string, error) { return p.typed(t, "https://"+target+":8443/a") }},
		{"asset", func() ([]string, error) { return p.byAsset(t, id) }},
		{"group", func() ([]string, error) { return p.byGroup(t, id) }},
	} {
		got, err := c.run()
		wantCase(t, target+", "+c.path, len(got) == 0, fmt.Sprintf("job targets %v, error %v", got, err))
	}
	_, err := validation.CheckTarget(context.Background(), p.svc, p.tenant, validation.Target{AssetID: id, Type: "host", Address: target, AssetName: target})
	wantCase(t, target+", retest", errors.Is(err, validation.ErrTargetRefused), fmt.Sprintf("retest: %v", err))
	job := p.queue(t, target, free)
	got, err := p.claim(job)
	if ferr := p.finish(context.Background(), job); ferr != nil {
		t.Fatal(ferr)
	}
	wantCase(t, target+", claim", err == nil && slices.Equal(got, []string{free}), fmt.Sprintf("handed out %v, error %v", got, err))
}

// scanned checks that target is still scanned.
func (p *exclusionPaths) scanned(t *testing.T, why, target string) {
	t.Helper()
	got, err := p.typed(t, target)
	wantCase(t, why, err == nil && slices.Equal(got, []string{target}), fmt.Sprintf("job targets %v, error %v", got, err))
}

// renamed records that the asset was called old before.
func (p *exclusionPaths) renamed(t *testing.T, id shared.ID, old string) {
	t.Helper()
	if _, err := p.db.ExecContext(context.Background(), `INSERT INTO asset_state_history (tenant_id, asset_id, change_type, field, old_value, new_value, source)
		SELECT tenant_id, id, 'renamed', 'name', $2::text, name, 'manual' FROM assets WHERE id = $1::uuid`, id.String(), old); err != nil {
		t.Fatal(err)
	}
}

func merge(t *testing.T, f *identityFixture, keep, gone shared.ID) {
	t.Helper()
	ctx := context.Background()
	review := shared.NewID()
	if _, err := f.db.ExecContext(ctx, `INSERT INTO asset_dedup_review (id, tenant_id, normalized_name, asset_type, keep_asset_id, keep_asset_name, merge_asset_ids, merge_asset_names, status)
		SELECT $1::uuid, k.tenant_id, k.name, k.asset_type, k.id, k.name, ARRAY[g.id], $4::text[], 'pending' FROM assets k, assets g WHERE k.id = $2::uuid AND g.id = $3::uuid`,
		review.String(), keep.String(), gone.String(), pq.Array([]string{"merged"})); err != nil {
		t.Fatal(err)
	}
	if err := f.dedup.ApproveAndMerge(ctx, f.tenant.String(), review.String(), shared.NewID().String(), nil); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM assets WHERE id = $1`, gone.String()); n != 0 {
		t.Fatal("control: the merged asset is still there")
	}
}

func TestExcludedOtherName_RenamedByAReport(t *testing.T) {
	f := newIdentityFixture(t, "excl-renamed")
	p := newExclusionPaths(t, f.db, f.tenant)
	report := func(name, addr string) {
		f.ingest(t, "nessus", host(name, ctis.Properties{"ip_addresses": []any{addr}},
			&ctis.AssetIdentifiers{MACAddresses: []string{"00:1a:2b:3c:4d:5e"}}))
	}
	report("old.example.com", "203.0.113.21")
	var raw string
	if err := f.db.QueryRowContext(context.Background(), `SELECT id FROM assets WHERE tenant_id = $1 AND name = 'old.example.com'`, f.tenant.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	id, _ := shared.IDFromString(raw)
	p.scanned(t, "control: before the exclusion", "old.example.com")
	seedApprovedExclusion(t, f.db, f.tenant, "domain", "old.example.com")
	report("new.example.com", "203.0.113.22")
	if got := f.names(t); !slices.Equal(got, []string{"new.example.com"}) {
		t.Fatalf("control: assets after the rename: %v", got)
	}
	p.inNoJob(t, "new.example.com", id)

	// Its address is left out like the address of an excluded name; another
	// name on that address is not.
	got, err := p.typed(t, "203.0.113.22")
	wantCase(t, "the address of the renamed host", len(got) == 0, fmt.Sprintf("job targets %v, error %v", got, err))
	p.asset(t, "www.example.com", "subdomain", `{"ip_addresses":["203.0.113.22"]}`)
	p.scanned(t, "another name on the address", "www.example.com")

	// A report still brings the asset up to date.
	report("new.example.com", "203.0.113.23")
	if n := f.count(t, `SELECT count(*) FROM assets WHERE id = $1 AND properties->'ip_addresses' @> '["203.0.113.23"]'`, id.String()); n != 1 {
		t.Error("the report was not stored")
	}

	if _, err := f.db.ExecContext(context.Background(), `DELETE FROM scope_exclusions WHERE tenant_id = $1`, f.tenant.String()); err != nil {
		t.Fatal(err)
	}
	p.scanned(t, "after the exclusion was removed", "new.example.com")
}

func TestExcludedOtherName_Merged(t *testing.T) {
	f := newIdentityFixture(t, "excl-merged")
	p := newExclusionPaths(t, f.db, f.tenant)
	last := p.asset(t, "last.example.com", "host", `{}`)
	keep := p.asset(t, "keep.example.com", "host", `{"hostname":"keep.example.com"}`)
	gone := p.asset(t, "gone.example.com", "host", `{"hostname":"inner.example.com"}`)
	p.renamed(t, gone, "before.example.com")
	merge(t, f, keep, gone)
	p.scanned(t, "control: before the exclusion", "keep.example.com")

	for _, other := range []string{"gone.example.com", "inner.example.com", "before.example.com"} {
		t.Run(other, func(t *testing.T) {
			seedApprovedExclusion(t, f.db, f.tenant, "domain", other)
			p.inNoJob(t, "keep.example.com", keep)
			if _, err := f.db.ExecContext(context.Background(), `DELETE FROM scope_exclusions WHERE tenant_id = $1`, f.tenant.String()); err != nil {
				t.Fatal(err)
			}
		})
	}

	merge(t, f, last, keep)
	seedApprovedExclusion(t, f.db, f.tenant, "domain", "gone.example.com")
	p.inNoJob(t, "last.example.com", last)
}

func TestExcludedOtherName_RecordedHostName(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	p := newExclusionPaths(t, db, tenant)
	seedApprovedExclusion(t, db, tenant, "domain", "secret.example.com")
	// 104.16.0.10 is in a range a content delivery network publishes.
	const props, cdn = `{"hostname":"Secret.Example.com."}`, "104.16.0.10"
	addr := p.asset(t, "203.0.113.42", "ip_address", props)
	box := p.asset(t, "box.example.com", "host", `{"fqdn":"secret.example.com"}`)
	p.asset(t, cdn, "ip_address", props)
	p.inNoJob(t, "203.0.113.42", addr)
	p.inNoJob(t, "box.example.com", box)
	p.scanned(t, "a published shared front end", cdn)

	got, err := p.stored(t, func() error {
		_, err := p.svc.QuickScan(ctx, scansvc.QuickScanInput{TenantID: tenant.String(), ScannerName: "naabu", Targets: []string{"203.0.113.40/29"}})
		return err
	})
	if want := []string{"203.0.113.40/31", "203.0.113.43", "203.0.113.44/30"}; !slices.Equal(got, want) {
		t.Errorf("a range around the address: job targets %v (%v), want %v", got, err, want)
	}

	other := newExclusionPaths(t, db, seedLifecycleTenant(ctx, t, db))
	other.asset(t, "box.example.com", "host", `{"fqdn":"secret.example.com"}`)
	other.scanned(t, "another organization", "box.example.com")
}

func TestExcludedOtherName_WhatCounts(t *testing.T) {
	db := openLifecycleDB(t)
	tenant := seedLifecycleTenant(context.Background(), t, db)
	p := newExclusionPaths(t, db, tenant)
	seedApprovedExclusion(t, db, tenant, "domain", "*.legacy.example.com")
	seedApprovedExclusion(t, db, tenant, "url", "https://site.example.com/admin")
	seedApprovedExclusion(t, db, tenant, "ip_address", "203.0.113.99")
	if _, err := db.ExecContext(context.Background(), `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, created_by)
		VALUES ($1, 'domain', 'asked.example.com', 'test', 'pending', 'requester')`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		old string
		out bool
	}{
		{"a.legacy.example.com", true},
		{"A.B.Legacy.Example.COM.", true},
		{"https://a.legacy.example.com:8443/x", true},
		{"legacy2.example.com", false},
		{"notlegacy.example.com", false},
		{"https://site.example.com/admin", false},
		{"203.0.113.99", false},
		{"asked.example.com", false},
	} {
		name := fmt.Sprintf("now%d.example.com", i)
		id := p.asset(t, name, "host", `{}`)
		p.renamed(t, id, c.old)
		if c.out {
			p.inNoJob(t, name, id)
		} else {
			p.scanned(t, "former name "+c.old, name)
		}
	}
}

// Only the addresses the inventory lists for the asset now count. One that went
// to another asset is that asset's.
func TestExcludedOtherName_AddressMoved(t *testing.T) {
	db := openLifecycleDB(t)
	tenant := seedLifecycleTenant(context.Background(), t, db)
	p := newExclusionPaths(t, db, tenant)
	seedApprovedExclusion(t, db, tenant, "domain", "old.example.com")
	id := p.asset(t, "new.example.com", "host", `{"ip_addresses":["203.0.113.61","203.0.113.62"]}`)
	p.renamed(t, id, "old.example.com")
	for _, a := range []string{"203.0.113.61", "203.0.113.62"} {
		got, err := p.typed(t, a)
		wantCase(t, "control: "+a+" while the asset has it", len(got) == 0, fmt.Sprintf("job targets %v, error %v", got, err))
	}

	if _, err := db.ExecContext(context.Background(), `UPDATE assets SET properties = '{"ip_addresses":["203.0.113.62"]}' WHERE id = $1`, id.String()); err != nil {
		t.Fatal(err)
	}
	p.asset(t, "shop.example.com", "host", `{"ip_addresses":["203.0.113.61"]}`)
	after := newExclusionPaths(t, db, tenant) // a new service: addresses are kept for up to 30 seconds
	after.scanned(t, "the address that moved", "203.0.113.61")
	after.scanned(t, "the asset that has it now", "shop.example.com")
	got, err := after.typed(t, "203.0.113.62")
	wantCase(t, "the address the asset still has", len(got) == 0, fmt.Sprintf("job targets %v, error %v", got, err))
	after.inNoJob(t, "new.example.com", id)
}

// The repository was renamed at its host, and the import renamed the asset.
func TestExcludedOtherName_Repository(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	id := newExclusionPaths(t, db, tenant).asset(t, "github.com/acme/old", "repository", `{"clone_url":"https://github.com/acme/new.git"}`)
	seedApprovedExclusion(t, db, tenant, "repository", "github.com/acme/old")
	if ok, err := postgres.NewRepositoryIdentityRepository(&postgres.DB{DB: db}).RenameRepositoryAsset(ctx, tenant, id, "github.com/acme/new"); err != nil || !ok {
		t.Fatalf("control: not renamed (%v)", err)
	}
	var old sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT max(old_value) FROM asset_state_history WHERE asset_id = $1 AND change_type = 'renamed'`, id.String()).Scan(&old); err != nil || old.String != "github.com/acme/old" {
		t.Errorf("the history holds the former name %q (%v)", old.String, err)
	}
	svc := scopeService(db)
	for _, target := range []string{"github.com/acme/new", "https://github.com/acme/new.git", "https://GitHub.com/acme/new"} {
		if refs, err := svc.ExclusionsMatching(ctx, tenant.String(), []string{target}); err != nil || len(refs[target]) != 1 || refs[target][0].Pattern != "github.com/acme/old" {
			t.Errorf("%s: %v (%v)", target, refs, err)
		}
	}
	if refs, err := svc.ExclusionsMatching(ctx, tenant.String(), []string{"github.com/acme/newer"}); err != nil || len(refs) != 0 {
		t.Errorf("another repository: %v (%v)", refs, err)
	}
}
