package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/assetlist"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// The preview of a rule says the same about every asset as the inventory's own
// scope status, over names, wildcards, addresses, ranges, URLs, services,
// repositories, internal, excluded, rejected and archived assets, although it
// reads the scope entries another way. Another tenant's entries never count.
func TestSelectionCounts_MatchTheScopeStatus(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%v\n%s", err, q)
		}
	}
	assets := map[string]string{}
	for _, a := range [][2]string{
		{"a.sel.example.com", "subdomain"}, {"deep.b.sel.example.com", "subdomain"}, {"b.sel.example.com", "subdomain"}, {"sel.example.com", "domain"},
		{"evilsel.example.com", "subdomain"}, {"https://app.sel.example.com/login", "application"}, {"api.sel.example.com:443:tcp", "service"},
		{"203.0.113.7", "ip_address"}, {"203.0.113.200", "ip_address"}, {"198.51.100.9", "ip_address"}, {"198.51.100.30", "ip_address"},
		{"10.0.0.5", "ip_address"}, {"intranet.sel.example.com", "subdomain"}, {"dev.sel.local", "subdomain"}, {"SEL.example.org", "domain"},
		{"was.example.org", "domain"}, {"ports.example.org", "domain"}, {"theirs.example.org", "domain"}, {"rejected.sel.example.com", "subdomain"},
		{"archived.sel.example.com", "subdomain"}, {"repo.sel.example.com/team/app", "repository"}, {"repo.sel.example.com/lab/app", "repository"},
		{"path.sel.example.com", "subdomain"}, {"pending.sel.example.com", "subdomain"}, {"build-01", "host"},
	} {
		id := shared.NewID().String()
		assets[a[0]] = id
		exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, $4)`, id, tenant.String(), a[0], a[1])
	}
	exec(`UPDATE assets SET status = 'archived' WHERE id = $1`, assets["archived.sel.example.com"])
	exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, 'rejected', 100)
		ON CONFLICT (asset_id) DO UPDATE SET state = 'rejected'`, assets["rejected.sel.example.com"], tenant.String())
	entry := func(tid shared.ID, typ, pattern, extra string) {
		t.Helper()
		id := shared.NewID().String()
		exec(`INSERT INTO scope_targets (id, tenant_id, target_type, pattern, status, origin) VALUES ($1, $2, $3, $4, 'active', 'manual')`, id, tid.String(), typ, pattern)
		if extra != "" {
			exec(`UPDATE scope_targets SET `+extra+` WHERE id = $1`, id)
		}
	}
	entry(tenant, "domain", "*.sel.example.com", "")
	entry(tenant, "domain", "sel.example.org", "")
	entry(tenant, "cidr", "203.0.113.0/24", "")
	entry(tenant, "ip_range", "198.51.100.1-198.51.100.20", "")
	entry(tenant, "domain", "was.example.org", "expires_at = now() - interval '1 day'")
	entry(tenant, "domain", "ports.example.org", "ports = '443'")
	entry(tenant, "repository", "repo.sel.example.com/team/*", "")
	entry(other, "domain", "theirs.example.org", "")
	for _, x := range []string{
		`'domain', 'intranet.sel.example.com', 'active', now(), NULL`,
		`'domain', '**.b.sel.example.com', 'active', now(), NULL`,
		`'ip_address', '203.0.113.200', 'active', now(), NULL`,
		`'domain', 'pending.sel.example.com', 'pending', NULL, NULL`,
		`'domain', 'a.sel.example.com', 'active', now(), now() - interval '1 day'`,
	} {
		exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, status, approved_at, expires_at, reason) VALUES ($1, `+x+`, 'test')`, tenant.String())
	}
	// A path exclusion leaves the rest of the host in scope.
	exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, path_prefix, status, approved_at, reason)
		VALUES ($1, 'path', 'path.sel.example.com/admin', '/admin', 'active', now(), 'test')`, tenant.String())
	exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, status, approved_at, reason) VALUES ($1, 'domain', '*.sel.example.com', 'active', now(), 'test')`, other.String())

	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: shared.NewID(), IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for name, id := range assets {
		var status string
		if err := db.QueryRowContext(ctx, `SELECT CASE WHEN a.status = 'archived' THEN 'excluded' ELSE `+assetlist.ScopeStatusSQL("a")+` END FROM assets a WHERE a.id = $1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		seen[status]++
		spec, err := filterspec.ParseDocument([]byte(`{"v":1,"filter":{"field":"id","op":"in","value":["`+id+`"]}}`), assetlist.Fields, filterspec.Options{})
		if err != nil {
			t.Fatal(err)
		}
		w, err := filterspec.Compile(spec, assetlist.Fields, actor)
		if err != nil {
			t.Fatal(err)
		}
		n, err := repo.SelectionCounts(ctx, tenant, w, 10, 10)
		if err != nil {
			t.Fatal(err)
		}
		got := "in_scope or internal"
		switch {
		case n.OutOfScope == 1:
			got = assetlist.ScopeStatusExcluded
		case n.NotCovered == 1:
			got = assetlist.ScopeStatusNotCovered
		}
		want := status
		if status == assetlist.ScopeStatusInScope || status == assetlist.ScopeStatusInternal {
			want = "in_scope or internal"
		}
		if n.Matched != 1 || got != want || (len(n.Sample) == 1) != (status != assetlist.ScopeStatusExcluded) {
			t.Errorf("%s: %+v says %q, the inventory says %q", name, n, got, status)
		}
	}
	// The fixture reaches every answer.
	for _, s := range []string{assetlist.ScopeStatusInScope, assetlist.ScopeStatusInternal, assetlist.ScopeStatusExcluded, assetlist.ScopeStatusNotCovered} {
		if seen[s] == 0 {
			t.Errorf("no asset of the fixture is %s: %v", s, seen)
		}
	}
}

// Both reads stop one past the limit they are given, so the caller can tell
// "all of them" from "more".
func TestSelectionReads_StopAtTheLimit(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewAssetRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	for _, n := range []string{"c", "a", "d", "b"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`,
			shared.NewID().String(), tenant.String(), n+".example.com"); err != nil {
			t.Fatal(err)
		}
	}
	actor, err := filterspec.UserActor(filterspec.UserActorInput{TenantID: tenant, UserID: shared.NewID(), IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := filterspec.Compile(&filterspec.Spec{}, assetlist.Fields, actor)
	if err != nil {
		t.Fatal(err)
	}
	for limit, want := range map[int]int{2: 3, 3: 4, 10: 4} {
		n, err := repo.SelectionCounts(ctx, tenant, w, limit, 2)
		if err != nil {
			t.Fatal(err)
		}
		if n.Matched != want || len(n.Sample) != 2 {
			t.Errorf("counts, limit %d: %+v, want %d matches and 2 names", limit, n, want)
		}
	}
	m, err := repo.SelectionMembers(ctx, w, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Assets) != 3 || m.Assets[0].Name != "a.example.com" || m.Assets[2].Name != "c.example.com" {
		t.Errorf("members, limit 3: %d", len(m.Assets))
	}
}

// A filter that did not come from the compiler has no tenant and is refused.
func TestSelectionReads_RefuseAnUncompiledFilter(t *testing.T) {
	repo := NewAssetRepository(&DB{})
	for _, w := range []*filterspec.Where{nil, {SQL: "TRUE"}, {SQL: "a.name = 'x'"}} {
		if _, err := repo.SelectionCounts(context.Background(), shared.NewID(), w, 1, 1); err == nil {
			t.Errorf("counts accepted %+v", w)
		}
		if _, err := repo.SelectionMembers(context.Background(), w, 1); err == nil {
			t.Errorf("members accepted %+v", w)
		}
	}
}
