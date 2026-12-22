package postgres

import (
	"context"
	"testing"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The bulk change preview agrees with the asset list's own scope status:
// for every direction and choice of entries, the count equals the assets
// whose status the change really moves (applied in a transaction that is
// rolled back), over names, wildcards, addresses, ranges, URLs, services,
// internal and excluded assets. Another tenant's entries and assets never
// count. Requires DATABASE_URL.
func TestEntryChangeImpact_MatchesScopeStatus(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	cov := NewScopeCoverageRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	asset := func(tid shared.ID, name, typ string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, $3, $4, 'active')`,
			shared.NewID().String(), tid.String(), name, typ); err != nil {
			t.Fatal(err)
		}
	}
	entry := func(tid shared.ID, typ, pattern, status string, extra string) string {
		t.Helper()
		id := shared.NewID().String()
		if _, err := db.ExecContext(ctx, `INSERT INTO scope_targets (id, tenant_id, target_type, pattern, status, origin)
			VALUES ($1, $2, $3, $4, $5, 'manual')`, id, tid.String(), typ, pattern, status); err != nil {
			t.Fatal(err)
		}
		if extra != "" {
			if _, err := db.ExecContext(ctx, `UPDATE scope_targets SET `+extra+` WHERE id = $1`, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	for _, a := range [][2]string{
		{"a.imp.example.com", "subdomain"}, {"deep.b.imp.example.com", "subdomain"}, {"imp.example.com", "domain"},
		{"https://app.imp.example.com/login", "application"}, {"api.imp.example.com:443:tcp", "service"},
		{"203.0.113.7", "ip_address"}, {"203.0.113.200", "ip_address"}, {"198.51.100.9", "ip_address"},
		{"10.0.0.5", "ip_address"}, {"intranet.imp.example.com", "subdomain"}, {"dev.imp.local", "subdomain"},
		{"x.other-imp.example.org", "subdomain"}, {"y.ports-imp.example.org", "subdomain"}, {"repo.imp.example.com/team/app", "repository"},
	} {
		asset(tenant, a[0], a[1])
	}
	asset(other, "a.imp.example.com", "subdomain")
	// intranet is excluded by an approved exclusion.
	if _, err := db.ExecContext(ctx, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_at)
		VALUES ($1, 'domain', 'intranet.imp.example.com', 'test', 'active', now())`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	// An address and a wildcard exclusion (each read once by the count, as
	// the list reads them per asset); a pending one excludes nothing.
	for _, x := range []string{
		`'ip_address', '203.0.113.200', 'active', now()`,
		`'domain', '*.b.imp.example.com', 'active', now()`,
		`'domain', 'a.imp.example.com', 'pending', NULL`,
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, status, approved_at, reason)
			VALUES ($1, `+x+`, 'test')`, tenant.String()); err != nil {
			t.Fatal(err)
		}
	}
	ids := map[string]string{
		"wild":    entry(tenant, "domain", "*.imp.example.com", "active", ""),
		"deep":    entry(tenant, "domain", "**.b.imp.example.com", "active", ""),
		"exact":   entry(tenant, "domain", "a.imp.example.com", "active", ""),
		"cidr":    entry(tenant, "cidr", "203.0.113.0/24", "active", ""),
		"range":   entry(tenant, "ip_range", "198.51.100.1-198.51.100.20", "inactive", ""),
		"private": entry(tenant, "cidr", "10.0.0.0/8", "inactive", ""),
		"local":   entry(tenant, "domain", "*.imp.local", "inactive", ""),
		"expired": entry(tenant, "domain", "*.other-imp.example.org", "active", "expires_at = now() - interval '1 day'"),
		"ports":   entry(tenant, "domain", "*.ports-imp.example.org", "inactive", "ports = '443'"),
		"repo":    entry(tenant, "repository", "repo.imp.example.com/team/*", "inactive", ""),
		"theirs":  entry(other, "domain", "*.imp.example.com", "inactive", ""),
	}
	// truth counts the tenant's assets whose list status goes from `from`
	// to something else when the chosen entries take status `to`.
	truth := func(chosen []string, from, to string) int {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		status := `SELECT a.id, ` + assetScopeStatusSQL("a") + ` AS s FROM assets a WHERE a.tenant_id = $1 AND a.deleted_at IS NULL`
		if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE before_s ON COMMIT DROP AS `+status, tenant.String()); err != nil {
			t.Fatal(err)
		}
		set := "status = '" + to + "'"
		if to == "active" {
			set += ", expires_at = NULL"
		}
		var list []string
		for _, k := range chosen {
			list = append(list, ids[k])
		}
		if _, err := tx.ExecContext(ctx, `UPDATE scope_targets SET `+set+` WHERE tenant_id = $1 AND id::text = ANY($2)`, tenant.String(), pqStrings(list)); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (`+status+`) aft JOIN before_s b ON b.id = aft.id
			WHERE b.s = $2 AND aft.s <> $2`, tenant.String(), from).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	got := func(chosen []string, dir string) int {
		t.Helper()
		var list []string
		for _, k := range chosen {
			list = append(list, ids[k])
		}
		n, err := cov.EntryChangeImpact(ctx, tenant, nil, list, dir)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, c := range [][]string{
		{"wild"}, {"exact"}, {"wild", "exact"}, {"deep"}, {"wild", "deep", "exact"}, {"cidr"},
		{"wild", "cidr", "expired"}, {"theirs"},
	} {
		if g, w := got(c, scopeapp.ImpactLeaving), truth(c, "in_scope", "inactive"); g != w {
			t.Errorf("leaving %v = %d, the list's status says %d", c, g, w)
		}
	}
	for _, c := range [][]string{
		{"range"}, {"private"}, {"local"}, {"ports"}, {"repo"}, {"range", "repo", "local"}, {"expired"}, {"theirs"},
	} {
		if g, w := got(c, scopeapp.ImpactEntering), truth(c, "not_covered", "active"); g != w {
			t.Errorf("entering %v = %d, the list's status says %d", c, g, w)
		}
	}
	// A new entry that does not exist yet (the add preview): the count equals
	// the assets whose status really moves out of not covered when the entry
	// is added in effect (rolled back). The other tenant's assets never count.
	composedTruth := func(typ, pattern string) int {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		status := `SELECT a.id, ` + assetScopeStatusSQL("a") + ` AS s FROM assets a WHERE a.tenant_id = $1 AND a.deleted_at IS NULL`
		if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE before_c ON COMMIT DROP AS `+status, tenant.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO scope_targets (id, tenant_id, target_type, pattern, status, origin)
			VALUES ($1, $2, $3, $4, 'active', 'manual')
			ON CONFLICT ON CONSTRAINT unique_scope_target DO UPDATE SET status = 'active', expires_at = NULL`,
			shared.NewID().String(), tenant.String(), typ, pattern); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (`+status+`) aft JOIN before_c b ON b.id = aft.id
			WHERE b.s = 'not_covered' AND aft.s <> 'not_covered'`, tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	someEntering := false
	for _, c := range [][2]string{
		{"ip_range", "198.51.100.1-198.51.100.20"}, {"cidr", "10.0.0.0/8"}, {"domain", "*.imp.local"},
		{"repository", "repo.imp.example.com/team/*"}, {"domain", "*.imp.example.com"},
		{"domain", "*.other-imp.example.org"}, {"domain", "intranet.imp.example.com"}, {"ip_address", "198.51.100.9"},
	} {
		g, err := cov.PatternImpact(ctx, tenant, nil, c[0], c[1])
		if err != nil {
			t.Fatal(err)
		}
		if w := composedTruth(c[0], c[1]); g != w {
			t.Errorf("new entry %v = %d, the list's status says %d", c, g, w)
		}
		someEntering = someEntering || g > 0
	}
	if !someEntering {
		t.Fatal("no new entry brings anything into scope")
	}
	// A data scope of another tenant admits nothing.
	if n, err := cov.PatternImpact(ctx, tenant, &shared.DataScope{TenantID: other}, "domain", "*.imp.local"); err != nil || n != 0 {
		t.Fatalf("another tenant's data scope = %d, %v; want 0", n, err)
	}
	// Sanity: the cases are not all zero.
	if got([]string{"wild", "deep", "exact"}, scopeapp.ImpactLeaving) == 0 || got([]string{"range", "repo"}, scopeapp.ImpactEntering) == 0 {
		t.Fatal("the fixture moves nothing")
	}
}
