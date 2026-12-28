package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/lib/pq"

	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The fast count of what exclusions match gives the answer of
// scopePatternMatchSQL, which the scope status and the gate's tests use, for
// every kind of pattern and asset name; with a data scope, only what the
// caller sees; never another tenant's asset. Requires DATABASE_URL.
func TestExclusionMatches_SameAsPatternMatch(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	x := scopeFlagFixture{t, db}
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	names := map[string]string{
		"wild.example.com": "domain", "a.wild.example.com": "subdomain", "a.b.c.wild.example.com": "subdomain",
		"notwild.example.com": "subdomain", "wild.example.com.evil.example.net": "subdomain", "com": "domain",
		"exact.example.org": "domain", "sub.exact.example.org": "subdomain", "EXACT2.Example.org.": "domain",
		"https://user@app.wild.example.com:8443/x": "application", "a.wild.example.com:443": "service",
		"https://shop.example.net/admin/login": "application", "https://shop.example.net/public": "application",
		"198.51.100.4": "ip_address", "198.51.100.200": "ip_address", "192.0.2.10": "ip_address", "192.0.2.99": "ip_address",
		"192.0.2.10:22/tcp": "service", "2001:db8::5": "ip_address", "[2001:db8::6]:443": "service",
		"github.com/example/api": "repository", "github.com/example/web": "repository",
	}
	ids := map[string]string{}
	for n, typ := range names {
		ids[n] = x.asset(tenant, n, typ, "active")
		x.asset(other, n, typ, "active")
	}
	items := []scopeapp.BulkExclusionItem{
		{ExclusionType: "domain", Pattern: "*.wild.example.com"}, {ExclusionType: "domain", Pattern: "**.wild.example.com"},
		{ExclusionType: "domain", Pattern: "wild.example.com"}, {ExclusionType: "subdomain", Pattern: " Exact2.example.org. "},
		{ExclusionType: "domain", Pattern: "exact.example.org"}, {ExclusionType: "domain", Pattern: "*.com"}, {ExclusionType: "domain", Pattern: "com"},
		{ExclusionType: "cidr", Pattern: "198.51.100.0/25"}, {ExclusionType: "ip_address", Pattern: "192.0.2.10"},
		{ExclusionType: "ip_range", Pattern: "192.0.2.5-192.0.2.20"}, {ExclusionType: "cidr", Pattern: "2001:db8::/64"},
		{ExclusionType: "url", Pattern: "https://shop.example.net/admin/*"}, {ExclusionType: "url", Pattern: "https://shop.example.net/*"},
		{ExclusionType: "repository", Pattern: "github.com/example/a*"}, {ExclusionType: "domain", Pattern: "nothing.example.edu"},
		{ExclusionType: "domain", Pattern: "*.b.c.wild.example.com"}, {ExclusionType: "domain", Pattern: "*.a.b.c.d.wild.example.com"},
		{ExclusionType: "domain", Pattern: "*.wild.example.com"},
	}
	got, err := NewScopeCoverageRepository(&DB{DB: db}).ExclusionMatches(ctx, tenant, nil, items)
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	for i, it := range items {
		var want []string
		if err := db.QueryRowContext(ctx, `SELECT COALESCE(array_agg(a.name ORDER BY a.name), '{}')
			FROM assets a CROSS JOIN LATERAL (SELECT `+assetHostSQL("a")+` AS host) h
			CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(h.host, 'inet') THEN h.host::inet END AS ip) i
			CROSS JOIN unnest(ARRAY[$2::text], ARRAY[$3::text]) AS x(kind, pattern) -- a row: a constant range is cast while planning
			WHERE a.tenant_id = $1 AND `+scopePatternMatchSQL("x.kind", "x.pattern", "h.host", "i.ip", "lower(a.name)"),
			tenant.String(), it.ExclusionType, it.Pattern).Scan(pq.Array(&want)); err != nil {
			t.Fatal(err)
		}
		sample := got[i].Sample
		if got[i].Matched != len(want) || !slices.Equal(sample, want[:min(len(want), maxExclusionSample)]) {
			t.Errorf("%s %q: %d %v, want %d %v", it.ExclusionType, it.Pattern, got[i].Matched, sample, len(want), want)
		}
		matched += len(want)
	}
	if matched < 20 {
		t.Errorf("only %d matches: the patterns of this test do not test much", matched)
	}

	// Findings: each asset's once, the open and those closed as out of scope.
	a := ids["a.wild.example.com"]
	x.finding(tenant, a, "critical")
	x.finding(tenant, a, "low")
	closed := x.finding(tenant, ids["wild.example.com"], "low")
	mustExec(t, db, `UPDATE findings SET status = 'resolved', closure_reason = 'out_of_scope', resolved_at = now() WHERE id = $1`, closed)
	counts, err := NewScopeCoverageRepository(&DB{DB: db}).ExclusionAssetCounts(ctx, tenant, nil, items[:2])
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range counts {
		if m.OpenFindings != 2 || m.CriticalFindings != 1 || m.ClosedFindings != 1 {
			t.Errorf("findings = %+v", m)
		}
	}

	// A data scope that holds nothing counts nothing.
	none, err := NewScopeCoverageRepository(&DB{DB: db}).ExclusionMatches(ctx, tenant, &shared.DataScope{TenantID: tenant, UserID: shared.NewID()}, items[:1])
	if err != nil {
		t.Fatal(err)
	}
	if none[0].Matched != 0 || len(none[0].Sample) != 0 {
		t.Errorf("outside the data scope: %+v", none[0])
	}
}
