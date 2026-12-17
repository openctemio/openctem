package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The finding and asset type counts behind SLA and assignment rule
// suggestions read one organization only and, for a restricted member, only
// the findings on assets in their data scope. Closed and pentest findings
// are not counted. Requires DATABASE_URL.
func TestRuleSuggestionFindingCounts_TenantAndScope(t *testing.T) {
	db, ctx := openRegistryDB(t)
	repo := NewRuleSuggestionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "rule-suggest-findings.test")
	addTenantMember(ctx, t, db, tenant, user)

	asset := func(tid shared.ID, typ string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, $4)`,
			id, tid.String(), "rsf-"+id, typ)
		return id
	}
	finding := func(tid shared.ID, assetID, severity, status, source string, kev bool) {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, is_in_kev)
			VALUES ($1, $2, $3, $4, 'nuclei', 'm', $5, $6, $7, $8)`, id, tid.String(), assetID, source, severity, "fp-"+id, status, kev)
	}
	repoAsset := asset(tenant, "repository")
	hostAsset := asset(tenant, "host")
	foreign := asset(other, "host")
	finding(tenant, repoAsset, "critical", "new", "sast", true)
	finding(tenant, hostAsset, "high", "confirmed", "dast", false)
	finding(tenant, hostAsset, "critical", "resolved", "dast", true)
	finding(tenant, hostAsset, "critical", "new", "pentest", true)
	finding(other, foreign, "critical", "new", "dast", true)

	count := func(scope *shared.DataScope, sev []string, kev bool) int {
		t.Helper()
		n, err := repo.OpenFindingCount(ctx, tenant, scope, sev, kev)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(nil, nil, false); n != 2 {
		t.Fatalf("open findings: %d, want 2 (closed, pentest and another tenant's left out)", n)
	}
	if n := count(nil, []string{"critical"}, false); n != 1 {
		t.Fatalf("open critical: %d", n)
	}
	if n := count(nil, nil, true); n != 1 {
		t.Fatalf("open KEV: %d", n)
	}

	types, err := repo.AssetTypeCounts(ctx, tenant, nil, 10)
	if err != nil || len(types) != 2 {
		t.Fatalf("asset types: %v %v", types, err)
	}

	// A restricted member sees only the host.
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), hostAsset)
	scope := &shared.DataScope{TenantID: tenant, UserID: user}
	if n := count(scope, nil, false); n != 1 {
		t.Fatalf("scoped open findings: %d, want 1", n)
	}
	if n := count(scope, nil, true); n != 0 {
		t.Fatalf("scoped KEV: %d, want 0", n)
	}
	types, err = repo.AssetTypeCounts(ctx, tenant, scope, 10)
	if err != nil || len(types) != 1 || types[0].Value != "host" {
		t.Fatalf("scoped asset types: %v %v", types, err)
	}
}
