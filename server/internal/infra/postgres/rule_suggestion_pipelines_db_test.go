package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The counts behind CI gate and ticket routing suggestions read one
// organization only and, for a restricted member, only the findings on
// assets in their data scope. Requires DATABASE_URL.
func TestRuleSuggestionPipelines_TenantAndScope(t *testing.T) {
	db, ctx := openRegistryDB(t)
	repo := NewRuleSuggestionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "rule-suggest-pipelines.test")
	addTenantMember(ctx, t, db, tenant, user)

	asset := func(tid shared.ID, name, typ, scope, crit string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, scope, criticality) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, tid.String(), name+"-"+id[:8], typ, scope, crit)
		return id
	}
	finding := func(tid shared.ID, assetID, severity, status string) {
		id := shared.NewID().String()
		reason := any(nil)
		if status == "resolved" {
			reason = "fixed"
		}
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, closure_reason)
			VALUES ($1, $2, $3, 'sast', 'semgrep', 'm', $4, $5, $6, $7)`, id, tid.String(), assetID, severity, "fp-"+id, status, reason)
	}
	app := asset(tenant, "app", "repository", "external", "critical")
	lib := asset(tenant, "lib", "repository", "internal", "low")
	foreign := asset(other, "foreign", "repository", "external", "critical")
	finding(tenant, app, "critical", "new")
	finding(tenant, app, "high", "confirmed")
	finding(tenant, app, "critical", "resolved")
	finding(tenant, lib, "low", "new")
	finding(other, foreign, "critical", "new")

	repos, err := repo.RepositoryOpenCounts(ctx, tenant, nil, 20)
	if err != nil || len(repos) != 1 || repos[0].ID != app || repos[0].N != 2 {
		t.Fatalf("repositories: %+v %v", repos, err)
	}
	scopes, err := repo.OpenFindingsByAsset(ctx, tenant, nil, "scope", 10)
	if err != nil || len(scopes) != 2 || scopes[0].Value != "external" || scopes[0].N != 2 {
		t.Fatalf("by scope: %+v %v", scopes, err)
	}
	if _, err := repo.OpenFindingsByAsset(ctx, tenant, nil, "name; drop table assets", 10); err == nil {
		t.Fatal("an unknown attribute is refused")
	}

	// A restricted member who sees only lib.
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), lib)
	scope := &shared.DataScope{TenantID: tenant, UserID: user}
	if repos, err = repo.RepositoryOpenCounts(ctx, tenant, scope, 20); err != nil || len(repos) != 0 {
		t.Fatalf("scoped repositories: %+v %v", repos, err)
	}
	crit, err := repo.OpenFindingsByAsset(ctx, tenant, scope, "criticality", 10)
	if err != nil || len(crit) != 1 || crit[0].Value != "low" {
		t.Fatalf("scoped by criticality: %+v %v", crit, err)
	}
}

// Internal domain suffixes: internal scope only, parents of three labels or
// more, one organization, the caller's data scope. Requires DATABASE_URL.
func TestRuleSuggestionInternalDomains_TenantAndScope(t *testing.T) {
	db, ctx := openRegistryDB(t)
	repo := NewRuleSuggestionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "rule-suggest-internal.test")
	addTenantMember(ctx, t, db, tenant, user)
	sfx := shared.NewID().String()[:8]
	asset := func(tid shared.ID, name, scope string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, scope) VALUES ($1, $2, $3, 'subdomain', $4)`,
			id, tid.String(), name, scope)
		return id
	}
	asset(tenant, "app.c"+sfx+".example.com", "internal")
	inScope := asset(tenant, "db.c"+sfx+".example.com", "internal")
	asset(tenant, "www.p"+sfx+".example.com", "external")
	asset(tenant, "i"+sfx+".example.com", "internal") // parent is a registrable domain
	asset(other, "app.o"+sfx+".example.com", "internal")

	got, err := repo.InternalDomainSuffixes(ctx, tenant, nil, 10)
	if err != nil || len(got) != 1 || got[0].Value != "c"+sfx+".example.com" || got[0].N != 2 {
		t.Fatalf("suffixes: %+v %v", got, err)
	}
	scope := &shared.DataScope{TenantID: tenant, UserID: user}
	if got, err = repo.InternalDomainSuffixes(ctx, tenant, scope, 10); err != nil || len(got) != 0 {
		t.Fatalf("no scope row: %+v %v", got, err)
	}
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), inScope)
	if got, err = repo.InternalDomainSuffixes(ctx, tenant, scope, 10); err != nil || len(got) != 1 || got[0].N != 1 {
		t.Fatalf("scoped: %+v %v", got, err)
	}
}
