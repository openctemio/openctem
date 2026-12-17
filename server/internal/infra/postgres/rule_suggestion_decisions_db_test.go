package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The decisions behind suppression, priority and scope exclusion
// suggestions read one organization only and, for a restricted member, only
// the findings and assets in their data scope. A rule with a fixed finding
// is never suggested for an exception. Requires DATABASE_URL.
func TestRuleSuggestionDecisions_TenantAndScope(t *testing.T) {
	db, ctx := openRegistryDB(t)
	repo := NewRuleSuggestionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "rule-suggest-decisions.test")
	addTenantMember(ctx, t, db, tenant, user)

	asset := func(tid shared.ID, name, typ string, jewel bool, exposure string) string {
		id := shared.NewID().String()
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, is_crown_jewel, exposure) VALUES ($1, $2, $3, $4, $5, $6)`,
			id, tid.String(), name, typ, jewel, exposure)
		return id
	}
	finding := func(tid shared.ID, assetID, tool, rule, status string, kev bool, epss float64) {
		id := shared.NewID().String()
		reason := any(nil)
		switch status {
		case "false_positive":
			reason = "detection_error"
		case "accepted", "resolved":
			reason = "unknown"
		}
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status,
			closure_reason, is_in_kev, epss_score) VALUES ($1, $2, $3, 'sast', $4, $5, 'm', 'high', $6, $7, $8, $9, $10)`,
			id, tid.String(), assetID, tool, rule, "fp-"+id, status, reason, kev, epss)
	}
	sfx := shared.NewID().String()[:8]
	mine := asset(tenant, "repo-"+sfx, "repository", true, "public")
	theirs := asset(tenant, "repo2-"+sfx, "repository", false, "private")
	foreign := asset(other, "foreign-"+sfx, "repository", true, "public")
	for range 3 {
		finding(tenant, mine, "semgrep", "fp-rule", "false_positive", false, 0)
		finding(tenant, theirs, "semgrep", "fixed-rule", "false_positive", false, 0)
		finding(other, foreign, "semgrep", "foreign-rule", "false_positive", false, 0)
	}
	finding(tenant, theirs, "semgrep", "fp-rule", "new", false, 0)
	finding(tenant, theirs, "semgrep", "fixed-rule", "resolved", false, 0)
	finding(tenant, mine, "trivy", "CVE-1", "new", true, 0.9)
	finding(other, foreign, "trivy", "CVE-1", "new", true, 0.9)

	decided, err := repo.DecidedRules(ctx, tenant, nil, "false_positive", 3, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(decided) != 1 || decided[0].RuleID != "fp-rule" || decided[0].Decided != 3 || decided[0].Open != 1 {
		t.Fatalf("decided rules: %+v (the fixed rule and the other tenant's are left out)", decided)
	}
	counts, err := repo.PriorityCounts(ctx, tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	if counts.KEVCrownJewel != 1 || counts.KEVPublic != 1 || counts.EPSSCrownJewel != 1 {
		t.Fatalf("priority counts: %+v", counts)
	}

	// Rejected attribution: a person's decision on a domain; another
	// tenant's never appears; a pattern already excluded is left out.
	notOurs := asset(tenant, "partner-"+sfx+".example.org", "domain", false, "public")
	excluded := asset(tenant, "gone-"+sfx+".example.org", "domain", false, "public")
	auto := asset(tenant, "auto-"+sfx+".example.org", "domain", false, "public")
	foreignDomain := asset(other, "foreign-"+sfx+".example.org", "domain", false, "public")
	for _, a := range []struct {
		tid     shared.ID
		id      string
		decided bool
	}{{tenant, notOurs, true}, {tenant, excluded, true}, {tenant, auto, false}, {other, foreignDomain, true}} {
		by := any(nil)
		if a.decided {
			by = user.String()
		}
		mustExec(t, db, `INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence, decided_by, decided_at)
			VALUES ($1, $2, 'rejected', 100, $3, now())`, a.id, a.tid.String(), by)
	}
	mustExec(t, db, `INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status) VALUES ($1, 'domain', $2, 'r', 'pending')`,
		tenant.String(), "GONE-"+sfx+".example.org")
	assets, err := repo.NotOursAssets(ctx, tenant, nil, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].Name != "partner-"+sfx+".example.org" {
		t.Fatalf("not ours assets: %+v", assets)
	}

	// A restricted member who sees only the second repository: no decided
	// rule reaches three, no priority count, no domain.
	mustExec(t, db, `INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1,$2,$3,'secondary')`,
		user.String(), tenant.String(), theirs)
	scope := &shared.DataScope{TenantID: tenant, UserID: user}
	if decided, err = repo.DecidedRules(ctx, tenant, scope, "false_positive", 3, 20); err != nil || len(decided) != 0 {
		t.Fatalf("scoped decided rules: %+v %v", decided, err)
	}
	if counts, err = repo.PriorityCounts(ctx, tenant, scope); err != nil || counts != (rulesuggest.PriorityCounts{}) {
		t.Fatalf("scoped priority counts: %+v %v", counts, err)
	}
	if assets, err = repo.NotOursAssets(ctx, tenant, scope, 20); err != nil || len(assets) != 0 {
		t.Fatalf("scoped not ours: %+v %v", assets, err)
	}

	mustExec(t, db, `INSERT INTO priority_override_rules (tenant_id, name, priority_class, conditions)
		VALUES ($1, 'r', 'P0', '[{"field":"is_in_kev","operator":"eq","value":true}]')`, tenant.String())
	rules, err := repo.PriorityRules(ctx, tenant)
	if err != nil || len(rules) != 1 || rules[0].Class != "P0" || len(rules[0].Conditions) != 1 {
		t.Fatalf("priority rules: %+v %v", rules, err)
	}
	if rules, _ = repo.PriorityRules(ctx, other); len(rules) != 0 {
		t.Fatalf("another tenant's priority rules: %+v", rules)
	}
}
