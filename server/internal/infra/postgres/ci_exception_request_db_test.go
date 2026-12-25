package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
)

// A repository's exception request stores the rule and the first row of its
// trail together: neither without the other. The same request asks once.
func TestCIExceptionRequest_RuleAndTrailTogether_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewCIRunRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	count := func(rule string) (rules, trail int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, `SELECT count(DISTINCT r.id), count(a.id) FROM suppression_rules r
			LEFT JOIN suppression_rule_audit a ON a.suppression_rule_id = r.id AND a.action = 'created'
			WHERE r.tenant_id = $1 AND r.rule_id = $2`, tenant.String(), rule).Scan(&rules, &trail); err != nil {
			t.Fatal(err)
		}
		return rules, trail
	}
	ask := func(rule, source string) (int, error) {
		return repo.RequestRepoExceptions(ctx, tenant, asset, "org/repo", "ci:someone",
			[]cirun.RepoException{{RuleID: rule, Expires: "2099-01-31", Reason: "test", Source: source}})
	}
	for i, want := range []int{1, 0} {
		if n, err := ask("go.ok", cirun.ExceptionSourceInline); err != nil || n != want {
			t.Fatalf("request %d: created %d, %v, want %d", i+1, n, err, want)
		}
	}
	if rules, trail := count("go.ok"); rules != 1 || trail != 1 {
		t.Fatalf("rules %d, trail rows %d, want 1 and 1", rules, trail)
	}
	// jsonb refuses a NUL, so only the trail row fails.
	if n, err := ask("go.broken", "inline\x00"); err == nil || n != 0 {
		t.Fatalf("a request whose trail cannot be written: created %d, %v", n, err)
	}
	if rules, _ := count("go.broken"); rules != 0 {
		t.Fatal("the rule is stored without its trail")
	}
}
