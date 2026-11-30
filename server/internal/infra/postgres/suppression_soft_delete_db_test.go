package postgres

// Deleting a suppression rule keeps it: status deleted, who and when, every
// criterion. It stops matching at once, hides from the default list, is still
// readable by id, and cannot be deleted twice. The findings it hid are lifted
// as before (suppression_lift_db_test.go). Skipped unless DATABASE_URL names a
// migrated test database.

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/suppression"
)

func TestSuppressionDelete_KeepsTheRuleAndStopsMatching_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	repo := NewSuppressionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "supp.soft")
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	rule := seedSuppressionRule(ctx, t, db, tenant, user, "semgrep.soft", nil)
	keep := seedSuppressionRule(ctx, t, db, tenant, user, "semgrep.keep", nil)
	f := seedSuppressedFinding(ctx, t, db, tenant, asset, rule, "semgrep.soft")
	match := suppression.FindingMatch{ToolName: "semgrep", RuleID: "semgrep.soft", AssetID: asset}

	rules, err := repo.FindMatchingRules(ctx, tenant, match)
	if err != nil || len(rules) != 1 || rules[0].ID() != rule {
		t.Fatalf("before delete: matching = %v, %v; want the rule", rules, err)
	}

	if err := repo.Delete(ctx, tenant, rule, user, map[string]any{"name": "soft"}); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// It no longer matches, is not active, and is hidden from the default list.
	if rules, err := repo.FindMatchingRules(ctx, tenant, match); err != nil || len(rules) != 0 {
		t.Fatalf("after delete: matching = %v, %v; want none", rules, err)
	}
	active, err := repo.FindActiveByTenant(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range active {
		if r.ID() == rule {
			t.Fatal("a deleted rule is listed as active")
		}
	}
	list, err := repo.FindByTenant(ctx, tenant, suppression.RuleFilter{IncludeExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID() != keep {
		t.Fatalf("default list = %d rules, want only the live one", len(list))
	}
	deleted := suppression.RuleStatusDeleted
	shown, err := repo.FindByTenant(ctx, tenant, suppression.RuleFilter{Status: &deleted, IncludeExpired: true})
	if err != nil || len(shown) != 1 || shown[0].ID() != rule {
		t.Fatalf("status=deleted list = %v, %v; want the deleted rule", shown, err)
	}

	// By id it is still returned with its criteria and who deleted it.
	got, err := repo.FindByID(ctx, tenant, rule)
	if err != nil || got == nil {
		t.Fatalf("FindByID of a deleted rule = %v, %v", got, err)
	}
	if got.Status() != suppression.RuleStatusDeleted || got.RuleID() != "semgrep.soft" {
		t.Fatalf("deleted rule = %s / %q, want deleted with its criterion", got.Status(), got.RuleID())
	}
	if got.DeletedBy() == nil || *got.DeletedBy() != user || got.DeletedAt() == nil {
		t.Fatalf("deleted_by/deleted_at = %v / %v, want the actor and a time", got.DeletedBy(), got.DeletedAt())
	}

	// What it hid is lifted, as before.
	if st, res := findingState(ctx, t, db, f); st != "new" || res != "" {
		t.Fatalf("hidden finding = %s/%q, want reopened as new", st, res)
	}

	// A second delete is refused and writes no second audit row; the audit row
	// keeps pointing at the kept rule.
	if err := repo.Delete(ctx, tenant, rule, user, nil); !errors.Is(err, suppression.ErrRuleDeleted) {
		t.Fatalf("second delete = %v, want ErrRuleDeleted", err)
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM suppression_rule_audit
		WHERE action = 'deleted' AND suppression_rule_id = $1`, rule.String()).Scan(&n); err != nil || n != 1 {
		t.Fatalf("deleted audit rows = %d (%v), want 1", n, err)
	}

	// Another tenant sees nothing of it.
	other := seedTestTenant(ctx, t, db)
	if got, err := repo.FindByID(ctx, other, rule); err != nil || got != nil {
		t.Fatalf("cross-tenant FindByID = %v, %v; want nothing", got, err)
	}
	if err := repo.Delete(ctx, other, rule, user, nil); !errors.Is(err, suppression.ErrRuleNotFound) {
		t.Fatalf("cross-tenant delete = %v, want ErrRuleNotFound", err)
	}
}
