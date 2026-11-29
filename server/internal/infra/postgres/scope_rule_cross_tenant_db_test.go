package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The team scope-rule routes (GET/PUT/DELETE /groups/{groupId}/scope-rules/
// {ruleId}, its preview and the group's rule list) reach these reads and
// writes with the caller's tenant from the token. Another tenant holding the
// rule id or the group id reads nothing and changes nothing: every by-id call
// answers not found (the handler's 404) and the rule survives untouched.
// Requires DATABASE_URL.
func TestScopeRules_OtherTenantCannotReadOrChangeThem(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewAccessControlRepository(&DB{DB: sqlDB})
	a := seedTestTenant(ctx, t, sqlDB)
	b := seedTestTenant(ctx, t, sqlDB)

	group := shared.NewID()
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'payments', $3)`,
		group.String(), a.String(), "xt-"+group.String()[:8]); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	rule, err := accesscontrol.NewScopeRule(a, group, "prod hosts", accesscontrol.ScopeRuleTagMatch, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := rule.SetMatchTags([]string{"env:prod"}, accesscontrol.MatchLogicAny); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateScopeRule(ctx, rule); err != nil {
		t.Fatalf("create: %v", err)
	}

	if _, err := repo.GetScopeRule(ctx, a, rule.ID()); err != nil {
		t.Fatalf("own get: %v", err)
	}
	if _, err := repo.GetScopeRule(ctx, b, rule.ID()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("get from another tenant: want not found, got %v", err)
	}
	if list, err := repo.ListScopeRules(ctx, b, group, accesscontrol.ScopeRuleFilter{}); err != nil || len(list) != 0 {
		t.Fatalf("list another tenant's group: %d rules, %v", len(list), err)
	}
	if n, err := repo.CountScopeRules(ctx, b, group, accesscontrol.ScopeRuleFilter{}); err != nil || n != 0 {
		t.Fatalf("count another tenant's group: %d, %v", n, err)
	}
	if ids, err := repo.ListAssetIDsByScopeRule(ctx, b, rule.ID()); err != nil || len(ids) != 0 {
		t.Fatalf("preview assets of another tenant's rule: %d, %v", len(ids), err)
	}

	if err := rule.UpdateName("taken over"); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateScopeRule(ctx, b, rule); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("update from another tenant: want not found, got %v", err)
	}
	if err := repo.DeleteScopeRule(ctx, b, rule.ID()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("delete from another tenant: want not found, got %v", err)
	}
	if _, err := repo.DeleteScopeRuleWithCleanup(ctx, b, rule.ID()); err == nil {
		t.Fatal("delete with cleanup from another tenant succeeded")
	}

	got, err := repo.GetScopeRule(ctx, a, rule.ID())
	if err != nil {
		t.Fatalf("rule gone after foreign writes: %v", err)
	}
	if got.Name() != "prod hosts" {
		t.Fatalf("rule renamed by another tenant: %q", got.Name())
	}
}
