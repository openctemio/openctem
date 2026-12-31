package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// An organization's own stop and own count are its own: another organization's
// row reads neither, and the stop shows only while the own key is the source.
// Requires DATABASE_URL.
func TestAIBudgetOwnKey_PerOrganization_DB(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	db := &DB{DB: sqlDB}
	settings, budgets := NewTenantAISettingsRepository(db), NewAITriageBudgetRepository(db)

	a, b := shared.NewID(), shared.NewID()
	for _, id := range []shared.ID{a, b} {
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'ai own key', $2)`, id.String(), "aok-"+id.String()); err != nil {
			t.Fatal(err)
		}
		id := id
		t.Cleanup(func() {
			_, _ = sqlDB.ExecContext(context.Background(), `DELETE FROM tenants WHERE id = $1`, id.String())
		})
	}
	if err := settings.Save(ctx, a, tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderOpenAI, OwnMonthlyTokens: 500}, nil); err != nil {
		t.Fatal(err)
	}
	if err := settings.Save(ctx, b, tenant.AISettings{Mode: tenant.AIModePlatform, OwnMonthlyTokens: 700}, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := settings.Get(ctx, a, tenant.AISettings{}); err != nil || got.OwnMonthlyTokens != 500 {
		t.Fatalf("own stop: %d %v", got.OwnMonthlyTokens, err)
	}

	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 1, 0)
	rowA, err := budgets.GetOrCreate(ctx, a, from, to, 2000)
	if err != nil || !rowA.OwnKey || rowA.OwnLimit != 500 || rowA.OwnUsed != 0 {
		t.Fatalf("own key: %+v %v", rowA, err)
	}
	if _, err := budgets.GetOrCreate(ctx, b, from, to, 2000); err != nil {
		t.Fatal(err)
	}
	if used, err := budgets.IncrementOwnUsed(ctx, a, from, 40); err != nil || used != 40 {
		t.Fatalf("own count: %d %v", used, err)
	}
	rowA, err = budgets.GetOrCreate(ctx, a, from, to, 2000)
	if err != nil || rowA.OwnUsed != 40 || rowA.TokensUsed != 0 {
		t.Fatalf("own tokens count apart from the platform's: %+v %v", rowA, err)
	}
	rowB, err := budgets.GetOrCreate(ctx, b, from, to, 2000)
	if err != nil || rowB.OwnKey || rowB.OwnLimit != 0 || rowB.OwnUsed != 0 || rowB.TokensUsed != 0 {
		t.Fatalf("another organization: %+v %v", rowB, err)
	}
}

// The upgrade copies this month's use of an organization on its own key to the
// own count, and of nobody else.
func TestAIOwnKeyLimitMigration_DB(t *testing.T) {
	ctx := context.Background()
	dir := "../../../migrations"
	db := testdb.PrivateDatabase(t, "ai_own_key_limit", dir)
	v := testdb.MigrationVersion(t, dir, "ai_own_key_limit")
	testdb.Migrate(t, db, dir, v, v, true)

	own, platform := shared.NewID(), shared.NewID()
	now := time.Now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for id, source := range map[shared.ID]string{own: "own", platform: "platform"} {
		if _, err := db.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, id.String(), "mig-"+id.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO tenant_ai_settings (tenant_id, source) VALUES ($1, $2)`, id.String(), source); err != nil {
			t.Fatal(err)
		}
		for _, from := range []time.Time{month.AddDate(0, -1, 0), month} {
			if _, err := db.ExecContext(ctx, `INSERT INTO ai_triage_budgets (tenant_id, period_start, period_end, token_limit, tokens_used) VALUES ($1, $2, $3, 2000, 90)`,
				id.String(), from, from.AddDate(0, 1, 0)); err != nil {
				t.Fatal(err)
			}
		}
	}

	testdb.Migrate(t, db, dir, v, v, false)
	for _, c := range []struct {
		id        shared.ID
		from      time.Time
		ownTokens int
	}{{own, month, 90}, {own, month.AddDate(0, -1, 0), 0}, {platform, month, 0}} {
		var used, ownUsed, stop int
		if err := db.QueryRowContext(ctx, `SELECT b.tokens_used, b.own_tokens_used, s.own_monthly_tokens FROM ai_triage_budgets b
			JOIN tenant_ai_settings s ON s.tenant_id = b.tenant_id WHERE b.tenant_id = $1 AND b.period_start = $2`,
			c.id.String(), c.from).Scan(&used, &ownUsed, &stop); err != nil {
			t.Fatal(err)
		}
		if used != 90 || ownUsed != c.ownTokens || stop != 0 {
			t.Fatalf("%s %s: used %d, own %d, stop %d", c.id, c.from.Format("2006-01"), used, ownUsed, stop)
		}
	}
}
