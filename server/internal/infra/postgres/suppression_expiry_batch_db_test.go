package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ExpireRules reads due rules in bounded batches. With more due rules than
// one batch, rules sharing an expiry time, and a rule that fails to expire
// at the head of the order, every other rule must still expire in one run,
// and the run must end.
func TestSuppressionExpireRules_ReachesEveryRuleAcrossBatches_DB(t *testing.T) {
	ctx := context.Background()
	// A private database: the test adds a trigger, and the expiry job spans
	// every tenant.
	db := testdb.PrivateDatabase(t, "suppbatch", "../../../migrations")
	repo := NewSuppressionRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	user := seedGroupsUser(ctx, t, db, "supp.batch")

	prev := suppressionExpiryBatch
	suppressionExpiryBatch = 3
	t.Cleanup(func() { suppressionExpiryBatch = prev })

	// The failing rule expires first, so it heads every batch order.
	first := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second)
	failing := seedSuppressionRule(ctx, t, db, tenant, user, "batch.failing", &first)

	// Eight more: pairs share an expiry time, so the cursor must order by id
	// within a time.
	var want []shared.ID
	for i := range 8 {
		at := time.Now().Add(-time.Duration(24-i/2) * time.Hour).UTC().Truncate(time.Second)
		want = append(want, seedSuppressionRule(ctx, t, db, tenant, user, "batch.rule", &at))
	}

	// Make the head rule fail to expire, as a lift error would.
	if _, err := db.ExecContext(ctx, `
		CREATE FUNCTION test_refuse_suppression_expiry() RETURNS trigger AS $$
		BEGIN
			IF OLD.id = '`+failing.String()+`'::uuid AND NEW.status = 'expired' THEN
				RAISE EXCEPTION 'refused for the test';
			END IF;
			RETURN NEW;
		END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("create function: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		CREATE TRIGGER test_refuse_suppression_expiry BEFORE UPDATE ON suppression_rules
		FOR EACH ROW EXECUTE FUNCTION test_refuse_suppression_expiry()`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	expired, err := repo.ExpireRules(runCtx)
	if err == nil {
		t.Fatal("ExpireRules returned no error for the rule that failed to expire")
	}
	if runCtx.Err() != nil {
		t.Fatal("ExpireRules did not end: the failing rule was read again and again")
	}

	got := map[shared.ID]int{}
	for _, e := range expired {
		got[e.ID]++
	}
	for _, id := range want {
		if got[id] != 1 {
			t.Errorf("rule %s expired %d times in the run, want 1", id, got[id])
		}
	}
	if got[failing] != 0 {
		t.Errorf("the failing rule was reported expired")
	}

	var left int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM suppression_rules WHERE tenant_id = $1 AND status = 'approved'`,
		tenant.String()).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 1 {
		t.Errorf("approved rules left = %d, want 1 (the failing rule, retried next run)", left)
	}
}
