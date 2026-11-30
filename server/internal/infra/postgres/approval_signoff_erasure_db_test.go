package postgres

// A sign-off outlives the account that made it: erasing the user keeps the
// row with user_id NULL (a former member), the count of sign-offs is
// unchanged, and the sign-off is no longer offered as a signer who could be
// re-checked. Skipped unless DATABASE_URL names a migrated test database.

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestApprovalSignoff_SurvivesAccountErasure(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set; skipping DB-backed test")
	}
	raw, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	ctx := context.Background()
	if err := raw.PingContext(ctx); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	db := &DB{DB: raw}
	tenant := seedTestTenant(ctx, t, raw)
	gone, stays := seedUser(ctx, t, db), seedUser(ctx, t, db)
	subject := shared.NewID()

	tx, err := raw.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	for _, u := range []shared.ID{gone, stays} {
		if err := insertSignoff(ctx, tx, tenant, "finding_approval", subject, signoffRow{userID: u}); err != nil {
			t.Fatalf("insert sign-off: %v", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	count := func() (n int) {
		if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM approval_signoffs
			WHERE tenant_id = $1 AND subject_type = 'finding_approval' AND subject_id = $2`,
			tenant.String(), subject.String()).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	if got := count(); got != 2 {
		t.Fatalf("before erasure: %d sign-offs, want 2", got)
	}

	if _, err := raw.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, gone.String()); err != nil {
		t.Fatalf("erase user: %v", err)
	}

	if got := count(); got != 2 {
		t.Fatalf("after erasure: %d sign-offs, want 2 (the sign-off must stay)", got)
	}
	var withNull int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM approval_signoffs
		WHERE tenant_id = $1 AND subject_id = $2 AND user_id IS NULL`, tenant.String(), subject.String()).Scan(&withNull); err != nil {
		t.Fatalf("count null: %v", err)
	}
	if withNull != 1 {
		t.Fatalf("former-member sign-offs = %d, want 1", withNull)
	}

	// The reader skips the former member and does not fail on the NULL.
	list, err := listSignoffs(ctx, raw, tenant, "finding_approval", subject)
	if err != nil {
		t.Fatalf("listSignoffs with a former member: %v", err)
	}
	if len(list) != 1 || list[0].UserID != stays {
		t.Fatalf("listSignoffs = %+v, want only the remaining signer", list)
	}

	// Another tenant sees none of it.
	other := seedTestTenant(ctx, t, raw)
	if l, err := listSignoffs(ctx, raw, other, "finding_approval", subject); err != nil || len(l) != 0 {
		t.Fatalf("cross-tenant listSignoffs = %v, %v; want none", l, err)
	}
}
