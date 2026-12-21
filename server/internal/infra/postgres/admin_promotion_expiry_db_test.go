package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// PendingExpiryForUser answers for the account asked about only, and for an
// open promotion only. Requires DATABASE_URL.
func TestAdminPromotionPendingExpiryForUser_DB(t *testing.T) {
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	raw, err := sql.Open("postgres", dbURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	ctx := context.Background()
	if err := raw.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach DATABASE_URL: %v", err)
	}
	repo := NewAdminPromotionRepository(&DB{DB: raw})

	seedUser := func() (shared.ID, string) {
		id := uuid.NewString()
		email := "promo-" + id[:8] + "@example.com"
		if _, err := raw.ExecContext(ctx, `INSERT INTO users (id, email, name) VALUES ($1, $2, 'Promo')`, id, email); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		t.Cleanup(func() { _, _ = raw.ExecContext(ctx, `DELETE FROM users WHERE id = $1`, id) })
		uid, err := shared.IDFromString(id)
		if err != nil {
			t.Fatal(err)
		}
		return uid, email
	}
	invited, email := seedUser()
	other, _ := seedUser()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := &admin.Promotion{
		ID: shared.NewID(), UserID: invited, Email: email, Role: admin.AdminRoleOpsAdmin,
		TokenHash: uuid.NewString(), Reason: "on-call", Status: admin.PromotionPending,
		CreatedAt: now, ExpiresAt: now.Add(admin.PromotionTTL),
	}
	if err := repo.Create(ctx, p); err != nil {
		t.Fatal(err)
	}

	at, err := repo.PendingExpiryForUser(ctx, invited, now)
	if err != nil || at == nil || !at.Equal(p.ExpiresAt) {
		t.Fatalf("own promotion: got %v, %v; want %v", at, err, p.ExpiresAt)
	}
	if at, err := repo.PendingExpiryForUser(ctx, other, now); err != nil || at != nil {
		t.Fatalf("another account's promotion shows: %v, %v", at, err)
	}
	if at, err := repo.PendingExpiryForUser(ctx, invited, p.ExpiresAt); err != nil || at != nil {
		t.Fatalf("an expired promotion shows: %v, %v", at, err)
	}
	if _, err := repo.DecideByToken(ctx, p.TokenHash, invited, admin.PromotionDeclined, now); err != nil {
		t.Fatal(err)
	}
	if at, err := repo.PendingExpiryForUser(ctx, invited, now); err != nil || at != nil {
		t.Fatalf("an answered promotion shows: %v, %v", at, err)
	}
}
