package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Deactivating an administrator ends that administrator's console sessions and
// no one else's; activating the account again brings none back. Any other
// change keeps the sessions.
func TestAdminRepository_DeactivationEndsSessions_DB(t *testing.T) {
	db := &DB{DB: testdb.PrivateDatabase(t, "admin_deactivate_sessions", "../../../migrations")}
	ctx := context.Background()
	admins, console := NewAdminRepository(db), NewAdminConsoleRepository(db)

	seed := func(email string) (*admin.AdminUser, string) {
		t.Helper()
		a, err := admin.NewAdminUser(email, "Seed", admin.AdminRoleOpsAdmin, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := admins.Create(ctx, a); err != nil {
			t.Fatalf("create: %v", err)
		}
		hash, now := uuid.NewString(), time.Now().UTC()
		if err := console.CreateSession(ctx, &admin.Session{ID: shared.NewID(), AdminID: a.ID(), TokenHash: hash, MFAVerified: true,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now, AuthMethod: admin.AuthMethodPassword}); err != nil {
			t.Fatalf("create session: %v", err)
		}
		return a, hash
	}
	open := func(hash string) bool {
		t.Helper()
		_, err := console.GetSessionByTokenHash(ctx, hash)
		if err != nil && !errors.Is(err, admin.ErrSessionNotFound) {
			t.Fatalf("read session: %v", err)
		}
		return err == nil
	}
	save := func(a *admin.AdminUser) {
		t.Helper()
		if err := admins.GuardedUpdate(ctx, a); err != nil {
			t.Fatalf("update: %v", err)
		}
	}

	target, targetSession := seed("leaving@example.com")
	_, otherSession := seed("staying@example.com")

	if err := target.UpdateName("Renamed"); err != nil {
		t.Fatal(err)
	}
	save(target)
	if !open(targetSession) {
		t.Fatal("a new name must not end the session")
	}

	target.Deactivate()
	save(target)
	if open(targetSession) {
		t.Fatal("the session of a deactivated administrator is still open")
	}
	if !open(otherSession) {
		t.Fatal("another administrator's session was ended")
	}

	target.Activate()
	save(target)
	if open(targetSession) {
		t.Fatal("activation brought the old session back")
	}
}
