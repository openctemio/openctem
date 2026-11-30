package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
)

// A failed console sign-in factor is counted in the database: concurrent
// failures each count (no lost update lets a guesser stay under the lockout),
// the lock starts at admin.MaxFailedLoginAttempts, and only the lockout
// columns are written, so a role or active-state change another
// administrator made meanwhile is kept.
func TestAdminRepository_FailedLoginCounter_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "admin_failed_login", "../../../migrations")
	ctx := context.Background()
	repo := NewAdminRepository(&DB{DB: db})

	a, err := admin.NewAdminUser("guard@example.com", "Guard", admin.AdminRoleSuperAdmin, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Create(ctx, a); err != nil {
		t.Fatalf("create: %v", err)
	}
	// The copy a sign-in request read before another administrator acted.
	stale, err := repo.GetByID(ctx, a.ID())
	if err != nil {
		t.Fatal(err)
	}

	// Another administrator demotes and deactivates the account.
	changed, _ := repo.GetByID(ctx, a.ID())
	if err := changed.UpdateRole(admin.AdminRoleReadonly); err != nil {
		t.Fatal(err)
	}
	changed.Deactivate()
	if _, err := db.ExecContext(ctx, `UPDATE admin_users SET role = $2, is_active = $3 WHERE id = $1`,
		a.ID().String(), string(changed.Role()), changed.IsActive()); err != nil {
		t.Fatal(err)
	}

	// Concurrent failures, each from the stale copy's point of view.
	n := admin.MaxFailedLoginAttempts - 1
	var wg sync.WaitGroup
	errs := make(chan error, n)
	at := time.Now().UTC()
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stale.RecordFailedLogin("192.0.2.1")
			if _, err := repo.RecordFailedLogin(ctx, stale.ID(), "192.0.2.1", at); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("record failed login: %v", err)
	}

	got, err := repo.GetByID(ctx, a.ID())
	if err != nil {
		t.Fatal(err)
	}
	if got.FailedLoginCount() != n {
		t.Fatalf("failed count %d, want %d (every concurrent failure counts)", got.FailedLoginCount(), n)
	}
	if got.LockedUntil() != nil {
		t.Fatalf("locked before the limit: %v", got.LockedUntil())
	}
	if got.Role() != admin.AdminRoleReadonly || got.IsActive() {
		t.Fatalf("role/active rewritten from the stale copy: role %s active %v", got.Role(), got.IsActive())
	}

	until, err := repo.RecordFailedLogin(ctx, a.ID(), "192.0.2.1", at)
	if err != nil {
		t.Fatal(err)
	}
	if until == nil || until.Sub(at) < admin.LockoutDuration-time.Second {
		t.Fatalf("lock at the limit: got %v, want about %v after %v", until, admin.LockoutDuration, at)
	}

	if err := repo.ResetFailedLogins(ctx, a.ID()); err != nil {
		t.Fatal(err)
	}
	got, _ = repo.GetByID(ctx, a.ID())
	if got.FailedLoginCount() != 0 || got.LockedUntil() != nil {
		t.Fatalf("reset: count %d lock %v", got.FailedLoginCount(), got.LockedUntil())
	}
	if got.Role() != admin.AdminRoleReadonly || got.IsActive() {
		t.Fatalf("reset rewrote role/active: role %s active %v", got.Role(), got.IsActive())
	}
}
