package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Parallel organization creations by one person: the per-person lock and the
// counts taken inside the transaction let exactly the allowed number through
// (first team: one; orgs_per_user: the cap), whichever way the requests
// interleave. Requires DATABASE_URL.
func TestCreateWithOwnerGuarded_ParallelCreations(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewTenantRepository(&DB{DB: sqlDB})

	create := func(user shared.ID, guard tenant.CreationGuard) error {
		slug := "guard-" + shared.NewID().String()[24:]
		tn, err := tenant.NewTenant("Guard "+slug, slug, user.String())
		if err != nil {
			return err
		}
		m, err := tenant.NewOwnerMembership(user, tn.ID())
		if err != nil {
			return err
		}
		t.Cleanup(func() {
			for _, q := range []string{`DELETE FROM user_roles WHERE tenant_id = $1`, `DELETE FROM tenant_members WHERE tenant_id = $1`, `DELETE FROM tenants WHERE id = $1`} {
				_, _ = sqlDB.ExecContext(context.Background(), q, tn.ID().String())
			}
		})
		return repo.CreateWithOwnerGuarded(ctx, tn, m, guard)
	}
	owned := func(user shared.ID) int {
		var n int
		if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM tenant_members WHERE user_id = $1`, user.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	race := func(user shared.ID, n int, guard tenant.CreationGuard) (ok int, errs []error) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				err := create(user, guard)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					ok++
				} else {
					errs = append(errs, err)
				}
			}()
		}
		close(start)
		wg.Wait()
		return ok, errs
	}

	t.Run("first team: 5 parallel calls create exactly 1 organization", func(t *testing.T) {
		u := limitsTestUser(t, sqlDB, "guard-first-"+shared.NewID().String()[28:]+"@example.test")
		ok, errs := race(u, 5, tenant.CreationGuard{RequireNoTeams: true})
		if ok != 1 || owned(u) != 1 {
			t.Fatalf("created %d, memberships %d, errors %v; want exactly 1", ok, owned(u), errs)
		}
		for _, e := range errs {
			if !errors.Is(e, tenant.ErrAlreadyHasTeams) {
				t.Fatalf("a refused call answered %v, want ErrAlreadyHasTeams", e)
			}
		}
	})

	t.Run("orgs_per_user cap: parallel calls stop at the cap", func(t *testing.T) {
		u := limitsTestUser(t, sqlDB, "guard-cap-"+shared.NewID().String()[28:]+"@example.test")
		cap := 2
		ok, errs := race(u, 6, tenant.CreationGuard{MaxOwned: &cap})
		if ok != 2 || owned(u) != 2 {
			t.Fatalf("created %d, memberships %d, errors %v; want exactly 2", ok, owned(u), errs)
		}
		for _, e := range errs {
			var lim *limits.ErrLimitReached
			if !errors.As(e, &lim) || lim.Key != limits.OrgsPerUser || lim.Limit != 2 {
				t.Fatalf("a refused call answered %v, want the orgs_per_user limit", e)
			}
		}
	})

	t.Run("two different people do not block each other", func(t *testing.T) {
		a := limitsTestUser(t, sqlDB, "guard-a-"+shared.NewID().String()[28:]+"@example.test")
		b := limitsTestUser(t, sqlDB, "guard-b-"+shared.NewID().String()[28:]+"@example.test")
		if err := create(a, tenant.CreationGuard{RequireNoTeams: true}); err != nil {
			t.Fatal(err)
		}
		if err := create(b, tenant.CreationGuard{RequireNoTeams: true}); err != nil {
			t.Fatalf("another person's first team: %v", err)
		}
	})

	t.Run("an empty guard behaves like CreateWithOwner", func(t *testing.T) {
		u := limitsTestUser(t, sqlDB, "guard-none-"+shared.NewID().String()[28:]+"@example.test")
		if ok, errs := race(u, 3, tenant.CreationGuard{}); ok != 3 {
			t.Fatalf("created %d, errors %v; want 3", ok, errs)
		}
	})
}
