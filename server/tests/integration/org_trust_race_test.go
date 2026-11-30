package integration

// Trust accept and settings edits racing each other against a real database:
// the accept is a compare-and-set on status 'requested', the settings edit
// writes only its own columns behind a version check, so neither overwrites
// the other and a stale edit is refused instead of lost.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestOrgTrust_AcceptAndUpdateDoNotOverwriteEachOther(t *testing.T) {
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	repo := postgres.NewOrgTrustRepository(&postgres.DB{DB: db})

	host := createTestTenant(t, db, "trust-race-host")
	home := createTestTenant(t, db, "trust-race-home")
	requester := createTestUser(t, db, "req-"+shared.NewID().String()+"@host.example", "Requester")
	acceptor := createTestUser(t, db, "acc-"+shared.NewID().String()+"@home.example", "Acceptor")
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), `DELETE FROM tenant_trusts WHERE host_tenant_id = $1 OR home_tenant_id = $1`, host.String())
		cleanupTestData(db, host, home)
	})

	fresh := func() *orgtrust.Trust {
		_, _ = db.ExecContext(ctx, `DELETE FROM tenant_trusts WHERE host_tenant_id = $1`, host.String())
		tr, err := orgtrust.New(host, home, "home.example", orgtrust.DefaultSettings(), requester)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repo.CreateRequest(ctx, tr, orgtrust.RequestLimits{}); err != nil {
			t.Fatal(err)
		}
		return tr
	}
	read := func(id shared.ID) *orgtrust.Trust {
		tr, err := repo.GetForTenant(ctx, host, id)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}

	t.Run("a stale settings edit is refused, not written over a newer one", func(t *testing.T) {
		id := fresh().ID
		a, b := read(id), read(id)
		a.Settings.MaxRole = orgtrust.MaxRoleMember
		readA := a.UpdatedAt
		a.UpdatedAt = time.Now().UTC()
		if err := repo.UpdateSettings(ctx, a, readA); err != nil {
			t.Fatalf("first edit: %v", err)
		}
		b.Settings.AllowAPIKeys = true
		readB := b.UpdatedAt
		b.UpdatedAt = time.Now().UTC()
		if err := repo.UpdateSettings(ctx, b, readB); !errors.Is(err, orgtrust.ErrStale) {
			t.Fatalf("second edit from the old version: %v, want ErrStale", err)
		}
		got := read(id)
		if got.Settings.MaxRole != orgtrust.MaxRoleMember || got.Settings.AllowAPIKeys {
			t.Fatalf("the stale edit leaked into the row: %+v", got.Settings)
		}
	})

	t.Run("a settings edit never touches the status", func(t *testing.T) {
		id := fresh().ID
		stale := read(id) // read while requested
		acc := read(id)
		if err := acc.Accept(acceptor, true, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := repo.Accept(ctx, acc); err != nil {
			t.Fatalf("accept: %v", err)
		}
		stale.Settings.MaxRole = orgtrust.MaxRoleMember
		readAt := stale.UpdatedAt
		stale.UpdatedAt = time.Now().UTC()
		if err := repo.UpdateSettings(ctx, stale, readAt); !errors.Is(err, orgtrust.ErrStale) {
			t.Fatalf("edit read before the accept: %v, want ErrStale", err)
		}
		got := read(id)
		if got.Status != orgtrust.StatusActive || !got.HomeAttestsMFA || got.AcceptedBy == nil {
			t.Fatalf("the accept was overwritten: status=%s attests=%v", got.Status, got.HomeAttestsMFA)
		}
	})

	t.Run("two accepts: exactly one wins", func(t *testing.T) {
		id := fresh().ID
		var wg sync.WaitGroup
		results := make([]error, 4)
		start := make(chan struct{})
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tr := read(id)
				_ = tr.Accept(acceptor, i%2 == 0, time.Now().UTC())
				<-start
				results[i] = repo.Accept(ctx, tr)
			}()
		}
		close(start)
		wg.Wait()
		wins := 0
		for _, err := range results {
			switch {
			case err == nil:
				wins++
			case !errors.Is(err, orgtrust.ErrNotRequested):
				t.Fatalf("a losing accept answered %v, want ErrNotRequested", err)
			}
		}
		if wins != 1 {
			t.Fatalf("%d accepts won, want 1", wins)
		}
	})

	t.Run("accept racing a settings edit: the accept is never lost", func(t *testing.T) {
		for round := 0; round < 15; round++ {
			id := fresh().ID
			acc, edit := read(id), read(id)
			if err := acc.Accept(acceptor, true, time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			readAt := edit.UpdatedAt
			edit.Settings.MaxRole = orgtrust.MaxRoleMember
			edit.UpdatedAt = time.Now().UTC()
			var wg sync.WaitGroup
			var accErr, editErr error
			start := make(chan struct{})
			wg.Add(2)
			go func() { defer wg.Done(); <-start; accErr = repo.Accept(ctx, acc) }()
			go func() { defer wg.Done(); <-start; editErr = repo.UpdateSettings(ctx, edit, readAt) }()
			close(start)
			wg.Wait()
			if accErr != nil {
				t.Fatalf("round %d: accept: %v", round, accErr)
			}
			if editErr != nil && !errors.Is(editErr, orgtrust.ErrStale) {
				t.Fatalf("round %d: edit: %v", round, editErr)
			}
			got := read(id)
			if got.Status != orgtrust.StatusActive || got.AcceptedBy == nil {
				t.Fatalf("round %d: status %s after a successful accept (edit err: %v)", round, got.Status, editErr)
			}
			if editErr == nil && got.Settings.MaxRole != orgtrust.MaxRoleMember {
				t.Fatalf("round %d: the edit reported success but was lost", round)
			}
		}
	})
}
