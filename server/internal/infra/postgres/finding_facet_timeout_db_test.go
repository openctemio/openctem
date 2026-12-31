package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
)

// A count the caller stops waiting for gives its connection back at once, and
// its statement does not keep running in the database.
func TestCountFacets_AnAbandonedCountFreesItsConnection(t *testing.T) {
	db := openClassDB(t)
	ctx := context.Background()
	repo := NewFindingRepository(&DB{DB: db})
	db.SetMaxOpenConns(4)

	where, preds, err := filterspec.CompileFacets(&filterspec.Spec{}, []*filterspec.Spec{{}},
		vulnerability.FindingFields, filterspec.SystemActor(shared.NewID(), "test"))
	if err != nil {
		t.Fatal(err)
	}

	lock, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback() }()
	// The count waits behind this lock until its caller gives up.
	if _, err := lock.ExecContext(ctx, `LOCK TABLE findings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Skipf("this database user cannot lock the table: %v", err)
	}

	short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err = repo.CountFacetsWhereCapped(short, where, preds)
	if !errors.Is(err, vulnerability.ErrFindingCountTimeout) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if d := time.Since(started); d >= findingListTimeout {
		t.Errorf("returned after %s: the caller's deadline was not honoured", d)
	}
	// Only the lock's transaction still holds a connection, and nothing waits
	// for the table.
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		var waiting int
		if err := lock.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks
			WHERE NOT granted AND relation = 'findings'::regclass`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 0 && db.Stats().InUse == 1 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the caller left: %d statements wait, %d connections in use", waiting, db.Stats().InUse)
		}
	}
}
