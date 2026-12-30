package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A confirm locks its findings in the order every other batched writer uses
// (findingLockOrderSQL). Here another writer holds the first of two findings
// in that order while the confirm runs, then takes the second: a confirm that
// locks in another order holds the second by then, and Postgres aborts one of
// the two with a deadlock.
func TestClosureProposals_ConfirmNoDeadlockWithFindingWriter_DB(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	reviewer := f.user(t)

	a := f.finding(t, f.host, "nuclei", "", nil)
	b := f.finding(t, f.host, "nuclei", "", nil)
	// first is first by fingerprint and last by id, so the two orders differ.
	first, second := a, b
	if first.String() < second.String() {
		first, second = second, first
	}
	f.exec(t, `UPDATE findings SET fingerprint = 'lock-1-' || id WHERE id = $1`, first)
	f.exec(t, `UPDATE findings SET fingerprint = 'lock-2-' || id WHERE id = $1`, second)
	props := f.propose(t, repo, a, b)

	writer, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback() }()
	var pid int
	if err := writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	lock := func(id shared.ID) error {
		_, err := writer.ExecContext(ctx, `SELECT 1 FROM findings WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE`,
			f.tenant.String(), id.String())
		return err
	}
	if err := lock(first); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		applied int
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := repo.ConfirmClosureProposals(ctx, f.tenant, nil, []shared.ID{props[a], props[b]}, reviewer, "x", "")
		done <- outcome{len(res.Applied), err}
	}()
	for blocked := false; !blocked; time.Sleep(20 * time.Millisecond) {
		if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatalf("wait for the confirm to block: %v", err)
		}
	}
	// Longer than deadlock_timeout: the confirm has run its own deadlock
	// check, so a cycle made now is found by the writer, and no retry of the
	// confirm can hide it.
	time.Sleep(1500 * time.Millisecond)

	if err := lock(second); err != nil {
		t.Fatalf("the writer that locks in the shared order: %v", err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || got.applied != 2 {
		t.Fatalf("confirm = %d applied, %v; want 2", got.applied, got.err)
	}
}
