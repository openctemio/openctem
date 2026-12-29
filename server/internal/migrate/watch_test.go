package migrate

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// A panic while looking at what a file waits for ends neither the process nor
// the run: the caller gets what was seen, and the output says what happened.
func TestAPanicWhileWatchingEndsNeitherTheProcessNorTheRun(t *testing.T) {
	db := testdb.EmptyDatabase(t, "migrate_watchpanic")
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `CREATE TABLE busy (id int)`); err != nil {
		t.Fatal(err)
	}
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	if _, err := holder.ExecContext(ctx, `LOCK TABLE busy`); err != nil {
		t.Fatal(err)
	}
	waiter, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = waiter.Close() }()
	var pid int
	if err := waiter.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}

	said := make(chan string, 1)
	r := &Runner{DB: db, Logf: func(format string, args ...any) { said <- fmt.Sprintf(format, args...) }}
	stop := r.watch(ctx, pid, 100*time.Millisecond, func(string) { panic("made up") })
	if _, err := waiter.ExecContext(ctx, `SET lock_timeout = '3s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := waiter.ExecContext(ctx, `DELETE FROM busy`); err == nil {
		t.Fatal("the table was not busy")
	}

	done := make(chan watched, 1)
	go func() { done <- stop() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the caller still waits for an answer after the panic")
	}
	select {
	case line := <-said:
		if !strings.Contains(line, "made up") {
			t.Fatalf("output = %q, want the panic", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was said about the panic")
	}
}
