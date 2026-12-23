package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The asset work queues (asset_port_queue, asset_domain_queue) claim, work
// and delete in one transaction. A batch that cannot finish within its bound
// stops as shared.ErrQueryTimeout and is rolled back (nothing lost); the
// head can be deferred so the rest drains, and a deferred row is not claimed
// before its time (docs/architecture/asset-ports.md, "A batch that cannot
// finish").
func TestAssetQueues_StoppedBatchAndDeferredHead_DB(t *testing.T) {
	// A database of its own: the test drains the whole queue, and in the shared
	// one other tests leave more rows than it can drain (the full seed leaves
	// thousands). It also locks tables that other tests use.
	db := testdb.PrivateDatabase(t, "asset_queues", "../../../migrations")
	ctx := context.Background()
	ports := NewAssetPortRepository(&DB{DB: db})
	domains := NewAssetDomainMembershipRepository(&DB{DB: db})

	cases := []struct {
		name, queue, table string
		process            func(limit int, bound time.Duration) (int, error)
		deferHead          func(delay time.Duration) (string, string, bool, error)
	}{
		{"asset ports", "asset_port_queue", "asset_ports",
			func(limit int, bound time.Duration) (int, error) {
				res, err := ports.ProcessQueue(ctx, limit, bound)
				return res.Claimed, err
			},
			func(d time.Duration) (string, string, bool, error) { return ports.DeferHead(ctx, d) }},
		{"asset domain membership", "asset_domain_queue", "asset_domain_memberships",
			func(limit int, bound time.Duration) (int, error) {
				res, err := domains.ProcessQueue(ctx, limit, bound)
				return res.Claimed, err
			},
			func(d time.Duration) (string, string, bool, error) { return domains.DeferHead(ctx, d) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := seedPorts(ctx, t, db) // queues the new assets on both queues
			count := func(q string) int {
				var n int
				if err := db.QueryRowContext(ctx, q, s.tenant.String()).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			queued := `SELECT count(*) FROM ` + c.queue + ` WHERE tenant_id = $1`
			before := count(queued)
			if before == 0 {
				t.Fatal("seeding queued nothing")
			}

			// A session holds the output table: every batch waits on it.
			lock, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := lock.ExecContext(ctx, `LOCK TABLE `+c.table+` IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			_, err = c.process(500, time.Second)
			_ = lock.Rollback()
			if !errors.Is(err, shared.ErrQueryTimeout) {
				t.Fatalf("stopped batch: %v, want shared.ErrQueryTimeout", err)
			}
			if n := count(queued); n != before {
				t.Fatalf("queue %d rows after a stopped batch, want %d (rolled back)", n, before)
			}

			// Defer the head an hour: the rest drains, the head waits.
			tid, aid, ok, err := c.deferHead(time.Hour)
			if err != nil || !ok || tid == "" || aid == "" {
				t.Fatalf("defer head: %q %q %v %v", tid, aid, ok, err)
			}
			t.Cleanup(func() {
				_, _ = db.ExecContext(context.Background(), `UPDATE `+c.queue+` SET enqueued_at = now() WHERE asset_id = $1`, aid)
			})
			for range 20 {
				n, err := c.process(500, 30*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if n == 0 {
					break
				}
			}
			var due, waiting int
			_ = db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE enqueued_at <= now()),
				count(*) FILTER (WHERE asset_id = $1 AND enqueued_at > now() + interval '50 minutes')
				FROM `+c.queue, aid).Scan(&due, &waiting)
			if due != 0 || waiting != 1 {
				t.Fatalf("after the drain: %d rows due, deferred head waiting %d; want 0 and 1", due, waiting)
			}
		})
	}
}
