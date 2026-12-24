package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// Replicas drain the asset work queues side by side (queue_lock.go): batches
// claim different queued assets whose dependents overlap, here one address
// that every claimed port and name of a tenant shares, with the tenants
// interleaved in the queue so batches meet them in opposite orders. Before
// the batches took their rows in one order, every round of this ended with
// Postgres aborting batches as deadlocks (40P01). Now no batch fails and the
// rows come out complete.
func TestAssetQueues_ConcurrentBatchesTakeRowsInOneOrder_DB(t *testing.T) {
	// A batch claims any organization's rows: on the shared database also those
	// of a test elsewhere that is deleting its organization.
	db := testdb.PrivateDatabase(t, "queue_order", "../../../migrations")
	ctx := context.Background()
	ports := NewAssetPortRepository(&DB{DB: db})
	domains := NewAssetDomainMembershipRepository(&DB{DB: db})

	const perTenant = 30
	var tenants []string
	for range 3 {
		tid := seedTestTenant(ctx, t, db).String()
		tenants = append(tenants, tid)
		// One address in example.com; perTenant open ports on it and
		// perTenant names that resolve to it.
		if _, err := db.ExecContext(ctx, `
			WITH ip AS (
				INSERT INTO assets (tenant_id, name, asset_type, status, properties)
				VALUES ($1, '192.0.2.10', 'ip_address', 'active', '{}') RETURNING id),
			p AS (
				INSERT INTO assets (tenant_id, name, asset_type, sub_type, status, properties)
				SELECT $1, '192.0.2.10:' || (1000 + g), 'service', 'open_port', 'active',
				       jsonb_build_object('port', 1000 + g, 'transport', 'tcp', 'service', 'http')
				FROM generate_series(1, $2::int) g RETURNING id),
			n AS (
				INSERT INTO assets (tenant_id, name, asset_type, status, properties)
				SELECT $1, 'h' || g || '.example.com', 'subdomain', 'active', '{}'
				FROM generate_series(1, $2::int) g RETURNING id)
			INSERT INTO asset_relationships (tenant_id, source_asset_id, target_asset_id, relationship_type)
			SELECT $1, ip.id, p.id, 'exposes' FROM ip, p
			UNION ALL
			SELECT $1, n.id, ip.id, 'resolves_to' FROM ip, n`, tid, perTenant); err != nil {
			t.Fatalf("seed tenant assets: %v", err)
		}
	}
	// Shuffle the due order across the tenants.
	for _, q := range []string{"asset_port_queue", "asset_domain_queue"} {
		if _, err := db.ExecContext(ctx, `UPDATE `+q+` q SET enqueued_at = now() - interval '1 hour' + make_interval(secs => s.rn)
			FROM (SELECT asset_id, row_number() OVER (ORDER BY random()) AS rn FROM `+q+`
			      WHERE tenant_id = ANY($1::uuid[])) s
			WHERE q.asset_id = s.asset_id`, pq.Array(tenants)); err != nil {
			t.Fatalf("shuffle %s: %v", q, err)
		}
	}

	for _, c := range []struct {
		name    string
		process func() (int, error)
		rows    string
	}{
		{"asset ports",
			func() (int, error) { r, err := ports.ProcessQueue(ctx, 3, 30*time.Second); return r.Claimed, err },
			`SELECT count(DISTINCT asset_id) FROM asset_ports WHERE tenant_id = ANY($1::uuid[])`},
		{"asset domain membership",
			func() (int, error) { r, err := domains.ProcessQueue(ctx, 3, 30*time.Second); return r.Claimed, err },
			`SELECT count(DISTINCT asset_id) FROM asset_domain_memberships WHERE tenant_id = ANY($1::uuid[])`},
	} {
		t.Run(c.name, func(t *testing.T) {
			var (
				wg   sync.WaitGroup
				mu   sync.Mutex
				errs []error
			)
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for range 500 {
						n, err := c.process()
						if err != nil {
							mu.Lock()
							errs = append(errs, err)
							mu.Unlock()
							return
						}
						if n == 0 {
							return
						}
					}
				}()
			}
			wg.Wait()
			for _, err := range errs {
				var pqErr *pq.Error
				if errors.As(err, &pqErr) && pqErr.Code == "40P01" {
					t.Errorf("batches deadlocked: %v", err)
				} else {
					t.Errorf("batch: %v", err)
				}
			}
			if len(errs) > 0 {
				return
			}
			// Every port, the address and every name of each tenant has rows.
			var got int
			if err := db.QueryRowContext(ctx, c.rows, pq.Array(tenants)).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if want := len(tenants) * (2*perTenant + 1); got != want {
				t.Fatalf("%d assets have rows, want %d", got, want)
			}
		})
	}
}
