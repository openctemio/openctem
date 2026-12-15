package postgres

// One lock order for the asset work queues (asset_port_queue,
// asset_domain_queue; docs/architecture/asset-ports.md, "Replicas side by
// side"). Two batches claim different queued assets, but the assets that
// depend on them overlap (an address many claimed ports share, a name that
// resolves to it), and both rewrite those rows. Taken in claim order, tenant
// by tenant and chunk by chunk, those row locks crossed and Postgres aborted
// one batch as a deadlock. A batch now names every asset it will rewrite
// first, takes the transaction locks of those assets in a single statement
// sorted by the lock key, and only then deletes and inserts, so every batch
// takes the rows it shares with another in one order.

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"
)

// queueLockBuckets is the number of locks the assets of one output table
// map onto. A batch takes at most this many (advisory locks share the
// server's lock table, so one lock per asset of a large batch could run it
// out); two batches whose assets fall in a common bucket write one after
// the other, others side by side.
const queueLockBuckets = 256

// The output tables of the queues; the table name is the lock class.
const (
	assetPortsTable             = "asset_ports"
	assetDomainMembershipsTable = "asset_domain_memberships"
)

// queueLockTables are the tables a lock may name: fixed here, never caller
// text.
var queueLockTables = map[string]bool{assetPortsTable: true, assetDomainMembershipsTable: true}

// lockQueueSubjects takes the transaction advisory locks of every (tenant,
// asset) of subjects in the output table: the asset's bucket in the
// table's lock class, in bucket order, in one statement. It returns when
// all are held; the locks end with the transaction.
func lockQueueSubjects(ctx context.Context, tx *sql.Tx, table string, subjects map[string][]string) error {
	if !queueLockTables[table] {
		return fmt.Errorf("lock queue subjects: unknown table %q", table)
	}
	n := 0
	for _, ids := range subjects {
		n += len(ids)
	}
	if n == 0 {
		return nil
	}
	tenants := make([]string, 0, n)
	assets := make([]string, 0, n)
	for tid, ids := range subjects {
		for _, id := range ids {
			tenants = append(tenants, tid)
			assets = append(assets, id)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		SELECT count(pg_advisory_xact_lock(hashtext($1), keys.b))
		FROM (
			SELECT DISTINCT abs(hashtextextended(s.t || '|' || s.a, 0) % $4)::int AS b
			FROM unnest($2::text[], $3::text[]) AS s(t, a)
			ORDER BY 1
		) keys`, table, pq.Array(tenants), pq.Array(assets), queueLockBuckets); err != nil {
		return fmt.Errorf("lock %s subjects: %w", table, err)
	}
	return nil
}
