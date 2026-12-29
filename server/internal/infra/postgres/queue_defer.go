package postgres

// Deferring the head of an asset work queue (asset_port_queue,
// asset_domain_queue): a batch of one queued asset that stops at its
// statement bound would be claimed again first on every tick, so the
// controller moves that asset into the future and the rest drains
// (docs/architecture/asset-ports.md, "A batch that cannot finish").

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// deferQueueHeadSQL is the statement per queue: the table is fixed here,
// never caller text.
var deferQueueHeadSQL = map[string]string{
	assetPortQueue: `
		WITH h AS MATERIALIZED (SELECT asset_id FROM asset_port_queue WHERE enqueued_at <= now()
		      ORDER BY enqueued_at LIMIT 1 FOR UPDATE SKIP LOCKED)
		UPDATE asset_port_queue q SET enqueued_at = now() + make_interval(secs => $1)
		FROM h
		WHERE q.asset_id = h.asset_id
		RETURNING q.tenant_id::text, q.asset_id::text`,
	assetDomainQueue: `
		WITH h AS MATERIALIZED (SELECT asset_id FROM asset_domain_queue WHERE enqueued_at <= now()
		      ORDER BY enqueued_at LIMIT 1 FOR UPDATE SKIP LOCKED)
		UPDATE asset_domain_queue q SET enqueued_at = now() + make_interval(secs => $1)
		FROM h
		WHERE q.asset_id = h.asset_id
		RETURNING q.tenant_id::text, q.asset_id::text`,
}

// deferQueueHead moves the oldest due row of the queue delay into the
// future and returns its tenant and asset. ok is false when nothing is due.
func deferQueueHead(ctx context.Context, db *sql.DB, queue string, delay time.Duration) (tenantID, assetID string, ok bool, err error) {
	query, known := deferQueueHeadSQL[queue]
	if !known {
		return "", "", false, fmt.Errorf("defer queue head: unknown queue %q", queue)
	}
	if delay <= 0 {
		return "", "", false, errors.New("defer queue head: delay must be positive")
	}
	err = db.QueryRowContext(ctx, query, delay.Seconds()).Scan(&tenantID, &assetID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, fmt.Errorf("defer %s head: %w", queue, err)
	}
	return tenantID, assetID, true, nil
}
