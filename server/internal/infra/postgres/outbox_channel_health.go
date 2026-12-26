package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/outbox"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// UndeliveredByChannel returns, for each of the tenant's channels whose last
// delivery failed, how many events it did not get since its last success:
// the ones still tried again (notification_outbox.deliveries) and the ones
// given up on since "since" (notification_events.send_results). A channel
// that works again is not in the map, and neither is an event the channel
// may no longer receive (outbox.AbandonedReason).
func (r *OutboxRepository) UndeliveredByChannel(ctx context.Context, tenantID shared.ID, since time.Time) (map[string]outbox.Undelivered, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH sent AS (
			SELECT d->>'integration_id' AS channel, d->>'status' = 'success' AS ok,
			       (d->>'last_attempt_at')::timestamptz AS at, COALESCE(d->>'last_error', '') AS error
			FROM notification_outbox o CROSS JOIN LATERAL jsonb_array_elements(o.deliveries) d
			WHERE o.tenant_id = $1 AND d->>'last_attempt_at' IS NOT NULL AND d->>'status' <> 'grouped'
			UNION ALL
			SELECT d->>'integration_id', d->>'status' = 'success',
			       (d->>'sent_at')::timestamptz, COALESCE(d->>'error', '')
			FROM notification_events e CROSS JOIN LATERAL jsonb_array_elements(e.send_results) d
			WHERE e.tenant_id = $1 AND e.created_at >= $2 AND d->>'status' <> 'grouped'
		), marked AS (
			SELECT channel, ok, at, error, MAX(at) FILTER (WHERE ok) OVER (PARTITION BY channel) AS last_ok
			FROM sent WHERE error <> $3
		)
		SELECT channel, COUNT(*), (ARRAY_AGG(error ORDER BY at DESC))[1], MAX(at)
		FROM marked WHERE NOT ok AND (last_ok IS NULL OR at > last_ok)
		GROUP BY channel`, tenantID.String(), since, outbox.AbandonedReason)
	if err != nil {
		return nil, fmt.Errorf("count undelivered notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]outbox.Undelivered{}
	for rows.Next() {
		var (
			channel string
			u       outbox.Undelivered
			at      sql.NullTime
		)
		if err := rows.Scan(&channel, &u.Count, &u.LastError, &at); err != nil {
			return nil, fmt.Errorf("count undelivered notifications: %w", err)
		}
		u.LastAt = at.Time
		out[channel] = u
	}
	return out, rows.Err()
}
