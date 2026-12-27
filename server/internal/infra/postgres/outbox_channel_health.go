package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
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
//
// The archive can hold a hundred thousand events of a week, so it is asked in
// steps that each stay small: which channels failed at all (none, for most
// tenants), then for those when they last worked, and only for a channel that
// worked in between what it missed since.
func (r *OutboxRepository) UndeliveredByChannel(ctx context.Context, tenantID shared.ID, since time.Time) (map[string]outbox.Undelivered, error) {
	waiting, worked, err := r.waitingDeliveries(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("count undelivered notifications: %w", err)
	}
	given, err := r.givenUp(ctx, tenantID, since)
	if err != nil {
		return nil, fmt.Errorf("count undelivered notifications: %w", err)
	}
	failing := map[string]bool{}
	for _, w := range waiting {
		failing[w.channel] = true
	}
	for channel := range given {
		failing[channel] = true
	}
	out := map[string]outbox.Undelivered{}
	for channel := range failing {
		u, err := r.undelivered(ctx, tenantID, since, channel, given[channel], worked[channel])
		if err != nil {
			return nil, fmt.Errorf("count undelivered notifications: %w", err)
		}
		for _, w := range waiting {
			if w.channel != channel || !w.at.After(u.lastOK) {
				continue
			}
			u.Count++
			if w.at.After(u.LastAt) {
				u.LastAt, u.LastError = w.at, w.err
			}
		}
		if u.Count > 0 {
			out[channel] = u.Undelivered
		}
	}
	return out, nil
}

type failedDelivery struct {
	channel, err string
	at           time.Time
}

// waitingDeliveries reads the events still in the queue: the failed attempts,
// and when each channel last worked.
func (r *OutboxRepository) waitingDeliveries(ctx context.Context, tenantID shared.ID) ([]failedDelivery, map[string]time.Time, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT d->>'integration_id', d->>'status' = 'success', (d->>'last_attempt_at')::timestamptz, COALESCE(d->>'last_error', '')
		FROM notification_outbox o CROSS JOIN LATERAL jsonb_array_elements(o.deliveries) d
		WHERE o.tenant_id = $1 AND d->>'last_attempt_at' IS NOT NULL AND d->>'status' <> 'grouped'
		  AND COALESCE(d->>'last_error', '') <> $2`, tenantID.String(), outbox.AbandonedReason)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	var failed []failedDelivery
	worked := map[string]time.Time{}
	for rows.Next() {
		var (
			d  failedDelivery
			ok bool
		)
		if err := rows.Scan(&d.channel, &ok, &d.at, &d.err); err != nil {
			return nil, nil, err
		}
		switch {
		case !ok:
			failed = append(failed, d)
		case d.at.After(worked[d.channel]):
			worked[d.channel] = d.at
		}
	}
	return failed, worked, rows.Err()
}

type channelFailures struct {
	count  int
	newest time.Time
}

// givenUp counts, per channel, the events since "since" it never got.
func (r *OutboxRepository) givenUp(ctx context.Context, tenantID shared.ID, since time.Time) (map[string]channelFailures, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT d->>'integration_id', COUNT(*), MAX((d->>'sent_at')::timestamptz)
		FROM notification_events e CROSS JOIN LATERAL jsonb_array_elements(e.send_results) d
		WHERE e.tenant_id = $1 AND e.created_at >= $2 AND e.integrations_failed > 0
		  AND d->>'status' = 'failed' AND COALESCE(d->>'error', '') <> $3
		GROUP BY 1`, tenantID.String(), since, outbox.AbandonedReason)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]channelFailures{}
	for rows.Next() {
		var (
			channel string
			f       channelFailures
		)
		if err := rows.Scan(&channel, &f.count, &f.newest); err != nil {
			return nil, err
		}
		out[channel] = f
	}
	return out, rows.Err()
}

// sendProbe matches one entry of notification_events.send_results.
type sendProbe struct {
	Channel string `json:"integration_id"`
	Status  string `json:"status"`
}

type undeliveredSince struct {
	outbox.Undelivered
	lastOK time.Time // zero: it did not work since "since"
}

// undelivered is what one channel did not get of the archived events since it
// last worked. lastOK is what the queue already says about that.
func (r *OutboxRepository) undelivered(ctx context.Context, tenantID shared.ID, since time.Time, channel string, given channelFailures, lastOK time.Time) (undeliveredSince, error) {
	probe := func(status string) string {
		b, _ := json.Marshal([]sendProbe{{Channel: channel, Status: status}})
		return string(b)
	}
	// The newest successes, by when the event was created: a retry can end
	// after a newer event went out, so the latest of them counts.
	var archived sql.NullTime
	err := r.db.QueryRowContext(ctx, `
		SELECT MAX((d->>'sent_at')::timestamptz) FROM (
			SELECT e.send_results FROM notification_events e
			WHERE e.tenant_id = $1 AND e.created_at >= $2 AND e.send_results @> $3::jsonb
			ORDER BY e.created_at DESC LIMIT 100) e
		CROSS JOIN LATERAL jsonb_array_elements(e.send_results) d
		WHERE d->>'integration_id' = $4 AND d->>'status' = 'success'`,
		tenantID.String(), since, probe("success"), channel).Scan(&archived)
	if err != nil {
		return undeliveredSince{}, err
	}
	if archived.Time.After(lastOK) {
		lastOK = archived.Time
	}
	u := undeliveredSince{lastOK: lastOK}
	if !given.newest.After(lastOK) {
		return u, nil
	}
	u.Count, u.LastAt = given.count, given.newest
	const missed = `FROM notification_events e CROSS JOIN LATERAL jsonb_array_elements(e.send_results) d
		WHERE e.tenant_id = $1 AND e.created_at >= $2 AND e.send_results @> $3::jsonb
		  AND d->>'integration_id' = $4 AND d->>'status' = 'failed' AND COALESCE(d->>'error', '') <> $5 `
	if !lastOK.IsZero() {
		if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) `+missed+`AND (d->>'sent_at')::timestamptz > $6`,
			tenantID.String(), since, probe("failed"), channel, outbox.AbandonedReason, lastOK).Scan(&u.Count); err != nil {
			return u, err
		}
	}
	err = r.db.QueryRowContext(ctx, `SELECT COALESCE(d->>'error', '') `+missed+`ORDER BY e.created_at DESC LIMIT 1`,
		tenantID.String(), since, probe("failed"), channel, outbox.AbandonedReason).Scan(&u.LastError)
	return u, err
}
